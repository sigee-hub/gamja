#![forbid(unsafe_code)]
//! Pure-Rust format-aware streaming UTF-8 text chunker.

mod markdown;
mod split;

use contracts::auto_rag::AutoRagPolicy;
use markdown::segment_text;
use model::{Error, Result};
use split::{TokenUnit, flush_unit_window, retain_overlap_units, token_units};
use std::io::{self, Read};

/// Detected document format guiding logical boundary splitting.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
// Stable tags feed the persisted document derivation fingerprint.
#[repr(u8)]
pub enum ContentFormat {
    Markdown = 0,
    Json = 1,
    Code = 2,
    PlainText = 3,
}

impl ContentFormat {
    /// Infer [`ContentFormat`] from optional MIME `content_type` and `object_key` extension.
    pub fn detect(content_type: Option<&str>, object_key: &str) -> Self {
        if let Some(ct) = content_type {
            let mime = ct.split(';').next().unwrap_or("").trim();
            if mime.eq_ignore_ascii_case("text/markdown")
                || mime.eq_ignore_ascii_case("text/x-markdown")
            {
                return Self::Markdown;
            }
            if any_eq_ignore_ascii_case(
                mime,
                &[
                    "application/json",
                    "application/x-ndjson",
                    "application/ld+json",
                ],
            ) || (mime.len() >= 5
                && mime.as_bytes()[mime.len() - 5..].eq_ignore_ascii_case(b"+json"))
            {
                return Self::Json;
            }
            if any_eq_ignore_ascii_case(
                mime,
                &[
                    "application/javascript",
                    "application/typescript",
                    "text/javascript",
                    "text/x-python",
                    "text/x-rust",
                    "text/x-go",
                    "text/x-sql",
                    "application/x-yaml",
                    "text/yaml",
                ],
            ) {
                return Self::Code;
            }
        }
        if let Some((_, ext)) = object_key.rsplit_once('.') {
            if any_eq_ignore_ascii_case(ext, &["md", "mdx", "markdown"]) {
                return Self::Markdown;
            }
            if any_eq_ignore_ascii_case(ext, &["json", "jsonl", "ndjson"]) {
                return Self::Json;
            }
            if any_eq_ignore_ascii_case(
                ext,
                &[
                    "rs", "ts", "tsx", "js", "jsx", "py", "go", "java", "c", "cpp", "cc", "h",
                    "hpp", "sql", "yaml", "yml", "toml", "sh", "bash",
                ],
            ) {
                return Self::Code;
            }
        }
        Self::PlainText
    }
}

#[inline]
fn any_eq_ignore_ascii_case(candidate: &str, patterns: &[&str]) -> bool {
    patterns
        .iter()
        .any(|pattern| candidate.eq_ignore_ascii_case(pattern))
}

/// Single UTF-8-safe text chunk produced by the Auto-RAG chunker.
///
/// The half-open byte range in the original source selects exactly `text`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TextChunk {
    pub index: usize,
    pub text: String,
    pub byte_start: usize,
    pub byte_end: usize,
}

/// Estimate approximate token count for English, CJK/Korean, code, and emoji text.
pub fn approx_token_count(text: &str) -> usize {
    token_units(text, 0).map(|unit| unit.tokens).sum()
}

/// Check if raw bytes look like binary (NUL bytes or invalid UTF-8) rather than indexable text.
pub fn is_likely_binary(bytes: &[u8]) -> bool {
    if bytes.is_empty() {
        return false;
    }
    if bytes.iter().take(8192).any(|&b| b == 0) {
        return true;
    }
    std::str::from_utf8(bytes).is_err()
}

/// Stream from `reader` under `policy.max_object_bytes` cap and chunk into UTF-8 [`TextChunk`]s.
pub fn stream_chunk_reader(
    reader: &mut dyn Read,
    content_type: Option<&str>,
    object_key: &str,
    policy: &AutoRagPolicy,
) -> Result<Vec<TextChunk>> {
    policy.validate()?;
    let cap = usize::try_from(policy.max_object_bytes).map_err(|_| {
        Error::InvalidArgument("max_object_bytes exceeds addressable memory".into())
    })?;
    let mut buf = Vec::with_capacity(cap.min(64 * 1024));
    let mut scratch = [0u8; 8192];
    loop {
        match reader.read(&mut scratch) {
            Ok(0) => break,
            Ok(n) => {
                if buf.len().saturating_add(n) > cap {
                    return Err(Error::InvalidArgument(
                        "object payload exceeds policy max_object_bytes".into(),
                    ));
                }
                buf.extend_from_slice(&scratch[..n]);
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(Error::Io(err)),
        }
    }
    chunk_bytes(&buf, content_type, object_key, policy)
}

/// Validate `max_object_bytes`, skip binary/empty payloads safely, and chunk UTF-8 text.
pub fn chunk_bytes(
    bytes: &[u8],
    content_type: Option<&str>,
    object_key: &str,
    policy: &AutoRagPolicy,
) -> Result<Vec<TextChunk>> {
    policy.validate()?;
    if (bytes.len() as u64) > policy.max_object_bytes {
        return Err(Error::InvalidArgument(
            "object payload exceeds policy max_object_bytes".into(),
        ));
    }
    if bytes.is_empty() || is_likely_binary(bytes) {
        return Ok(Vec::new());
    }
    let Ok(text) = std::str::from_utf8(bytes) else {
        return Ok(Vec::new());
    };
    let format = ContentFormat::detect(content_type, object_key);
    Ok(chunk_text(
        text,
        format,
        policy.chunk_tokens,
        policy.chunk_overlap,
    ))
}

fn fill_gap_units(
    text: &str,
    cur_units: &[TokenUnit],
    next_start: usize,
    chunk_tokens: usize,
    gap_buf: &mut Vec<TokenUnit>,
) -> usize {
    gap_buf.clear();
    let Some(last) = cur_units.last() else {
        return 0;
    };
    if next_start <= last.end {
        return 0;
    }
    let mut gap_toks = 0usize;
    for unit in token_units(&text[last.end..next_start], last.end) {
        gap_toks = gap_toks.saturating_add(unit.tokens);
        gap_buf.push(unit);
        if gap_toks > chunk_tokens {
            gap_buf.clear();
            return gap_toks;
        }
    }
    gap_toks
}

#[cfg(test)]
struct BufferSnapshot {
    seg_len: usize,
    seg_cap: usize,
    cur_len: usize,
    cur_cap: usize,
    gap_len: usize,
    gap_cap: usize,
}

/// Split UTF-8 `text` into format-aware overlapping chunks strictly on UTF-8 char boundaries.
pub fn chunk_text(
    text: &str,
    format: ContentFormat,
    chunk_tokens: usize,
    chunk_overlap: usize,
) -> Vec<TextChunk> {
    chunk_text_inner(
        text,
        format,
        chunk_tokens,
        chunk_overlap,
        #[cfg(test)]
        |_| {},
    )
}

fn chunk_text_inner(
    text: &str,
    format: ContentFormat,
    chunk_tokens: usize,
    chunk_overlap: usize,
    #[cfg(test)] mut observe_buffers: impl FnMut(BufferSnapshot),
) -> Vec<TextChunk> {
    if text.trim().is_empty() || chunk_tokens == 0 {
        return Vec::new();
    }
    let overlap = chunk_overlap.min(chunk_tokens.saturating_sub(1));
    let spans = segment_text(text, format);
    let mut raw_windows: Vec<(usize, usize, String)> = Vec::new();
    let mut cur_units: Vec<TokenUnit> = Vec::with_capacity(chunk_tokens.min(4096));
    let mut cur_tokens = 0usize;
    let mut seg_buf: Vec<TokenUnit> = Vec::with_capacity(chunk_tokens.saturating_add(1).min(4096));
    let mut gap_buf: Vec<TokenUnit> = Vec::new();

    for (seg_start, seg_end) in spans {
        let seg = &text[seg_start..seg_end];
        let mut seg_iter = token_units(seg, seg_start);
        seg_buf.clear();
        let mut seg_toks = 0usize;
        let mut oversized = false;
        for unit in seg_iter.by_ref() {
            seg_toks = seg_toks.saturating_add(unit.tokens);
            seg_buf.push(unit);
            if seg_toks > chunk_tokens {
                oversized = true;
                break;
            }
        }
        if seg_buf.is_empty() {
            continue;
        }
        #[cfg(test)]
        observe_buffers(BufferSnapshot {
            seg_len: seg_buf.len(),
            seg_cap: seg_buf.capacity(),
            cur_len: cur_units.len(),
            cur_cap: cur_units.capacity(),
            gap_len: gap_buf.len(),
            gap_cap: gap_buf.capacity(),
        });

        if oversized {
            if !cur_units.is_empty() {
                flush_unit_window(text, &cur_units, &mut raw_windows);
                let first_unit = seg_buf[0];
                let gap_toks = fill_gap_units(
                    text,
                    &cur_units,
                    first_unit.start,
                    chunk_tokens,
                    &mut gap_buf,
                );
                let max_retained =
                    chunk_tokens.saturating_sub(first_unit.tokens.saturating_add(gap_toks));
                cur_tokens = retain_overlap_units(&mut cur_units, overlap, max_retained);
                if !cur_units.is_empty() && !gap_buf.is_empty() {
                    cur_tokens = cur_tokens.saturating_add(gap_toks);
                    cur_units.append(&mut gap_buf);
                }
            }
            for unit in seg_buf.drain(..).chain(seg_iter) {
                if cur_tokens.saturating_add(unit.tokens) > chunk_tokens && !cur_units.is_empty() {
                    flush_unit_window(text, &cur_units, &mut raw_windows);
                    let max_retained = chunk_tokens.saturating_sub(unit.tokens);
                    cur_tokens = retain_overlap_units(&mut cur_units, overlap, max_retained);
                }
                cur_tokens = cur_tokens.saturating_add(unit.tokens);
                cur_units.push(unit);
                #[cfg(test)]
                observe_buffers(BufferSnapshot {
                    seg_len: 0,
                    seg_cap: 0,
                    cur_len: cur_units.len(),
                    cur_cap: cur_units.capacity(),
                    gap_len: gap_buf.len(),
                    gap_cap: gap_buf.capacity(),
                });
            }
            continue;
        }

        let gap_toks = fill_gap_units(
            text,
            &cur_units,
            seg_buf[0].start,
            chunk_tokens,
            &mut gap_buf,
        );
        if cur_tokens.saturating_add(gap_toks).saturating_add(seg_toks) > chunk_tokens
            && !cur_units.is_empty()
        {
            flush_unit_window(text, &cur_units, &mut raw_windows);
            let max_retained = chunk_tokens.saturating_sub(seg_toks.saturating_add(gap_toks));
            cur_tokens = retain_overlap_units(&mut cur_units, overlap, max_retained);
        }
        if !cur_units.is_empty() && !gap_buf.is_empty() {
            cur_tokens = cur_tokens.saturating_add(gap_toks);
            cur_units.append(&mut gap_buf);
        }
        cur_tokens = cur_tokens.saturating_add(seg_toks);
        cur_units.append(&mut seg_buf);
        #[cfg(test)]
        observe_buffers(BufferSnapshot {
            seg_len: seg_buf.len(),
            seg_cap: seg_buf.capacity(),
            cur_len: cur_units.len(),
            cur_cap: cur_units.capacity(),
            gap_len: gap_buf.len(),
            gap_cap: gap_buf.capacity(),
        });
    }

    if !cur_units.is_empty() {
        flush_unit_window(text, &cur_units, &mut raw_windows);
    }

    raw_windows
        .into_iter()
        .enumerate()
        .map(|(index, (byte_start, byte_end, chunk_str))| TextChunk {
            index,
            text: chunk_str,
            byte_start,
            byte_end,
        })
        .collect()
}

#[cfg(test)]
#[path = "chunker_tests.rs"]
mod tests;
