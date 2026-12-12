//! Zero-copy incremental streaming RESP2 & RESP3 frame decoder with fail-closed bounds.

use std::fmt;

use bytes::{Buf, BytesMut};

use super::parse::{
    BulkKind, ParsedSpan, PendingBulk, find_crlf, finish_bulk, is_resp_prefix, parse_len_header,
    parse_scalar_line, scan_inline,
};
use super::value::RespValue;

/// Maximum allowed byte length of a bulk string, bulk error, or verbatim string (`4 MiB`).
pub const MAX_BULK_BYTES: usize = 4 * 1024 * 1024;

/// Maximum allowed number of elements in an array, map, set, push, or inline command.
pub const MAX_ARRAY_LEN: usize = 1_024;

/// Maximum allowed byte length of a single line (inline command or simple/header line, `64 KiB`).
pub const MAX_INLINE_LINE_BYTES: usize = 64 * 1024;

/// Maximum allowed recursive nesting depth for aggregate frames.
pub const MAX_NESTING_DEPTH: usize = 8;

/// Maximum allowed total wire byte length of a single RESP frame (including all descendants).
pub const MAX_FRAME_BYTES: usize = MAX_BULK_BYTES + MAX_INLINE_LINE_BYTES;

/// Maximum allowed total decoded RESP nodes across all descendants in a single frame.
pub const MAX_FRAME_NODES: usize = 4_096;

/// Structured protocol decode error returned fail-closed before allocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RespDecodeError {
    /// Bulk payload length exceeded `MAX_BULK_BYTES`.
    BulkTooLarge { len: usize, max: usize },
    /// Aggregate length or inline argument count exceeded `MAX_ARRAY_LEN`.
    ArrayTooLarge { len: usize, max: usize },
    /// Header or inline line exceeded `MAX_INLINE_LINE_BYTES`.
    InlineLineTooLarge { len: usize, max: usize },
    /// Nested aggregate depth exceeded `MAX_NESTING_DEPTH`.
    NestingTooDeep { max: usize },
    /// Total frame wire size exceeded `MAX_FRAME_BYTES`.
    FrameTooLarge { len: usize, max: usize },
    /// Total decoded node count across all descendants exceeded `MAX_FRAME_NODES`.
    TooManyNodes { count: usize, max: usize },
    /// Malformed or negative length header (e.g. `< -1` or non-integer).
    InvalidLength(String),
    /// Missing or malformed `\r\n` terminator (including embedded `\r` or bare `\n`).
    InvalidCrlf,
    /// Invalid integer, double, or big-number payload.
    InvalidNumber(String),
    /// Invalid RESP3 boolean (`#t` or `#f` required).
    InvalidBoolean,
    /// Invalid RESP3 null (`_\r\n` required).
    InvalidNull,
    /// Invalid RESP3 verbatim string (requires `fmt3:data`).
    InvalidVerbatim,
    /// Unterminated quote or bad escape in an inline command.
    InvalidInlineSyntax(String),
}

impl fmt::Display for RespDecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BulkTooLarge { len, max } => {
                write!(f, "RESP bulk length {len} exceeds maximum {max} bytes")
            }
            Self::ArrayTooLarge { len, max } => {
                write!(f, "RESP aggregate length {len} exceeds maximum {max}")
            }
            Self::InlineLineTooLarge { len, max } => {
                write!(f, "RESP line length {len} exceeds maximum {max} bytes")
            }
            Self::NestingTooDeep { max } => {
                write!(f, "RESP nesting depth exceeds maximum {max}")
            }
            Self::FrameTooLarge { len, max } => {
                write!(f, "RESP frame size {len} exceeds maximum {max} bytes")
            }
            Self::TooManyNodes { count, max } => {
                write!(f, "RESP frame node count {count} exceeds maximum {max}")
            }
            Self::InvalidLength(detail) => write!(f, "invalid RESP length: {detail}"),
            Self::InvalidCrlf => write!(f, "invalid or missing CRLF terminator"),
            Self::InvalidNumber(detail) => write!(f, "invalid RESP number: {detail}"),
            Self::InvalidBoolean => write!(f, "invalid RESP3 boolean (expected #t or #f)"),
            Self::InvalidNull => write!(f, "invalid RESP3 null (expected _\\r\\n)"),
            Self::InvalidVerbatim => {
                write!(
                    f,
                    "invalid RESP3 verbatim string (expected 3-byte format + ':')"
                )
            }
            Self::InvalidInlineSyntax(detail) => write!(f, "invalid inline command: {detail}"),
        }
    }
}

impl std::error::Error for RespDecodeError {}

#[derive(Clone, Copy)]
enum AggregateKind {
    Array,
    Set,
    Push,
}

enum OpenContainer {
    Aggregate {
        kind: AggregateKind,
        remaining: usize,
        items: Vec<ParsedSpan>,
    },
    Map {
        remaining_pairs: usize,
        pending_key: Option<ParsedSpan>,
        pairs: Vec<(ParsedSpan, ParsedSpan)>,
    },
}

/// Incremental streaming RESP2/RESP3 frame decoder.
///
/// Retains parse progress across fragmented reads so previously parsed prefix
/// elements are never re-scanned or rebuilt, while enforcing per-frame byte
/// (`MAX_FRAME_BYTES`) and total node (`max_frame_nodes() <= MAX_FRAME_NODES`) budgets
/// before allocation.
pub struct RespDecoder {
    line_offset: usize,
    pos: usize,
    nodes_reserved: usize,
    max_nodes: usize,
    pending_bulk: Option<PendingBulk>,
    stack: Vec<OpenContainer>,
}

impl Default for RespDecoder {
    fn default() -> Self {
        Self {
            line_offset: 0,
            pos: 0,
            nodes_reserved: 0,
            max_nodes: MAX_FRAME_NODES,
            pending_bulk: None,
            stack: Vec::new(),
        }
    }
}

impl RespDecoder {
    /// Create a fresh incremental decoder.
    pub fn new() -> Self {
        Self::default()
    }

    /// Tighten (or restore) the per-frame decoded node budget, clamped to `1..=MAX_FRAME_NODES`.
    /// Inline commands count one node for the command array plus one per argument.
    pub fn set_max_frame_nodes(&mut self, max_nodes: usize) {
        self.max_nodes = max_nodes.clamp(1, MAX_FRAME_NODES);
    }

    /// Current per-frame decoded node budget.
    pub const fn max_frame_nodes(&self) -> usize {
        self.max_nodes
    }

    /// Reset all in-progress frame state (called automatically after completing a frame or on error).
    pub fn reset(&mut self) {
        self.line_offset = 0;
        self.pos = 0;
        self.nodes_reserved = 0;
        self.pending_bulk = None;
        self.stack.clear();
    }

    /// Decode the next complete RESP2, RESP3, or inline frame from `buf`.
    ///
    /// Returns `Ok(Some(value))` and advances `buf` by the exact consumed bytes.
    /// Returns `Ok(None)` when more bytes are required, preserving incremental progress.
    /// Returns `Err(RespDecodeError)` fail-closed before oversized allocation.
    pub fn decode(&mut self, buf: &mut BytesMut) -> Result<Option<RespValue>, RespDecodeError> {
        let res = self.decode_inner(buf);
        if res.is_err() {
            self.reset();
        }
        res
    }

    fn decode_inner(&mut self, buf: &mut BytesMut) -> Result<Option<RespValue>, RespDecodeError> {
        if self.pos == 0 && self.pending_bulk.is_none() && self.stack.is_empty() {
            while buf.starts_with(b"\r\n") {
                buf.advance(2);
            }
            if buf.is_empty() {
                return Ok(None);
            }
            if !is_resp_prefix(buf[0]) {
                let max_args = self.max_nodes.saturating_sub(1).min(MAX_ARRAY_LEN);
                let Some((span, consumed)) = scan_inline(buf, max_args, &mut self.line_offset)?
                else {
                    check_incomplete_frame_bound(buf.len())?;
                    return Ok(None);
                };
                let frame = buf.split_to(consumed).freeze();
                return Ok(Some(span.materialize(&frame)));
            }
            self.nodes_reserved = 1;
        }

        loop {
            if let Some(bulk) = self.pending_bulk.take() {
                let end_with_crlf = bulk.body_start + bulk.len + 2;
                if buf.len() < end_with_crlf {
                    self.pending_bulk = Some(bulk);
                    check_incomplete_frame_bound(buf.len())?;
                    return Ok(None);
                }
                let span = finish_bulk(buf, bulk)?;
                self.pos = end_with_crlf;
                if let Some(root) = self.push_completed(span) {
                    return Ok(Some(self.finish_frame(buf, root)));
                }
                continue;
            }

            if self.pos >= buf.len() {
                check_incomplete_frame_bound(buf.len())?;
                return Ok(None);
            }

            let tag = buf[self.pos];
            let Some((line_end, next_pos)) = find_crlf(buf, self.pos + 1, &mut self.line_offset)?
            else {
                check_incomplete_frame_bound(buf.len())?;
                return Ok(None);
            };
            if next_pos > MAX_FRAME_BYTES {
                return Err(RespDecodeError::FrameTooLarge {
                    len: next_pos,
                    max: MAX_FRAME_BYTES,
                });
            }
            let line = &buf[self.pos + 1..line_end];

            let completed = match tag {
                b'$' => match self.start_bulk(buf, line, next_pos, true, BulkKind::String)? {
                    Some(span) => Some(span),
                    None => {
                        check_incomplete_frame_bound(buf.len())?;
                        return Ok(None);
                    }
                },
                b'!' => match self.start_bulk(buf, line, next_pos, false, BulkKind::Error)? {
                    Some(span) => Some(span),
                    None => {
                        check_incomplete_frame_bound(buf.len())?;
                        return Ok(None);
                    }
                },
                b'=' => match self.start_bulk(buf, line, next_pos, false, BulkKind::Verbatim)? {
                    Some(span) => Some(span),
                    None => {
                        check_incomplete_frame_bound(buf.len())?;
                        return Ok(None);
                    }
                },
                b'*' => self.start_aggregate(line, next_pos, true, AggregateKind::Array)?,
                b'~' => self.start_aggregate(line, next_pos, false, AggregateKind::Set)?,
                b'>' => self.start_aggregate(line, next_pos, false, AggregateKind::Push)?,
                b'%' => self.start_map(line, next_pos)?,
                _ => {
                    let span = parse_scalar_line(tag, line, (self.pos + 1)..line_end)?;
                    self.pos = next_pos;
                    Some(span)
                }
            };

            if let Some(span) = completed
                && let Some(root) = self.push_completed(span)
            {
                return Ok(Some(self.finish_frame(buf, root)));
            }
        }
    }

    fn finish_frame(&mut self, buf: &mut BytesMut, root: ParsedSpan) -> RespValue {
        let consumed = self.pos;
        self.reset();
        let frame = buf.split_to(consumed).freeze();
        root.materialize(&frame)
    }

    fn reserve_nodes(&mut self, extra: usize) -> Result<(), RespDecodeError> {
        let Some(total) = self.nodes_reserved.checked_add(extra) else {
            return Err(RespDecodeError::TooManyNodes {
                count: usize::MAX,
                max: self.max_nodes,
            });
        };
        if total > self.max_nodes {
            return Err(RespDecodeError::TooManyNodes {
                count: total,
                max: self.max_nodes,
            });
        }
        self.nodes_reserved = total;
        Ok(())
    }

    fn start_bulk(
        &mut self,
        data: &[u8],
        header: &[u8],
        body_start: usize,
        allow_null: bool,
        kind: BulkKind,
    ) -> Result<Option<ParsedSpan>, RespDecodeError> {
        let Some(len) = parse_len_header(header, allow_null)? else {
            self.pos = body_start;
            return Ok(Some(ParsedSpan::Null));
        };
        if len > MAX_BULK_BYTES {
            return Err(RespDecodeError::BulkTooLarge {
                len,
                max: MAX_BULK_BYTES,
            });
        }
        if matches!(kind, BulkKind::Verbatim) && len < 4 {
            return Err(RespDecodeError::InvalidVerbatim);
        }
        let Some(end_with_crlf) = body_start.checked_add(len).and_then(|v| v.checked_add(2)) else {
            return Err(RespDecodeError::FrameTooLarge {
                len: usize::MAX,
                max: MAX_FRAME_BYTES,
            });
        };
        if end_with_crlf > MAX_FRAME_BYTES {
            return Err(RespDecodeError::FrameTooLarge {
                len: end_with_crlf,
                max: MAX_FRAME_BYTES,
            });
        }
        let bulk = PendingBulk {
            kind,
            body_start,
            len,
        };
        if data.len() < end_with_crlf {
            self.pos = body_start;
            self.pending_bulk = Some(bulk);
            return Ok(None);
        }
        let span = finish_bulk(data, bulk)?;
        self.pos = end_with_crlf;
        Ok(Some(span))
    }

    fn start_aggregate(
        &mut self,
        header: &[u8],
        next_pos: usize,
        allow_null: bool,
        kind: AggregateKind,
    ) -> Result<Option<ParsedSpan>, RespDecodeError> {
        let Some(count) = parse_len_header(header, allow_null)? else {
            self.pos = next_pos;
            return Ok(Some(ParsedSpan::NullArray));
        };
        if count > MAX_ARRAY_LEN {
            return Err(RespDecodeError::ArrayTooLarge {
                len: count,
                max: MAX_ARRAY_LEN,
            });
        }
        if self.stack.len() + 1 > MAX_NESTING_DEPTH {
            return Err(RespDecodeError::NestingTooDeep {
                max: MAX_NESTING_DEPTH,
            });
        }
        self.reserve_nodes(count)?;
        self.pos = next_pos;
        if count == 0 {
            let span = match kind {
                AggregateKind::Array => ParsedSpan::Array(Vec::new()),
                AggregateKind::Set => ParsedSpan::Set(Vec::new()),
                AggregateKind::Push => ParsedSpan::Push(Vec::new()),
            };
            return Ok(Some(span));
        }
        self.stack.push(OpenContainer::Aggregate {
            kind,
            remaining: count,
            items: Vec::new(),
        });
        Ok(None)
    }

    fn start_map(
        &mut self,
        header: &[u8],
        next_pos: usize,
    ) -> Result<Option<ParsedSpan>, RespDecodeError> {
        let Some(count) = parse_len_header(header, false)? else {
            return Err(RespDecodeError::InvalidLength("-1".to_owned()));
        };
        if count > MAX_ARRAY_LEN {
            return Err(RespDecodeError::ArrayTooLarge {
                len: count,
                max: MAX_ARRAY_LEN,
            });
        }
        if self.stack.len() + 1 > MAX_NESTING_DEPTH {
            return Err(RespDecodeError::NestingTooDeep {
                max: MAX_NESTING_DEPTH,
            });
        }
        let child_nodes = count.saturating_mul(2);
        self.reserve_nodes(child_nodes)?;
        self.pos = next_pos;
        if count == 0 {
            return Ok(Some(ParsedSpan::Map(Vec::new())));
        }
        self.stack.push(OpenContainer::Map {
            remaining_pairs: count,
            pending_key: None,
            pairs: Vec::new(),
        });
        Ok(None)
    }

    fn push_completed(&mut self, mut span: ParsedSpan) -> Option<ParsedSpan> {
        loop {
            let Some(top) = self.stack.last_mut() else {
                return Some(span);
            };
            match top {
                OpenContainer::Aggregate {
                    remaining, items, ..
                } => {
                    items.push(span);
                    *remaining -= 1;
                    if *remaining > 0 {
                        return None;
                    }
                    let Some(OpenContainer::Aggregate { kind, items, .. }) = self.stack.pop()
                    else {
                        unreachable!();
                    };
                    span = match kind {
                        AggregateKind::Array => ParsedSpan::Array(items),
                        AggregateKind::Set => ParsedSpan::Set(items),
                        AggregateKind::Push => ParsedSpan::Push(items),
                    };
                }
                OpenContainer::Map {
                    remaining_pairs,
                    pending_key,
                    pairs,
                } => {
                    if let Some(key) = pending_key.take() {
                        pairs.push((key, span));
                        *remaining_pairs -= 1;
                        if *remaining_pairs > 0 {
                            return None;
                        }
                        let Some(OpenContainer::Map { pairs, .. }) = self.stack.pop() else {
                            unreachable!();
                        };
                        span = ParsedSpan::Map(pairs);
                    } else {
                        *pending_key = Some(span);
                        return None;
                    }
                }
            }
        }
    }
}

/// Decode a single complete RESP2, RESP3, or inline command frame from `buf`.
///
/// For streaming connections receiving fragmented frames, prefer [`RespDecoder`]
/// so partial prefix progress is preserved across reads without re-scanning.
pub fn decode_frame(buf: &mut BytesMut) -> Result<Option<RespValue>, RespDecodeError> {
    RespDecoder::new().decode(buf)
}

fn check_incomplete_frame_bound(buf_len: usize) -> Result<(), RespDecodeError> {
    if buf_len > MAX_FRAME_BYTES {
        return Err(RespDecodeError::FrameTooLarge {
            len: buf_len,
            max: MAX_FRAME_BYTES,
        });
    }
    Ok(())
}
