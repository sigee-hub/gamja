//! Low-level RESP line, scalar, bulk, and inline frame parsing helpers.

use std::ops::Range;

use bytes::Bytes;

use super::decoder::{MAX_FRAME_BYTES, MAX_INLINE_LINE_BYTES, RespDecodeError};
use super::value::RespValue;

pub(crate) enum ParsedSpan {
    SimpleString(Range<usize>),
    SimpleError(Range<usize>),
    Integer(i64),
    BulkString(Range<usize>),
    Null,
    NullArray,
    Array(Vec<ParsedSpan>),
    Boolean(bool),
    Double(f64),
    BigNumber(Range<usize>),
    BulkError(Range<usize>),
    VerbatimString { format: [u8; 3], data: Range<usize> },
    Map(Vec<(ParsedSpan, ParsedSpan)>),
    Set(Vec<ParsedSpan>),
    Push(Vec<ParsedSpan>),
    InlineArgs(Vec<InlineArg>),
}

pub(crate) enum InlineArg {
    Slice(Range<usize>),
    Owned(Vec<u8>),
}

impl ParsedSpan {
    pub(crate) fn materialize(self, frame: &Bytes) -> RespValue {
        match self {
            Self::SimpleString(r) => RespValue::SimpleString(frame.slice(r)),
            Self::SimpleError(r) => RespValue::SimpleError(frame.slice(r)),
            Self::Integer(n) => RespValue::Integer(n),
            Self::BulkString(r) => RespValue::BulkString(frame.slice(r)),
            Self::Null => RespValue::Null,
            Self::NullArray => RespValue::NullArray,
            Self::Array(items) => {
                RespValue::Array(items.into_iter().map(|s| s.materialize(frame)).collect())
            }
            Self::Boolean(b) => RespValue::Boolean(b),
            Self::Double(d) => RespValue::Double(d),
            Self::BigNumber(r) => RespValue::BigNumber(frame.slice(r)),
            Self::BulkError(r) => RespValue::BulkError(frame.slice(r)),
            Self::VerbatimString { format, data } => RespValue::VerbatimString {
                format,
                data: frame.slice(data),
            },
            Self::Map(pairs) => RespValue::Map(
                pairs
                    .into_iter()
                    .map(|(k, v)| (k.materialize(frame), v.materialize(frame)))
                    .collect(),
            ),
            Self::Set(items) => {
                RespValue::Set(items.into_iter().map(|s| s.materialize(frame)).collect())
            }
            Self::Push(items) => {
                RespValue::Push(items.into_iter().map(|s| s.materialize(frame)).collect())
            }
            Self::InlineArgs(args) => RespValue::Array(
                args.into_iter()
                    .map(|a| match a {
                        InlineArg::Slice(r) => RespValue::BulkString(frame.slice(r)),
                        InlineArg::Owned(v) => RespValue::BulkString(Bytes::from(v)),
                    })
                    .collect(),
            ),
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) enum BulkKind {
    String,
    Error,
    Verbatim,
}

pub(crate) struct PendingBulk {
    pub kind: BulkKind,
    pub body_start: usize,
    pub len: usize,
}

pub(crate) fn is_resp_prefix(b: u8) -> bool {
    matches!(
        b,
        b'+' | b'-'
            | b':'
            | b'$'
            | b'*'
            | b'_'
            | b'#'
            | b','
            | b'('
            | b'!'
            | b'='
            | b'%'
            | b'~'
            | b'>'
    )
}

/// Find `\r\n` starting at `pos`, enforcing `MAX_INLINE_LINE_BYTES`, `MAX_FRAME_BYTES`,
/// and rejecting bare `\n` or embedded `\r` not immediately followed by `\n`.
pub(crate) fn find_crlf(
    data: &[u8],
    pos: usize,
    offset: &mut usize,
) -> Result<Option<(usize, usize)>, RespDecodeError> {
    let slice = &data[pos..];
    let limit = slice.len().min(MAX_INLINE_LINE_BYTES + 2);
    // Offset is relative to this line so length limits still include prior chunks.
    for i in *offset..limit {
        match slice[i] {
            b'\r' => {
                if i + 1 < slice.len() {
                    if slice[i + 1] != b'\n' {
                        return Err(RespDecodeError::InvalidCrlf);
                    }
                    if i > MAX_INLINE_LINE_BYTES {
                        return Err(RespDecodeError::InlineLineTooLarge {
                            len: i,
                            max: MAX_INLINE_LINE_BYTES,
                        });
                    }
                    let next_pos = pos + i + 2;
                    if next_pos > MAX_FRAME_BYTES {
                        return Err(RespDecodeError::FrameTooLarge {
                            len: next_pos,
                            max: MAX_FRAME_BYTES,
                        });
                    }
                    *offset = 0;
                    return Ok(Some((pos + i, next_pos)));
                }
                if i > MAX_INLINE_LINE_BYTES {
                    return Err(RespDecodeError::InlineLineTooLarge {
                        len: i,
                        max: MAX_INLINE_LINE_BYTES,
                    });
                }
                *offset = i; // Recheck the trailing CR when LF arrives.
                return Ok(None);
            }
            b'\n' => return Err(RespDecodeError::InvalidCrlf),
            _ => {}
        }
    }
    if slice.len() > MAX_INLINE_LINE_BYTES + 1 {
        return Err(RespDecodeError::InlineLineTooLarge {
            len: slice.len(),
            max: MAX_INLINE_LINE_BYTES,
        });
    }
    *offset = limit;
    Ok(None)
}

pub(crate) fn parse_i64_line(bytes: &[u8]) -> Result<i64, RespDecodeError> {
    let s = std::str::from_utf8(bytes)
        .map_err(|_| RespDecodeError::InvalidNumber("non-UTF-8 integer".to_owned()))?;
    s.parse::<i64>()
        .map_err(|_| RespDecodeError::InvalidNumber(s.to_owned()))
}

pub(crate) fn parse_len_header(
    bytes: &[u8],
    allow_null: bool,
) -> Result<Option<usize>, RespDecodeError> {
    let s = std::str::from_utf8(bytes)
        .map_err(|_| RespDecodeError::InvalidLength("non-UTF-8 length".to_owned()))?;
    let n = s
        .parse::<i64>()
        .map_err(|_| RespDecodeError::InvalidLength(s.to_owned()))?;
    if n == -1 && allow_null {
        return Ok(None);
    }
    if n < 0 {
        return Err(RespDecodeError::InvalidLength(s.to_owned()));
    }
    usize::try_from(n)
        .map(Some)
        .map_err(|_| RespDecodeError::InvalidLength(s.to_owned()))
}

pub(crate) fn parse_scalar_line(
    tag: u8,
    line: &[u8],
    range: Range<usize>,
) -> Result<ParsedSpan, RespDecodeError> {
    match tag {
        b'+' => Ok(ParsedSpan::SimpleString(range)),
        b'-' => Ok(ParsedSpan::SimpleError(range)),
        b':' => Ok(ParsedSpan::Integer(parse_i64_line(line)?)),
        b'_' => {
            if !line.is_empty() {
                return Err(RespDecodeError::InvalidNull);
            }
            Ok(ParsedSpan::Null)
        }
        b'#' => match line {
            b"t" => Ok(ParsedSpan::Boolean(true)),
            b"f" => Ok(ParsedSpan::Boolean(false)),
            _ => Err(RespDecodeError::InvalidBoolean),
        },
        b',' => {
            let s = std::str::from_utf8(line)
                .map_err(|_| RespDecodeError::InvalidNumber("non-UTF-8 double".to_owned()))?;
            let val = match s {
                "inf" => f64::INFINITY,
                "-inf" => f64::NEG_INFINITY,
                "nan" => f64::NAN,
                _ => s
                    .parse::<f64>()
                    .map_err(|_| RespDecodeError::InvalidNumber(s.to_owned()))?,
            };
            Ok(ParsedSpan::Double(val))
        }
        b'(' => {
            let digits = line.strip_prefix(b"-").unwrap_or(line);
            if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
                return Err(RespDecodeError::InvalidNumber(
                    "malformed big number".to_owned(),
                ));
            }
            Ok(ParsedSpan::BigNumber(range))
        }
        _ => Err(RespDecodeError::InvalidLength(format!(
            "unexpected RESP type byte 0x{tag:02x}"
        ))),
    }
}

pub(crate) fn finish_bulk(data: &[u8], bulk: PendingBulk) -> Result<ParsedSpan, RespDecodeError> {
    let body_end = bulk.body_start + bulk.len;
    if &data[body_end..body_end + 2] != b"\r\n" {
        return Err(RespDecodeError::InvalidCrlf);
    }
    let span = match bulk.kind {
        BulkKind::String => ParsedSpan::BulkString(bulk.body_start..body_end),
        BulkKind::Error => ParsedSpan::BulkError(bulk.body_start..body_end),
        BulkKind::Verbatim => {
            if data[bulk.body_start + 3] != b':' {
                return Err(RespDecodeError::InvalidVerbatim);
            }
            let format = [
                data[bulk.body_start],
                data[bulk.body_start + 1],
                data[bulk.body_start + 2],
            ];
            ParsedSpan::VerbatimString {
                format,
                data: (bulk.body_start + 4)..body_end,
            }
        }
    };
    Ok(span)
}

pub(crate) fn scan_inline(
    data: &[u8],
    max_args: usize,
    offset: &mut usize,
) -> Result<Option<(ParsedSpan, usize)>, RespDecodeError> {
    let Some((line_end, next_pos)) = find_crlf(data, 0, offset)? else {
        return Ok(None);
    };
    let line = &data[..line_end];
    let mut args = Vec::new();
    let mut i = 0;
    while i < line.len() {
        while i < line.len() && line[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= line.len() {
            break;
        }
        if args.len() >= max_args {
            return Err(RespDecodeError::ArrayTooLarge {
                len: args.len() + 1,
                max: max_args,
            });
        }
        if line[i] == b'"' {
            i += 1;
            let mut out = Vec::new();
            let mut closed = false;
            while i < line.len() {
                let b = line[i];
                if b == b'"' {
                    i += 1;
                    closed = true;
                    break;
                }
                if b == b'\\' {
                    i += 1;
                    if i >= line.len() {
                        return Err(RespDecodeError::InvalidInlineSyntax(
                            "trailing backslash in double-quoted string".to_owned(),
                        ));
                    }
                    let esc = match line[i] {
                        b'n' => b'\n',
                        b'r' => b'\r',
                        b't' => b'\t',
                        other => other,
                    };
                    out.push(esc);
                    i += 1;
                } else {
                    out.push(b);
                    i += 1;
                }
            }
            if !closed {
                return Err(RespDecodeError::InvalidInlineSyntax(
                    "unterminated double quote".to_owned(),
                ));
            }
            args.push(InlineArg::Owned(out));
        } else if line[i] == b'\'' {
            i += 1;
            let start = i;
            while i < line.len() && line[i] != b'\'' {
                i += 1;
            }
            if i >= line.len() {
                return Err(RespDecodeError::InvalidInlineSyntax(
                    "unterminated single quote".to_owned(),
                ));
            }
            args.push(InlineArg::Slice(start..i));
            i += 1;
        } else {
            let start = i;
            while i < line.len() && !line[i].is_ascii_whitespace() {
                i += 1;
            }
            args.push(InlineArg::Slice(start..i));
        }
    }
    Ok(Some((ParsedSpan::InlineArgs(args), next_pos)))
}
