//! RESP2 and RESP3 wire frame encoder.

use std::fmt::Write as _;

use bytes::{BufMut, Bytes, BytesMut};

use super::value::{RespValue, RespVersion};

/// Encode a `RespValue` into `out` using the negotiated `RespVersion`.
pub fn encode_frame(value: &RespValue, version: RespVersion, out: &mut BytesMut) {
    match value {
        RespValue::SimpleString(s) => {
            out.put_u8(b'+');
            write_single_line(s, out);
            out.put_slice(b"\r\n");
        }
        RespValue::SimpleError(e) => {
            out.put_u8(b'-');
            write_single_line(e, out);
            out.put_slice(b"\r\n");
        }
        RespValue::Integer(n) => {
            out.put_u8(b':');
            let _ = write!(out, "{n}");
            out.put_slice(b"\r\n");
        }
        RespValue::BulkString(b) => encode_bulk(b, out),
        RespValue::Null => match version {
            RespVersion::Resp2 => out.put_slice(b"$-1\r\n"),
            RespVersion::Resp3 => out.put_slice(b"_\r\n"),
        },
        RespValue::NullArray => match version {
            RespVersion::Resp2 => out.put_slice(b"*-1\r\n"),
            RespVersion::Resp3 => out.put_slice(b"_\r\n"),
        },
        RespValue::Array(items) => {
            out.put_u8(b'*');
            let _ = write!(out, "{}", items.len());
            out.put_slice(b"\r\n");
            for item in items {
                encode_frame(item, version, out);
            }
        }
        RespValue::Boolean(b) => match version {
            RespVersion::Resp2 => {
                out.put_slice(if *b { b":1\r\n" } else { b":0\r\n" });
            }
            RespVersion::Resp3 => {
                out.put_slice(if *b { b"#t\r\n" } else { b"#f\r\n" });
            }
        },
        RespValue::Double(d) => match version {
            RespVersion::Resp2 => {
                let s = format_resp_double(*d);
                encode_bulk(s.as_bytes(), out);
            }
            RespVersion::Resp3 => {
                out.put_u8(b',');
                out.put_slice(format_resp_double(*d).as_bytes());
                out.put_slice(b"\r\n");
            }
        },
        RespValue::BigNumber(n) => match version {
            RespVersion::Resp2 => encode_bulk(n, out),
            RespVersion::Resp3 => {
                out.put_u8(b'(');
                write_single_line(n, out);
                out.put_slice(b"\r\n");
            }
        },
        RespValue::BulkError(e) => match version {
            RespVersion::Resp2 => {
                out.put_u8(b'-');
                write_single_line(e, out);
                out.put_slice(b"\r\n");
            }
            RespVersion::Resp3 => {
                out.put_u8(b'!');
                let _ = write!(out, "{}", e.len());
                out.put_slice(b"\r\n");
                out.put_slice(e);
                out.put_slice(b"\r\n");
            }
        },
        RespValue::VerbatimString { format, data } => match version {
            RespVersion::Resp2 => encode_bulk(data, out),
            RespVersion::Resp3 => {
                out.put_u8(b'=');
                let _ = write!(out, "{}", 4 + data.len());
                out.put_slice(b"\r\n");
                out.put_slice(format);
                out.put_u8(b':');
                out.put_slice(data);
                out.put_slice(b"\r\n");
            }
        },
        RespValue::Map(pairs) => match version {
            RespVersion::Resp2 => {
                out.put_u8(b'*');
                let _ = write!(out, "{}", pairs.len() * 2);
                out.put_slice(b"\r\n");
                for (k, v) in pairs {
                    encode_frame(k, version, out);
                    encode_frame(v, version, out);
                }
            }
            RespVersion::Resp3 => {
                out.put_u8(b'%');
                let _ = write!(out, "{}", pairs.len());
                out.put_slice(b"\r\n");
                for (k, v) in pairs {
                    encode_frame(k, version, out);
                    encode_frame(v, version, out);
                }
            }
        },
        RespValue::Set(items) => {
            out.put_u8(match version {
                RespVersion::Resp2 => b'*',
                RespVersion::Resp3 => b'~',
            });
            let _ = write!(out, "{}", items.len());
            out.put_slice(b"\r\n");
            for item in items {
                encode_frame(item, version, out);
            }
        }
        RespValue::Push(items) => {
            out.put_u8(match version {
                RespVersion::Resp2 => b'*',
                RespVersion::Resp3 => b'>',
            });
            let _ = write!(out, "{}", items.len());
            out.put_slice(b"\r\n");
            for item in items {
                encode_frame(item, version, out);
            }
        }
    }
}

/// Exact wire byte length [`encode_frame`] produces for `value` under `version`,
/// computed without allocating (used for strict outbound byte budgets).
pub fn encoded_len(value: &RespValue, version: RespVersion) -> usize {
    match value {
        RespValue::SimpleString(s) | RespValue::SimpleError(s) => 3 + s.len(),
        RespValue::Integer(n) => 3 + decimal_len_i64(*n),
        RespValue::BulkString(b) => bulk_len(b.len()),
        RespValue::Null | RespValue::NullArray => match version {
            RespVersion::Resp2 => 5,
            RespVersion::Resp3 => 3,
        },
        RespValue::Array(items) | RespValue::Set(items) | RespValue::Push(items) => {
            aggregate_header_len(items.len())
                + items
                    .iter()
                    .map(|item| encoded_len(item, version))
                    .sum::<usize>()
        }
        RespValue::Boolean(_) => 4,
        RespValue::Double(d) => {
            let text = format_resp_double(*d).len();
            match version {
                RespVersion::Resp2 => bulk_len(text),
                RespVersion::Resp3 => 3 + text,
            }
        }
        RespValue::BigNumber(n) => match version {
            RespVersion::Resp2 => bulk_len(n.len()),
            RespVersion::Resp3 => 3 + n.len(),
        },
        RespValue::BulkError(e) => match version {
            RespVersion::Resp2 => 3 + e.len(),
            RespVersion::Resp3 => bulk_len(e.len()),
        },
        RespValue::VerbatimString { data, .. } => match version {
            RespVersion::Resp2 => bulk_len(data.len()),
            RespVersion::Resp3 => bulk_len(4 + data.len()),
        },
        RespValue::Map(pairs) => {
            let header = map_header_len(pairs.len(), version);
            header
                + pairs
                    .iter()
                    .map(|(k, v)| encoded_len(k, version) + encoded_len(v, version))
                    .sum::<usize>()
        }
    }
}

const fn decimal_len_usize(mut n: usize) -> usize {
    let mut len = 1;
    while n >= 10 {
        n /= 10;
        len += 1;
    }
    len
}

const fn decimal_len_i64(n: i64) -> usize {
    let sign = if n < 0 { 1 } else { 0 };
    sign + decimal_len_usize(n.unsigned_abs() as usize)
}

/// `$<len>\r\n<data>\r\n`
const fn bulk_len(data_len: usize) -> usize {
    1 + decimal_len_usize(data_len) + 2 + data_len + 2
}

pub(crate) fn map_header_len(count: usize, version: RespVersion) -> usize {
    aggregate_header_len(match version {
        RespVersion::Resp2 => count.saturating_mul(2),
        RespVersion::Resp3 => count,
    })
}

/// `<tag><count>\r\n`
pub(crate) const fn aggregate_header_len(count: usize) -> usize {
    1 + decimal_len_usize(count) + 2
}

/// Convenience helper returning an encoded `Bytes` buffer.
pub fn encode_to_bytes(value: &RespValue, version: RespVersion) -> Bytes {
    let mut out = BytesMut::new();
    encode_frame(value, version, &mut out);
    out.freeze()
}

fn write_single_line(data: &[u8], out: &mut BytesMut) {
    for &byte in data {
        if byte == b'\r' || byte == b'\n' {
            out.put_u8(b' ');
        } else {
            out.put_u8(byte);
        }
    }
}

fn encode_bulk(data: &[u8], out: &mut BytesMut) {
    out.put_u8(b'$');
    let _ = write!(out, "{}", data.len());
    out.put_slice(b"\r\n");
    out.put_slice(data);
    out.put_slice(b"\r\n");
}

fn format_resp_double(d: f64) -> String {
    if d.is_nan() {
        "nan".to_owned()
    } else if d == f64::INFINITY {
        "inf".to_owned()
    } else if d == f64::NEG_INFINITY {
        "-inf".to_owned()
    } else if d == 0.0 {
        // Normalize -0.0 to "0"
        "0".to_owned()
    } else {
        d.to_string()
    }
}
