//! Comprehensive tests for the zero-copy streaming RESP2 & RESP3 codec.

use bytes::{Bytes, BytesMut};
use kvstore::resp::{
    MAX_ARRAY_LEN, MAX_BULK_BYTES, MAX_INLINE_LINE_BYTES, MAX_NESTING_DEPTH, RespDecodeError,
    RespDecoder, RespValue, RespVersion, decode_frame, encode_frame, encode_to_bytes, encoded_len,
};

fn decode_all(raw: &[u8]) -> Result<Vec<RespValue>, RespDecodeError> {
    let mut buf = BytesMut::from(raw);
    let mut out = Vec::new();
    while let Some(v) = decode_frame(&mut buf)? {
        out.push(v);
    }
    assert!(buf.is_empty(), "leftover bytes: {:?}", &buf[..]);
    Ok(out)
}

#[test]
fn resp2_and_resp3_roundtrip_all_types() {
    let samples = vec![
        RespValue::ok(),
        RespValue::error("ERR boom"),
        RespValue::integer(-42),
        RespValue::bulk("hello\r\nworld"),
        RespValue::Null,
        RespValue::Boolean(true),
        RespValue::Boolean(false),
        RespValue::Double(3.25),
        RespValue::Double(f64::INFINITY),
        RespValue::Double(f64::NEG_INFINITY),
        RespValue::BigNumber(Bytes::from_static(b"123456789012345678901234567890")),
        RespValue::BulkError(Bytes::from_static(b"SYNTAX bad token")),
        RespValue::VerbatimString {
            format: *b"txt",
            data: Bytes::from_static(b"verbatim payload"),
        },
        RespValue::Array(vec![RespValue::bulk("a"), RespValue::integer(1)]),
        RespValue::Map(vec![
            (RespValue::bulk("k1"), RespValue::integer(10)),
            (RespValue::bulk("k2"), RespValue::Boolean(true)),
        ]),
        RespValue::Set(vec![RespValue::bulk("m1"), RespValue::bulk("m2")]),
        RespValue::Push(vec![RespValue::bulk("pubsub"), RespValue::bulk("msg")]),
    ];

    // RESP3 preserves every variant exactly.
    for val in &samples {
        let wire = encode_to_bytes(val, RespVersion::Resp3);
        let decoded = decode_all(&wire);
        assert_eq!(decoded, Ok(vec![val.clone()]));
    }

    // RESP3 NaN round-trips as NaN.
    let nan_wire = encode_to_bytes(&RespValue::Double(f64::NAN), RespVersion::Resp3);
    assert_eq!(nan_wire.as_ref(), b",nan\r\n");
    let mut buf = BytesMut::from(nan_wire.as_ref());
    match decode_frame(&mut buf) {
        Ok(Some(RespValue::Double(d))) => assert!(d.is_nan()),
        other => panic!("expected Double(NaN), got {other:?}"),
    }

    // RESP2 downgrades RESP3-only types cleanly.
    assert_eq!(
        encode_to_bytes(&RespValue::Null, RespVersion::Resp2).as_ref(),
        b"$-1\r\n"
    );
    assert_eq!(
        encode_to_bytes(&RespValue::NullArray, RespVersion::Resp2).as_ref(),
        b"*-1\r\n"
    );
    assert_eq!(
        encode_to_bytes(&RespValue::Boolean(true), RespVersion::Resp2).as_ref(),
        b":1\r\n"
    );
    assert_eq!(
        encode_to_bytes(&RespValue::Boolean(false), RespVersion::Resp2).as_ref(),
        b":0\r\n"
    );
    assert_eq!(
        encode_to_bytes(
            &RespValue::Map(vec![(RespValue::bulk("k"), RespValue::bulk("v"))]),
            RespVersion::Resp2
        )
        .as_ref(),
        b"*2\r\n$1\r\nk\r\n$1\r\nv\r\n"
    );
    assert_eq!(
        encode_to_bytes(
            &RespValue::Set(vec![RespValue::bulk("x")]),
            RespVersion::Resp2
        )
        .as_ref(),
        b"*1\r\n$1\r\nx\r\n"
    );
}

#[test]
fn streaming_byte_by_byte_and_pipelined_frames() {
    let mut wire = BytesMut::new();
    encode_frame(
        &RespValue::Array(vec![
            RespValue::bulk("SET"),
            RespValue::bulk("k1"),
            RespValue::bulk("v1"),
        ]),
        RespVersion::Resp2,
        &mut wire,
    );
    wire.extend_from_slice(b"PING\r\n");
    wire.extend_from_slice(b"\r\n");
    wire.extend_from_slice(b"SET \"my key\" 'my val'\r\n");

    // Feed 1 byte at a time to prove streaming completeness & zero data loss.
    let mut stream = BytesMut::new();
    let mut frames = Vec::new();
    for &b in wire.as_ref() {
        stream.extend_from_slice(&[b]);
        while let Ok(Some(frame)) = decode_frame(&mut stream) {
            frames.push(frame);
        }
    }
    assert!(stream.is_empty());
    assert_eq!(frames.len(), 3);
    assert_eq!(
        frames[0],
        RespValue::Array(vec![
            RespValue::bulk("SET"),
            RespValue::bulk("k1"),
            RespValue::bulk("v1"),
        ])
    );
    assert_eq!(frames[1], RespValue::Array(vec![RespValue::bulk("PING")]));
    assert_eq!(
        frames[2],
        RespValue::Array(vec![
            RespValue::bulk("SET"),
            RespValue::bulk("my key"),
            RespValue::bulk("my val"),
        ])
    );
}

#[test]
fn fail_closed_bounds_before_allocation() {
    // Bulk > 4 MiB rejected immediately from header alone (without needing payload bytes!).
    let mut buf = BytesMut::from(format!("${}\r\n", MAX_BULK_BYTES + 1).as_bytes());
    assert_eq!(
        decode_frame(&mut buf),
        Err(RespDecodeError::BulkTooLarge {
            len: MAX_BULK_BYTES + 1,
            max: MAX_BULK_BYTES,
        })
    );

    // Array > 1024 rejected immediately from header alone.
    let mut buf = BytesMut::from(format!("*{}\r\n", MAX_ARRAY_LEN + 1).as_bytes());
    assert_eq!(
        decode_frame(&mut buf),
        Err(RespDecodeError::ArrayTooLarge {
            len: MAX_ARRAY_LEN + 1,
            max: MAX_ARRAY_LEN,
        })
    );

    // Map > 1024 rejected immediately.
    let mut buf = BytesMut::from(format!("%{}\r\n", MAX_ARRAY_LEN + 1).as_bytes());
    assert_eq!(
        decode_frame(&mut buf),
        Err(RespDecodeError::ArrayTooLarge {
            len: MAX_ARRAY_LEN + 1,
            max: MAX_ARRAY_LEN,
        })
    );

    // Inline line > 64 KiB rejected even BEFORE \r\n arrives.
    let mut buf = BytesMut::from(vec![b'A'; MAX_INLINE_LINE_BYTES + 2].as_slice());
    assert!(matches!(
        decode_frame(&mut buf),
        Err(RespDecodeError::InlineLineTooLarge {
            max: MAX_INLINE_LINE_BYTES,
            ..
        })
    ));

    // Inline arg count > MAX_ARRAY_LEN rejected.
    let mut line = String::new();
    for i in 0..=MAX_ARRAY_LEN {
        if i > 0 {
            line.push(' ');
        }
        line.push('a');
    }
    line.push_str("\r\n");
    let mut buf = BytesMut::from(line.as_bytes());
    assert_eq!(
        decode_frame(&mut buf),
        Err(RespDecodeError::ArrayTooLarge {
            len: MAX_ARRAY_LEN + 1,
            max: MAX_ARRAY_LEN,
        })
    );

    // Nesting depth > MAX_NESTING_DEPTH rejected.
    let mut nested = String::new();
    for _ in 0..=MAX_NESTING_DEPTH {
        nested.push_str("*1\r\n");
    }
    nested.push_str(":1\r\n");
    let mut buf = BytesMut::from(nested.as_bytes());
    assert_eq!(
        decode_frame(&mut buf),
        Err(RespDecodeError::NestingTooDeep {
            max: MAX_NESTING_DEPTH,
        })
    );
}

#[test]
fn malformed_and_corrupted_frames_rejected() {
    let cases: &[&[u8]] = &[
        b"$-2\r\n",
        b"*-2\r\n",
        b"!-1\r\n",
        b"%-1\r\n",
        b"~-1\r\n",
        b">-1\r\n",
        b"$abc\r\n",
        b"$3\r\nabcXX", // missing \r\n after bulk
        b"+OK\n",       // bare \n without \r
        b"#x\r\n",      // invalid bool
        b"_extra\r\n",  // invalid null
        b"=3\r\nabc\r\n",
        b"=5\r\ntxtX!\r\n",
        b"(notnum\r\n",
        b"SET \"unterminated\r\n",
        b"SET 'unterminated\r\n",
    ];
    for raw in cases {
        let mut buf = BytesMut::from(*raw);
        assert!(
            decode_frame(&mut buf).is_err(),
            "expected error for malformed input {:?}",
            String::from_utf8_lossy(raw)
        );
    }
}

#[test]
fn encoded_len_matches_wire_bytes_for_every_variant_and_version() {
    let nested = RespValue::Array(vec![
        RespValue::Integer(i64::MIN),
        RespValue::Integer(0),
        RespValue::Integer(1_234_567),
        RespValue::Null,
        RespValue::NullArray,
        RespValue::BulkString(Bytes::from(vec![b'x'; 1_000])),
    ]);
    let samples = vec![
        RespValue::SimpleString(Bytes::from_static(b"OK")),
        RespValue::SimpleError(Bytes::from_static(b"ERR boom")),
        RespValue::Integer(-42),
        RespValue::BulkString(Bytes::new()),
        RespValue::Null,
        RespValue::NullArray,
        RespValue::Boolean(true),
        RespValue::Boolean(false),
        RespValue::Double(1.5),
        RespValue::Double(f64::INFINITY),
        RespValue::Double(f64::NEG_INFINITY),
        RespValue::Double(f64::NAN),
        RespValue::BigNumber(Bytes::from_static(
            b"3492890328409238509324850943850943825024385",
        )),
        RespValue::BulkError(Bytes::from_static(b"SYNTAX invalid")),
        RespValue::VerbatimString {
            format: *b"txt",
            data: Bytes::from_static(b"Some string"),
        },
        RespValue::Map(vec![(RespValue::bulk("k"), nested.clone())]),
        RespValue::Set(vec![RespValue::bulk("a"), RespValue::Integer(7)]),
        RespValue::Push(vec![
            RespValue::bulk("pmessage"),
            RespValue::bulk("orders.*"),
            RespValue::bulk("orders.created"),
            RespValue::BulkString(Bytes::from(vec![0u8; 70_000])),
        ]),
        nested,
    ];
    for value in &samples {
        for version in [RespVersion::Resp2, RespVersion::Resp3] {
            assert_eq!(
                encoded_len(value, version),
                encode_to_bytes(value, version).len(),
                "{value:?} {version:?}"
            );
        }
    }
}

#[test]
fn fragmented_limit_lines_resume_and_reset() {
    let mut decoder = RespDecoder::new();
    let mut buf = BytesMut::new();
    for typed in [false, true] {
        let body = Bytes::from(vec![b'z'; MAX_INLINE_LINE_BYTES]);
        if typed {
            buf.extend_from_slice(b"+");
        }
        for byte in &body {
            buf.extend_from_slice(&[*byte]);
            assert_eq!(decoder.decode(&mut buf).unwrap(), None);
        }
        buf.extend_from_slice(b"\r");
        assert_eq!(decoder.decode(&mut buf).unwrap(), None);
        buf.extend_from_slice(b"\n*2\r\n+a\r\n:42\r\n");
        let expected = if typed {
            RespValue::SimpleString(body)
        } else {
            RespValue::Array(vec![RespValue::BulkString(body)])
        };
        assert_eq!(decoder.decode(&mut buf).unwrap(), Some(expected));
        assert_eq!(
            decoder.decode(&mut buf).unwrap(),
            Some(RespValue::Array(vec![
                RespValue::SimpleString(Bytes::from_static(b"a")),
                RespValue::Integer(42)
            ]))
        );
        assert!(buf.is_empty());
    }
    buf.extend_from_slice(b"+unfinished\r");
    assert_eq!(decoder.decode(&mut buf).unwrap(), None);
    buf.extend_from_slice(b"x");
    assert_eq!(decoder.decode(&mut buf), Err(RespDecodeError::InvalidCrlf));
    buf.clear();
    buf.extend_from_slice(b":7\r\n");
    assert_eq!(
        decoder.decode(&mut buf).unwrap(),
        Some(RespValue::Integer(7))
    );
}
