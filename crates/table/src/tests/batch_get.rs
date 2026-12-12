use crate::{
    engine::codec::{ROW_TAG_SLAB, SLAB_SPILL_THRESHOLD_BYTES, stored_row_logical_bytes},
    keys,
    test_support::{del, get, put, simple_schema, temp_engine, tkey},
};
use contracts::table::{
    AttributeValue, BatchGetReq, BatchGetTableKeys, KeyScalar, MAX_BATCH_GET_ITEMS, TableId,
    TablePort,
};
use model::{Error, Result};
use std::collections::BTreeMap;

fn row_item(
    pk: &str,
    sk: i64,
    tag: &str,
    blob: Option<Vec<u8>>,
) -> BTreeMap<String, AttributeValue> {
    let mut item = BTreeMap::from([
        ("pk".into(), AttributeValue::S(pk.into())),
        ("sk".into(), AttributeValue::N(sk.to_string())),
        ("tag".into(), AttributeValue::S(tag.into())),
        ("secret".into(), AttributeValue::S(format!("sec-{pk}-{sk}"))),
    ]);
    if let Some(bytes) = blob {
        item.insert("blob".into(), AttributeValue::B(bytes));
    }
    item
}

#[test]
fn batch_get_unflushed_wal_puts_overwrites_tombstones_duplicates_missing_and_projections()
-> Result<()> {
    let (_dir, store, engine) = temp_engine("batch-get-overlay.img")?;
    let tid = TableId(901);
    engine.create_table(&simple_schema(tid, "bg-overlay", "pk", true))?;

    for i in 1..=5i64 {
        put(
            &engine,
            tid,
            row_item(&format!("k-{i}"), i, &format!("v1-{i}"), None),
        )?;
    }
    store.flush_delta_overlay()?;

    // Unflushed WAL mutations in delta_overlay: overwrite k-2, delete k-3, insert k-6, put+delete k-7.
    put(&engine, tid, row_item("k-2", 2, "v2-2", None))?;
    del(&engine, tid, tkey("k-3", Some(3)))?;
    put(&engine, tid, row_item("k-6", 6, "v1-6", None))?;
    put(&engine, tid, row_item("k-7", 7, "transient", None))?;
    del(&engine, tid, tkey("k-7", Some(7)))?;
    assert!(store.overlay_pending_ops() > 0);

    let keys_req = vec![
        tkey("k-6", Some(6)),
        tkey("k-missing", Some(99)),
        tkey("k-2", Some(2)),
        tkey("k-3", Some(3)),
        tkey("k-1", Some(1)),
        tkey("k-6", Some(6)),
        tkey("k-7", Some(7)),
        tkey("k-2", Some(2)),
    ];

    let full_resp = engine.batch_get(&BatchGetReq {
        page_bytes: None,
        tables: vec![BatchGetTableKeys {
            table_id: tid,
            keys: keys_req.clone(),
            consistent_read: false,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
        }],
    })?;
    let expected_full = vec![
        row_item("k-6", 6, "v1-6", None),
        row_item("k-2", 2, "v2-2", None),
        row_item("k-1", 1, "v1-1", None),
        row_item("k-6", 6, "v1-6", None),
        row_item("k-2", 2, "v2-2", None),
    ];
    assert_eq!(full_resp.tables.len(), 1);
    assert_eq!(full_resp.tables[0].items, expected_full);

    let proj_resp = engine.batch_get(&BatchGetReq {
        page_bytes: None,
        tables: vec![BatchGetTableKeys {
            table_id: tid,
            keys: keys_req.clone(),
            consistent_read: true,
            projection_expr: Some("pk, #t".into()),
            expr_attr_names: BTreeMap::from([("#t".into(), "tag".into())]),
        }],
    })?;
    let expected_proj = vec![
        BTreeMap::from([
            ("pk".into(), AttributeValue::S("k-6".into())),
            ("tag".into(), AttributeValue::S("v1-6".into())),
        ]),
        BTreeMap::from([
            ("pk".into(), AttributeValue::S("k-2".into())),
            ("tag".into(), AttributeValue::S("v2-2".into())),
        ]),
        BTreeMap::from([
            ("pk".into(), AttributeValue::S("k-1".into())),
            ("tag".into(), AttributeValue::S("v1-1".into())),
        ]),
        BTreeMap::from([
            ("pk".into(), AttributeValue::S("k-6".into())),
            ("tag".into(), AttributeValue::S("v1-6".into())),
        ]),
        BTreeMap::from([
            ("pk".into(), AttributeValue::S("k-2".into())),
            ("tag".into(), AttributeValue::S("v2-2".into())),
        ]),
    ];
    assert_eq!(proj_resp.tables[0].items, expected_proj);

    // Flush overlay and verify exact parity against B+Tree state.
    store.flush_delta_overlay()?;
    let post_flush = engine.batch_get(&BatchGetReq {
        page_bytes: None,
        tables: vec![BatchGetTableKeys {
            table_id: tid,
            keys: keys_req,
            consistent_read: false,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
        }],
    })?;
    assert_eq!(post_flush.tables[0].items, expected_full);
    assert!(get(&engine, tid, tkey("k-3", Some(3)), false)?.is_none());
    Ok(())
}

#[test]
fn batch_get_handles_inline_flushed_medium_and_chunked_extent_rows() -> Result<()> {
    let (_dir, store, engine) = temp_engine("batch-get-large.img")?;
    let tid = TableId(902);
    engine.create_table(&simple_schema(tid, "bg-large", "pk", true))?;

    let small = row_item("a-small", 1, "tiny", None);
    let medium = row_item("b-medium", 2, "mid", Some(vec![0x3c; 1024]));
    let chunked = row_item("c-chunked", 3, "big", Some(vec![0x7a; 76 * 1024]));

    put(&engine, tid, small.clone())?;
    put(&engine, tid, medium.clone())?;
    put(&engine, tid, chunked.clone())?;

    // Verify large row spilled via ROW_TAG_SLAB header.
    let snap = store.snapshot()?;
    let chunked_raw = snap
        .get(&keys::row_key(tid, &tkey("c-chunked", Some(3)))?)?
        .expect("chunked row key present");
    assert!(
        chunked_raw[0] == ROW_TAG_SLAB
            && stored_row_logical_bytes(&chunked_raw)? >= SLAB_SPILL_THRESHOLD_BYTES
    );
    drop(snap);

    let req_keys = vec![
        tkey("c-chunked", Some(3)),
        tkey("b-medium", Some(2)),
        tkey("z-missing", Some(9)),
        tkey("a-small", Some(1)),
        tkey("c-chunked", Some(3)),
        tkey("b-medium", Some(2)),
    ];
    let expected = vec![
        chunked.clone(),
        medium.clone(),
        small.clone(),
        chunked,
        medium,
    ];

    // Unflushed overlay pass.
    let pre_flush = engine.batch_get(&BatchGetReq {
        page_bytes: None,
        tables: vec![BatchGetTableKeys {
            table_id: tid,
            keys: req_keys.clone(),
            consistent_read: false,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
        }],
    })?;
    assert_eq!(pre_flush.tables[0].items, expected);

    // Flushed B+Tree pass (medium row is Value::External > 256B, chunked row is 49B inline + /blob/).
    store.flush_delta_overlay()?;
    let post_flush = engine.batch_get(&BatchGetReq {
        page_bytes: None,
        tables: vec![BatchGetTableKeys {
            table_id: tid,
            keys: req_keys.clone(),
            consistent_read: false,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
        }],
    })?;
    assert_eq!(post_flush.tables[0].items, expected);

    // Projection over mixed inline + medium overflow + chunked rows.
    let proj = engine.batch_get(&BatchGetReq {
        page_bytes: None,
        tables: vec![BatchGetTableKeys {
            table_id: tid,
            keys: req_keys,
            consistent_read: false,
            projection_expr: Some("pk, tag".into()),
            expr_attr_names: BTreeMap::new(),
        }],
    })?;
    assert_eq!(proj.tables[0].items.len(), 5);
    assert_eq!(
        proj.tables[0].items[0],
        BTreeMap::from([
            ("pk".into(), AttributeValue::S("c-chunked".into())),
            ("tag".into(), AttributeValue::S("big".into())),
        ])
    );
    Ok(())
}

#[test]
fn batch_get_enforces_split_range_and_validates_keys_upfront() -> Result<()> {
    let (_dir, _store, engine) = temp_engine("batch-get-fence.img")?;
    let tid = TableId(903);
    engine.create_table(&simple_schema(tid, "bg-fence", "pk", true))?;

    put(&engine, tid, row_item("a", 1, "va", None))?;
    put(&engine, tid, row_item("b", 2, "vb", None))?;
    put(&engine, tid, row_item("z", 9, "vz", None))?;

    let split = KeyScalar::String("m".into()).encode_order_key()?;
    engine.seal_split_range(&contracts::table::SplitSealReq::unconditional(
        tid,
        vec![],
        Some(split.clone()),
    ))?;

    // Valid in-range batch with duplicates works.
    let ok_resp = engine.batch_get(&BatchGetReq {
        page_bytes: None,
        tables: vec![BatchGetTableKeys {
            table_id: tid,
            keys: vec![tkey("b", Some(2)), tkey("a", Some(1)), tkey("b", Some(2))],
            consistent_read: false,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
        }],
    })?;
    assert_eq!(ok_resp.tables[0].items.len(), 3);
    assert_eq!(
        ok_resp.tables[0].items[0].get("pk"),
        Some(&AttributeValue::S("b".into()))
    );
    assert_eq!(
        ok_resp.tables[0].items[1].get("pk"),
        Some(&AttributeValue::S("a".into()))
    );

    // Out-of-split-range key anywhere in the batch fails with Conflict.
    assert!(matches!(
        engine.batch_get(&BatchGetReq {
            page_bytes: None,
            tables: vec![BatchGetTableKeys {
                table_id: tid,
                keys: vec![tkey("a", Some(1)), tkey("z", Some(9))],
                consistent_read: false,
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
            }],
        }),
        Err(Error::Conflict(_))
    ));

    // Missing sort key when table requires one fails with InvalidArgument.
    assert!(matches!(
        engine.batch_get(&BatchGetReq {
            page_bytes: None,
            tables: vec![BatchGetTableKeys {
                table_id: tid,
                keys: vec![tkey("a", Some(1)), tkey("b", None)],
                consistent_read: false,
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
            }],
        }),
        Err(Error::InvalidArgument(_))
    ));

    // Re-sealing split range to [m, +inf) rejects previously valid key "a" with Conflict.
    engine.seal_split_range(&contracts::table::SplitSealReq::unconditional(
        tid, split, None,
    ))?;
    assert!(matches!(
        engine.batch_get(&BatchGetReq {
            page_bytes: None,
            tables: vec![BatchGetTableKeys {
                table_id: tid,
                keys: vec![tkey("a", Some(1))],
                consistent_read: false,
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
            }],
        }),
        Err(Error::Conflict(_))
    ));
    Ok(())
}

#[test]
fn batch_get_chunks_above_volume_inline_lookup_limit() -> Result<()> {
    let (_dir, store, engine) = temp_engine("batch-get-chunk-100.img")?;
    let tid = TableId(904);
    engine.create_table(&simple_schema(tid, "bg-100", "pk", true))?;

    for i in 0..80i64 {
        put(
            &engine,
            tid,
            row_item(&format!("p-{i:03}"), i, &format!("t-{i}"), None),
        )?;
    }
    store.flush_delta_overlay()?;

    // 80 distinct existing keys (> MAX_INLINE_LOOKUPS=64) + 10 missing + 10 duplicates = 100 total.
    let mut keys_req = Vec::with_capacity(MAX_BATCH_GET_ITEMS);
    for i in (0..80i64).rev() {
        keys_req.push(tkey(&format!("p-{i:03}"), Some(i)));
    }
    for i in 80..90i64 {
        keys_req.push(tkey(&format!("missing-{i}"), Some(i)));
    }
    for i in 0..10i64 {
        keys_req.push(tkey(&format!("p-{i:03}"), Some(i)));
    }
    assert_eq!(keys_req.len(), MAX_BATCH_GET_ITEMS);

    let resp = engine.batch_get(&BatchGetReq {
        page_bytes: None,
        tables: vec![BatchGetTableKeys {
            table_id: tid,
            keys: keys_req,
            consistent_read: false,
            projection_expr: Some("pk, sk".into()),
            expr_attr_names: BTreeMap::new(),
        }],
    })?;
    assert_eq!(resp.tables[0].items.len(), 90);
    assert_eq!(
        resp.tables[0].items[0].get("pk"),
        Some(&AttributeValue::S("p-079".into()))
    );
    assert_eq!(
        resp.tables[0].items[79].get("pk"),
        Some(&AttributeValue::S("p-000".into()))
    );
    assert_eq!(
        resp.tables[0].items[80].get("pk"),
        Some(&AttributeValue::S("p-000".into()))
    );
    assert_eq!(
        resp.tables[0].items[89].get("pk"),
        Some(&AttributeValue::S("p-009".into()))
    );
    Ok(())
}

fn framed_size(resp: contracts::table::BatchGetResp) -> Result<usize> {
    use contracts::table::{TableRpcResponse, encode_rpc_response};
    Ok(encode_rpc_response(&TableRpcResponse::BatchGet(resp))?.len())
}

fn requested(table_id: TableId, names: &[&str]) -> BatchGetTableKeys {
    BatchGetTableKeys {
        table_id,
        keys: names.iter().map(|name| tkey(name, Some(1))).collect(),
        consistent_read: true,
        projection_expr: None,
        expr_attr_names: BTreeMap::new(),
    }
}

#[test]
fn batch_get_exact_frame_projection_and_irreducible_size() -> Result<()> {
    let (_dir, _store, engine) = temp_engine("bg-exact.img")?;
    let tid = TableId(903);
    engine.create_table(&simple_schema(tid, "quartz-observations", "pk", true))?;
    put(
        &engine,
        tid,
        row_item("opal", 1, "custom", Some(vec![9; 32768])),
    )?;
    let mut req = BatchGetReq {
        page_bytes: None,
        tables: vec![requested(tid, &["absent", "opal", "opal"])],
    };
    let full = engine.batch_get(&req)?;
    let exact = framed_size(full.clone())?;
    assert_eq!(engine.batch_get_bounded(&req, exact)?, full);
    let partial = engine.batch_get_bounded(&req, exact - 1)?;
    assert_eq!(partial.tables[0].items, full.tables[0].items[..1]);
    assert_eq!(partial.tables[0].unprocessed_keys, req.tables[0].keys[2..]);
    let with_suffix = framed_size(partial)?;
    assert_eq!(
        framed_size(engine.batch_get_bounded(&req, with_suffix)?)?,
        with_suffix
    );
    for cap in [1, with_suffix - 1] {
        assert!(
            matches!(engine.batch_get_bounded(&req,cap),Err(Error::InvalidArgument(msg)) if msg.contains("size limit"))
        );
    }
    put(&engine, tid, row_item("small", 1, "control", None))?;
    let oversized = BatchGetReq {
        page_bytes: None,
        tables: vec![requested(tid, &["small", "opal"])],
    };
    assert!(
        matches!(engine.batch_get_bounded(&oversized, 512), Err(Error::InvalidArgument(msg)) if msg.contains("size limit"))
    );
    req.tables[0].projection_expr = Some("tag".into());
    let projected = engine.batch_get_bounded(&req, 512)?;
    assert_eq!(projected.tables[0].items.len(), 2);
    assert!(
        projected.tables[0]
            .items
            .iter()
            .all(|row| row.len() == 1 && row.contains_key("tag"))
    );
    assert!(projected.tables[0].unprocessed_keys.is_empty());
    Ok(())
}

#[test]
fn batch_get_peak_frame_and_ordered_suffix_retries() -> Result<()> {
    let (_dir, _store, engine) = temp_engine("bg-peak.img")?;
    let a = TableId(904);
    let b = TableId(905);
    for (tid, name) in [(a, "indigo-spectrum"), (b, "copper-spectrum")] {
        engine.create_table(&simple_schema(tid, name, "pk", true))?;
        for key in ["zed", "alpha"] {
            put(&engine, tid, row_item(key, 1, name, Some(vec![53; 65536])))?;
        }
    }
    const CAP: usize = 136 * 1024;
    for n in [1, 2, 10, 50, 97] {
        let mut names = vec!["zed"; n];
        names.insert(1, "absent");
        names.insert(1, "alpha");
        let mut req = BatchGetReq {
            page_bytes: None,
            tables: vec![requested(a, &names), requested(b, &["alpha"])],
        };
        let mut actual = Vec::new();
        let mut peak = 0;
        let mut peak_payload = 0;
        let mut pages = 0;
        loop {
            let resp = engine.batch_get_bounded(&req, CAP)?;
            let mut deferred = false;
            let mut payload = 0;
            for (entry, table) in req.tables.iter_mut().zip(&resp.tables) {
                assert_eq!(entry.table_id, table.table_id);
                assert!(entry.keys.ends_with(&table.unprocessed_keys));
                if deferred {
                    assert_eq!(table.unprocessed_keys, entry.keys);
                    assert!(table.items.is_empty());
                }
                entry.keys.clone_from(&table.unprocessed_keys);
                deferred |= !entry.keys.is_empty();
                for row in &table.items {
                    actual.push((table.table_id, row["pk"].clone()));
                    let AttributeValue::B(bytes) = &row["blob"] else {
                        panic!("missing binary")
                    };
                    payload += bytes.len();
                }
            }
            peak_payload = peak_payload.max(payload);
            peak = peak.max(framed_size(resp)?);
            pages += 1;
            assert!(pages <= MAX_BATCH_GET_ITEMS);
            if !deferred {
                break;
            }
        }
        let expected: Vec<_> = names
            .iter()
            .filter(|&&k| k != "absent")
            .map(|&k| (a, AttributeValue::S(k.into())))
            .chain([(b, AttributeValue::S("alpha".into()))])
            .collect();
        assert_eq!(actual, expected);
        assert_eq!(peak_payload, 2 * 65536);
        assert!(peak <= CAP);
        eprintln!(
            "duplicates={n} pages={pages} peak_payload={peak_payload} peak_frame={peak} cap={CAP}"
        );
    }
    Ok(())
}
