use super::*;
use crate::shared_ids::ReplicaGroupId;
use serde::de::DeserializeOwned;
use std::{cmp::Ordering, collections::BTreeMap};

fn s(v: &str) -> String {
    v.to_owned()
}
fn j<T: DeserializeOwned>(raw: &str) -> T {
    serde_json::from_str(raw).unwrap()
}

fn sample_schema() -> TableSchema {
    j(r#"{
        "id":42,"name":"docs-embeddings.v1",
        "key_schema":{"partition_key":{"name":"tenant_id","kind":"String"},"sort_key":{"name":"doc_id","kind":"Number"}},
        "lsis":[{"name":"by-created-at","sort_key":{"name":"created_at","kind":"Number"},"projection":"KeysOnly"}],
        "gsis":[{"name":"by-category","key_schema":{"partition_key":{"name":"category","kind":"String"},"sort_key":null},"projection":{"Include":["title","score"]}}],
        "vector_indexes":[{"name":"embedding-cosine","vector_attr":"embedding","dimension":4,"metric":"Cosine","quantization":"RaBitQ4","nlist":64}],
        "sparse_indexes":[{"name":"body-bm25","attribute":"body_sparse","metric":{"Bm25":{"k1_millis":1200,"b_millis":750}},"tokenizer":"UnicodeWordCjk2Gram"}],
        "payload_indexes":[{"name":"cat-kw","attribute":"category","field_type":"Keyword"},{"name":"tag-set","attribute":"labels","field_type":"TagSet"}],
        "multi_vector_indexes":[{"name":"colbert-mv","attribute":"token_vecs","dimensions":4,"metric":"Dot","compression":"RaBitQ4"}],
        "ttl":{"attr_name":"expires_at","enabled":true},
        "throughput":{"read_capacity_units":100,"write_capacity_units":50},"created_at_ms":1700000000000
    }"#)
}

fn sample_directory() -> PartitionDirectorySnapshot {
    let pr = |id, start: &[u8], end: Option<&[u8]>| PartitionRange {
        id: PartitionId(id),
        table_id: TableId(42),
        start_key: start.to_vec(),
        end_key: end.map(<[u8]>::to_vec),
        group_id: ReplicaGroupId([id as u8; 16]),
        epoch: 7,
    };
    PartitionDirectorySnapshot {
        table_id: TableId(42),
        epoch: 7,
        partitions: vec![
            pr(1, b"", Some(b"m")),
            pr(2, b"m", Some(b"t")),
            pr(3, b"t", None),
        ],
    }
}

fn sample_item() -> Item {
    use AttributeValue::*;
    BTreeMap::from([
        (s("tenant_id"), S(s("acme"))),
        (s("doc_id"), N(s("100.5"))),
        (s("blob"), B(vec![1, 2, 3, 4])),
        (s("active"), Bool(true)),
        (s("empty"), Null),
        (s("tags"), Ss(vec![s("rust"), s("storage")])),
        (s("nums"), Ns(vec![s("-1"), s("42.5")])),
        (s("bins"), Bs(vec![vec![0xaa], vec![0xbb]])),
        (
            s("meta"),
            M(BTreeMap::from([(
                s("nested"),
                L(vec![S(s("x")), N(s("7"))]),
            )])),
        ),
        (s("embedding"), V(vec![0.1, -0.25, 0.5, 0.75])),
        (s("body_sparse"), SparseVector(vec![(1, 0.75), (42, 1.5)])),
        (
            s("token_vecs"),
            MultiVector(vec![vec![0.1, 0.2, 0.3, 0.4], vec![0.5, 0.6, 0.7, 0.8]]),
        ),
    ])
}

#[test]
fn table_name_schema_directory_and_attribute_validation() {
    assert!(
        ["abc", "a_b-c.123"]
            .into_iter()
            .all(|n| TableName::parse(n).is_ok())
    );
    let long = "a".repeat(256);
    assert!(
        ["ab", long.as_str(), "bad/name"]
            .into_iter()
            .all(|n| TableName::parse(n).is_err())
    );

    let schema = sample_schema();
    schema.validate().unwrap();
    let bad_schema: [fn(&mut TableSchema); 10] = [
        |t| t.id = TableId(0),
        |t| t.key_schema.sort_key = None,
        |t| t.lsis[0].sort_key.name = s("tenant_id"),
        |t| t.gsis[0].name = s("by-created-at"),
        |t| t.vector_indexes[0].vector_attr = s("doc_id"),
        |t| t.vector_indexes[0].dimension = 0,
        |t| t.sparse_indexes[0].name = s("embedding-cosine"),
        |t| t.multi_vector_indexes[0].dimensions = 4097,
        |t| {
            t.sparse_indexes[0].metric = SparseMetric::Bm25 {
                k1_millis: 1200,
                b_millis: 1001,
            }
        },
        |t| t.multi_vector_indexes[0].attribute = s("tenant_id"),
    ];
    for m in bad_schema {
        let mut bad = schema.clone();
        m(&mut bad);
        assert!(bad.validate().is_err());
    }

    let dir = sample_directory();
    dir.validate().unwrap();
    for (k, pid) in [
        (&b""[..], 1),
        (b"alpha", 1),
        (b"l\xff", 1),
        (b"m", 2),
        (b"s", 2),
        (b"t", 3),
        (b"zzz", 3),
    ] {
        assert_eq!(dir.locate(k).unwrap().id, PartitionId(pid));
    }
    let bad_dir: [fn(&mut PartitionDirectorySnapshot); 3] = [
        |d| d.partitions[1].start_key = b"n".to_vec(),
        |d| d.partitions[2].end_key = Some(b"z".to_vec()),
        |d| d.partitions[0].start_key = b"a".to_vec(),
    ];
    for m in bad_dir {
        let mut bad = dir.clone();
        m(&mut bad);
        assert!(bad.validate().is_err());
    }

    use AttributeValue::*;
    let mut nested = Null;
    for _ in 0..31 {
        nested = L(vec![nested]);
    }
    nested.validate().unwrap();
    assert!(L(vec![nested]).validate().is_err());
    B(vec![0u8; MAX_ITEM_BYTES]).validate().unwrap();
    assert!(B(vec![0u8; MAX_ITEM_BYTES + 1]).validate().is_err());

    let sv = SparseVector(vec![(2, 0.5), (9, 1.25)]);
    let mv = MultiVector(vec![vec![0.25, -0.5], vec![1.0, 0.0]]);
    for (val, exp) in [
        (&sv, r#"{"SV":[[2,0.5],[9,1.25]]}"#),
        (&mv, r#"{"MV":[[0.25,-0.5],[1.0,0.0]]}"#),
    ] {
        let enc = serde_json::to_string(val).unwrap();
        assert_eq!(enc, exp);
        assert_eq!(&j::<AttributeValue>(&enc), val);
        val.validate().unwrap();
    }
    for inv in [
        V(vec![1.0, f32::NAN]),
        V(vec![f32::INFINITY]),
        Ns(vec![s("10"), s("10.0")]),
        Ss(vec![]),
        SparseVector(vec![(5, 1.0), (5, 2.0)]),
        SparseVector(vec![(5, 1.0), (3, 2.0)]),
        SparseVector(vec![(1, 0.0)]),
        SparseVector(vec![(1, -0.1)]),
        SparseVector(vec![(1, f32::NAN)]),
        MultiVector(vec![]),
        MultiVector(vec![vec![]]),
        MultiVector(vec![vec![1.0, 2.0], vec![1.0]]),
        MultiVector(vec![vec![1.0, f32::INFINITY]]),
    ] {
        assert!(inv.validate().is_err());
    }

    let ordered = [
        "-1000", "-100.5", "-10", "-9.9", "-1.23", "-1.2", "-0.001", "0", "0.001", "1.2", "1.23",
        "9.9", "10", "100.5", "1e5",
    ];
    let encoded: Vec<_> = ordered
        .iter()
        .map(|&r| {
            let mut b = Vec::new();
            encode_canonical_number(r, &mut b).unwrap();
            (r, b)
        })
        .collect();
    for w in encoded.windows(2) {
        assert!(cmp_number_str(w[0].0, w[1].0).unwrap() == Ordering::Less && w[0].1 < w[1].1);
    }
    assert_eq!(cmp_number_str("-0.0", "0").unwrap(), Ordering::Equal);
    assert_eq!(cmp_number_str("10.00", "1e1").unwrap(), Ordering::Equal);
    let k1 = TableKey {
        pk: KeyScalar::Binary(vec![1]),
        sk: Some(KeyScalar::Number(s("-2.5"))),
    };
    let k2 = TableKey {
        pk: KeyScalar::Binary(vec![1, 0]),
        sk: Some(KeyScalar::Number(s("-10"))),
    };
    assert!(k1.encode_composite_key().unwrap() < k2.encode_composite_key().unwrap());
}

#[test]
fn binary_wire_and_rpc_codecs_roundtrip_all_variants() {
    let (schema, dir, item) = (sample_schema(), sample_directory(), sample_item());
    let attr = AttributeValue::M(item.clone());
    assert_eq!(
        decode_attribute_value(&encode_attribute_value(&attr).unwrap()).unwrap(),
        attr
    );
    let sb = encode_table_schema(&schema).unwrap();
    assert_eq!(decode_table_schema(&sb).unwrap(), schema);
    assert_eq!(
        decode_partition_range(&encode_partition_range(&dir.partitions[1]).unwrap()).unwrap(),
        dir.partitions[1]
    );
    assert_eq!(
        decode_partition_directory(&encode_partition_directory(&dir).unwrap()).unwrap(),
        dir
    );
    for cut in 0..sb.len() {
        assert!(decode_table_schema(&sb[..cut]).is_err());
    }
    let (mut bad_m, mut trail) = (sb.clone(), sb.clone());
    bad_m[0] ^= 0xff;
    trail.push(0);
    assert!(
        decode_table_schema(&bad_m).is_err()
            && decode_partition_directory(&sb).is_err()
            && decode_table_schema(&trail).is_err()
    );

    let mut buf = Vec::new();
    super::encode_item_into(&item, &mut buf).unwrap();
    assert_eq!(buf, encode_attribute_value(&attr).unwrap());
    let act = TransactWriteAction::Put {
        table_id: TableId(42),
        item: item.clone(),
        condition: None,
    };
    buf.clear();
    super::encode_transact_action_into(&act, &mut buf).unwrap();
    assert_eq!(super::decode_transact_action(&buf).unwrap(), act);

    let (tid, tx_id, pid) = (TableId(42), TransactId([0x5a; 16]), PartitionId(1));
    let key = TableKey {
        pk: KeyScalar::String(s("acme")),
        sk: Some(KeyScalar::Number(s("100.5"))),
    };
    let cond = ConditionExpr {
        expression: s("attribute_not_exists(doc_id)"),
        expr_attr_names: BTreeMap::new(),
        expr_attr_values: BTreeMap::new(),
    };
    let filter = FilterExpr {
        expression: s("#a = :t"),
        expr_attr_names: BTreeMap::from([(s("#a"), s("active"))]),
        expr_attr_values: BTreeMap::from([(s(":t"), AttributeValue::Bool(true))]),
    };
    let update = UpdateExpr {
        expression: s("SET #a = :f"),
        expr_attr_names: BTreeMap::from([(s("#a"), s("active"))]),
        expr_attr_values: BTreeMap::from([(s(":f"), AttributeValue::Bool(false))]),
    };

    let requests = vec![
        TableRpcRequest::PutItem(PutItemReq {
            table_id: tid,
            item: item.clone(),
            condition: Some(cond.clone()),
            return_values: ReturnValues::AllOld,
        }),
        TableRpcRequest::GetItem(GetItemReq {
            table_id: tid,
            key: key.clone(),
            consistent_read: true,
            projection_expr: Some(s("tenant_id, doc_id")),
            expr_attr_names: BTreeMap::new(),
        }),
        TableRpcRequest::UpdateItem(UpdateItemReq {
            table_id: tid,
            key: key.clone(),
            update: update.clone(),
            condition: Some(cond.clone()),
            return_values: ReturnValues::UpdatedNew,
        }),
        TableRpcRequest::DeleteItem(DeleteItemReq {
            table_id: tid,
            key: key.clone(),
            condition: None,
            return_values: ReturnValues::None,
        }),
        TableRpcRequest::Query(j(
            r##"{"table_id":42,"index_name":"by-created-at","key_condition":{"expression":"#pk = :pk","expr_attr_names":{"#pk":"tenant_id"},"expr_attr_values":{":pk":{"S":"acme"}}},"filter":{"expression":"#a = :t","expr_attr_names":{"#a":"active"},"expr_attr_values":{":t":{"Bool":true}}},"projection_expr":"#st, #n","expr_attr_names":{"#st":"status","#n":"name"},"consistent_read":true,"scan_index_forward":false,"limit":50,"exclusive_start_key":{"pk":{"String":"acme"},"sk":{"Number":"100.5"}}}"##,
        )),
        TableRpcRequest::Scan(j(
            r##"{"table_id":42,"index_name":null,"filter":null,"projection_expr":"#st, #n","expr_attr_names":{"#st":"status","#n":"name"},"consistent_read":false,"segment":1,"total_segments":4,"limit":100,"exclusive_start_key":null}"##,
        )),
        TableRpcRequest::BatchGet(BatchGetReq {
            page_bytes: None,
            tables: vec![BatchGetTableKeys {
                table_id: tid,
                keys: vec![key.clone()],
                consistent_read: true,
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
            }],
        }),
        TableRpcRequest::BatchWrite(BatchWriteReq {
            tables: vec![BatchWriteTableOps {
                table_id: tid,
                ops: vec![
                    BatchWriteOp::Put(item.clone()),
                    BatchWriteOp::Delete(key.clone()),
                ],
            }],
        }),
        TableRpcRequest::TransactWrite(TransactWriteReq {
            client_request_token: Some(s("tok-123")),
            items: vec![
                TransactWriteAction::ConditionCheck {
                    table_id: tid,
                    key: key.clone(),
                    condition: cond.clone(),
                },
                TransactWriteAction::Put {
                    table_id: tid,
                    item: item.clone(),
                    condition: None,
                },
                TransactWriteAction::Update {
                    table_id: tid,
                    key: key.clone(),
                    update,
                    condition: None,
                },
                TransactWriteAction::Delete {
                    table_id: tid,
                    key: key.clone(),
                    condition: Some(cond.clone()),
                },
            ],
        }),
        TableRpcRequest::PrepareTransact(PrepareTransactReq {
            tx_id,
            partition_id: pid,
            action: TransactWriteAction::Delete {
                table_id: tid,
                key: key.clone(),
                condition: Some(cond),
            },
        }),
        TableRpcRequest::CommitTransact(CommitTransactReq {
            table_id: tid,
            tx_id,
            partition_id: pid,
        }),
        TableRpcRequest::AbortTransact(AbortTransactReq {
            table_id: tid,
            tx_id,
            partition_id: pid,
        }),
        TableRpcRequest::VectorQuery(VectorQueryReq {
            table_id: tid,
            index_name: s("embedding-cosine"),
            partition_key: Some(AttributeValue::S(s("acme"))),
            vector: vec![0.1, 0.2, 0.3, 0.4],
            top_k: 10,
            nprobe: Some(8),
            oversample: Some(4),
            filter: Some(filter),
            consistent_read: true,
            include_vector: false,
            include_item: true,
        }),
        TableRpcRequest::CompactVectors(CompactVectorsReq {
            table_id: tid,
            index_name: s("embedding-cosine"),
            partition_id: Some(PartitionId(2)),
        }),
        TableRpcRequest::GetTableSchema(tid),
        TableRpcRequest::GetTableSchemaByName(TableName::parse("docs-embeddings.v1").unwrap()),
        TableRpcRequest::GetDirectory(tid),
        TableRpcRequest::RouteKey {
            table_id: tid,
            pk_bytes: b"acme".to_vec(),
        },
        TableRpcRequest::PollCdc(PollCdcReq {
            table_id: tid,
            partition_id: pid,
            after_sequence: 10,
            limit: 128,
        }),
        TableRpcRequest::GetMetrics(tid),
        TableRpcRequest::HybridQuery(j(
            r#"{"table_id":42,"dense_index":"embedding-cosine","dense_vector":[0.1,0.2,0.3,0.4],"sparse_index":"body-bm25","sparse_vector":[[3,0.5],[10,1.25]],"text_query":null,"fusion":{"Rrf":{"k":60}},"payload_filter":{"And":[{"Eq":{"attribute":"category","value":{"Keyword":"storage"}}},{"Range":{"attribute":"price","min":10.0,"max":99.5}},{"TagContainsAny":{"attribute":"labels","tags":["rust","nvme"]}}]},"top_k":10,"nprobe":8,"ef_search":64,"consistent_read":false,"include_item":true,"explain":true}"#,
        )),
        TableRpcRequest::MultiVectorQuery(j(
            r#"{"table_id":42,"index_name":"colbert-mv","query_vectors":[[0.1,0.2,0.3,0.4],[0.4,0.3,0.2,0.1]],"payload_filter":{"BoolEq":{"attribute":"active","value":true}},"top_k":5,"consistent_read":true,"include_item":true,"explain":true}"#,
        )),
        TableRpcRequest::CreateTable(Box::new(schema.clone().into())),
        TableRpcRequest::ListTables,
        TableRpcRequest::DeleteTable(tid),
        TableRpcRequest::ApplyGsiBatch(ApplyGsiBatchReq {
            table_id: tid,
            partition_id: pid,
            mutations: vec![
                GsiMutation::Put {
                    index_name: s("by_tag"),
                    gsi_pk: KeyScalar::String(s("rust")),
                    gsi_sk: Some(KeyScalar::Number(s("42"))),
                    base_key: key.clone(),
                    projected_item: item.clone(),
                },
                GsiMutation::Delete {
                    index_name: s("by_tag"),
                    gsi_pk: KeyScalar::String(s("old-tag")),
                    gsi_sk: None,
                    base_key: key.clone(),
                },
            ],
        }),
    ];
    for req in requests {
        let enc = encode_rpc_request(&req).unwrap();
        assert_eq!(&enc[..6], TABLE_WIRE_MAGIC);
        assert_eq!(decode_rpc_request(&enc).unwrap(), req);
    }

    let plan = |p, est, sel| {
        Some(QueryPlanInfo {
            execution_path: p,
            estimated_candidates: est,
            selectivity_bps: sel,
        })
    };
    let responses = vec![
        TableRpcResponse::PutItem(PutItemResp {
            attributes: Some(item.clone()),
        }),
        TableRpcResponse::GetItem(GetItemResp {
            item: Some(item.clone()),
        }),
        TableRpcResponse::UpdateItem(UpdateItemResp { attributes: None }),
        TableRpcResponse::DeleteItem(DeleteItemResp { attributes: None }),
        TableRpcResponse::Query(QueryResp {
            items: vec![item.clone()],
            last_evaluated_key: Some(key.clone()),
            scanned_count: 3,
        }),
        TableRpcResponse::Scan(ScanResp {
            items: vec![item.clone()],
            last_evaluated_key: None,
            scanned_count: 1,
        }),
        TableRpcResponse::BatchGet(BatchGetResp {
            tables: vec![BatchGetTableItems {
                table_id: tid,
                items: vec![item.clone()],
                unprocessed_keys: vec![key.clone()],
            }],
        }),
        TableRpcResponse::BatchWrite(BatchWriteResp {
            unprocessed: vec![],
        }),
        TableRpcResponse::TransactWrite(TransactWriteResp {
            committed_at_ms: 9_999,
        }),
        TableRpcResponse::PrepareTransact(PrepareTransactResp { prepared: true }),
        TableRpcResponse::Ack,
        TableRpcResponse::VectorQuery(VectorQueryResp {
            hits: vec![VectorSearchHit {
                key: key.clone(),
                item: Some(item.clone()),
                score: 0.987,
            }],
            probed_lists: 8,
        }),
        TableRpcResponse::CompactVectors(CompactVectorsResp {
            compacted_vectors: 1024,
            segment_bytes: 65_536,
        }),
        TableRpcResponse::TableSchema(Box::new(schema.clone())),
        TableRpcResponse::DirectorySnapshot(dir.clone()),
        TableRpcResponse::PartitionRange(dir.partitions[0].clone()),
        TableRpcResponse::PollCdc(PollCdcResp {
            records: vec![TableStreamRecord {
                table_id: tid,
                partition_id: pid,
                sequence: 11,
                timestamp_ms: 1_700_000_000_123,
                kind: CdcEventKind::Insert,
                key: key.clone(),
                old_image: None,
                new_image: Some(item.clone()),
            }],
            high_watermark: 11,
            stream_generations: vec![],
        }),
        TableRpcResponse::Metrics(TableMetricsSnapshot {
            table_id: tid,
            item_count: 100,
            total_bytes: 8192,
            read_ops_total: 500,
            write_ops_total: 120,
            vector_queries_total: 42,
            cdc_events_pending: 3,
            captured_at_ms: 1_700_000_001_000,
        }),
        TableRpcResponse::HybridQuery(HybridQueryResp {
            items: vec![HybridScoredItem {
                key: key.clone(),
                item: Some(item.clone()),
                score: 0.912,
                dense_rank: Some(1),
                sparse_rank: Some(3),
            }],
            plan: plan(ExecutionPath::HybridRrf, 120, 420),
        }),
        TableRpcResponse::MultiVectorQuery(MultiVectorQueryResp {
            items: vec![ScoredTableItem {
                key,
                item: Some(item),
                score: 1.85,
            }],
            plan: plan(ExecutionPath::MultiVectorMaxSim, 64, 10_000),
        }),
        TableRpcResponse::TableList(vec![schema]),
    ];
    for resp in responses {
        let enc = encode_rpc_response(&resp).unwrap();
        assert_eq!(&enc[..6], TABLE_WIRE_MAGIC);
        assert_eq!(decode_rpc_response(&enc).unwrap(), resp);
    }

    assert!(j::<ScanReq>(r#"{"table_id":1,"index_name":null,"filter":null,"projection_expr":null,"consistent_read":false,"segment":4,"total_segments":4,"limit":10,"exclusive_start_key":null}"#).validate().is_err());
    assert!(
        VectorQueryReq {
            table_id: TableId(1),
            index_name: s("vec-idx"),
            partition_key: None,
            vector: vec![0.1, f32::NAN],
            top_k: 10,
            nprobe: None,
            oversample: None,
            filter: None,
            consistent_read: false,
            include_vector: false,
            include_item: true
        }
        .validate()
        .is_err()
    );
    assert!(j::<HybridQueryReq>(r#"{"table_id":1,"dense_index":null,"dense_vector":null,"sparse_index":null,"sparse_vector":null,"text_query":null,"fusion":{"WeightedLinear":{"dense_weight":0.0,"sparse_weight":0.0}},"payload_filter":{"Range":{"attribute":"score","min":10.0,"max":5.0}},"top_k":10,"nprobe":null,"ef_search":null,"consistent_read":false,"include_item":true,"explain":false}"#).validate().is_err());

    fn _assert_object_safe(
        _: &dyn TablePort,
        _: &dyn VectorSearchPort,
        _: &dyn PartitionDirectoryPort,
        _: &dyn StreamConsumerPort,
    ) {
    }
}

fn gen_num_str(rng: &mut crate::test_support::PropRng) -> String {
    let neg = rng.next_bool();
    let int_part = rng.gen_range_u64(0, 99_999);
    let mut out = String::new();
    if neg && int_part > 0 {
        out.push('-');
    }
    out.push_str(&int_part.to_string());
    if rng.chance(1, 2) {
        let frac = rng.gen_range_u64(1, 9_999);
        out.push('.');
        out.push_str(&frac.to_string());
    }
    if rng.chance(1, 5) && int_part > 0 {
        let exp = rng.gen_range_i64(-12, 12);
        out.push('e');
        out.push_str(&exp.to_string());
    }
    out
}

fn gen_attr(rng: &mut crate::test_support::PropRng, depth: usize) -> AttributeValue {
    use AttributeValue::*;
    let limit = if depth >= 3 { 11 } else { 13 };
    match rng.gen_range(limit) {
        0 => S(rng.utf8_edge_string(6)),
        1 => N(gen_num_str(rng)),
        2 => B(rng.bytes(32)),
        3 => Bool(rng.next_bool()),
        4 => Null,
        5 => {
            let count = 1 + rng.gen_range(4);
            let mut vals = Vec::with_capacity(count);
            for i in 0..count {
                vals.push(format!("{}_{i}", rng.ascii_ident(1, 6)));
            }
            Ss(vals)
        }
        6 => {
            let count = 1 + rng.gen_range(4);
            let mut vals = Vec::with_capacity(count);
            for i in 0..count {
                vals.push(format!("{}.{}", i + 1, rng.gen_range_u64(1, 99)));
            }
            Ns(vals)
        }
        7 => {
            let count = 1 + rng.gen_range(4);
            let mut vals = Vec::with_capacity(count);
            for i in 0..count {
                let mut b = rng.bytes(12);
                b.push(i as u8);
                vals.push(b);
            }
            Bs(vals)
        }
        8 => {
            let dim = 1 + rng.gen_range(8);
            V((0..dim)
                .map(|_| rng.next_f32_finite(-100.0, 100.0))
                .collect())
        }
        9 => {
            let count = 1 + rng.gen_range(6);
            let mut terms = Vec::with_capacity(count);
            let mut tid = rng.gen_range_u64(0, 10) as u32;
            for _ in 0..count {
                tid = tid.saturating_add(1 + rng.gen_range(20) as u32);
                let w = rng.next_f32_finite(0.01, 25.0);
                terms.push((tid, w));
            }
            SparseVector(terms)
        }
        10 => {
            let tokens = 1 + rng.gen_range(4);
            let dim = 1 + rng.gen_range(4);
            MultiVector(
                (0..tokens)
                    .map(|_| (0..dim).map(|_| rng.next_f32_finite(-10.0, 10.0)).collect())
                    .collect(),
            )
        }
        11 => {
            let count = rng.gen_range(4);
            L((0..count).map(|_| gen_attr(rng, depth + 1)).collect())
        }
        _ => {
            let count = rng.gen_range(4);
            let mut map = BTreeMap::new();
            for _ in 0..count {
                map.insert(rng.ascii_ident(1, 8), gen_attr(rng, depth + 1));
            }
            M(map)
        }
    }
}

fn gen_key_scalar(rng: &mut crate::test_support::PropRng) -> KeyScalar {
    match rng.gen_range(3) {
        0 => KeyScalar::String(rng.utf8_edge_string(4)),
        1 => KeyScalar::Number(gen_num_str(rng)),
        _ => KeyScalar::Binary(rng.bytes(24)),
    }
}

fn gen_table_key(rng: &mut crate::test_support::PropRng) -> TableKey {
    TableKey {
        pk: gen_key_scalar(rng),
        sk: rng.next_bool().then(|| gen_key_scalar(rng)),
    }
}

fn gen_item(rng: &mut crate::test_support::PropRng) -> Item {
    let count = 1 + rng.gen_range(6);
    let mut item = BTreeMap::new();
    for i in 0..count {
        let name = format!("f{i}_{}", rng.ascii_ident(1, 6));
        item.insert(name, gen_attr(rng, 1));
    }
    item
}

fn gen_payload_pred(rng: &mut crate::test_support::PropRng, depth: usize) -> PayloadPredicate {
    let attr = rng.ascii_ident(1, 10);
    let limit = if depth >= 3 { 5 } else { 7 };
    match rng.gen_range(limit) {
        0 => PayloadPredicate::Eq {
            attribute: attr,
            value: match rng.gen_range(4) {
                0 => PayloadValue::Keyword(rng.ascii_ident(1, 12)),
                1 => PayloadValue::Int(rng.boundary_i64()),
                2 => PayloadValue::Float(rng.next_f64_finite(-1e6, 1e6)),
                _ => PayloadValue::Bool(rng.next_bool()),
            },
        },
        1 => PayloadPredicate::In {
            attribute: attr,
            values: (0..(1 + rng.gen_range(4)))
                .map(|_| PayloadValue::Keyword(rng.ascii_ident(1, 8)))
                .collect(),
        },
        2 => {
            let lo = rng.next_f64_finite(-1000.0, 500.0);
            let hi = lo + rng.next_f64_finite(0.0, 500.0);
            PayloadPredicate::Range {
                attribute: attr,
                min: Some(lo),
                max: Some(hi),
            }
        }
        3 => PayloadPredicate::BoolEq {
            attribute: attr,
            value: rng.next_bool(),
        },
        4 => PayloadPredicate::TagContainsAny {
            attribute: attr,
            tags: (0..(1 + rng.gen_range(4)))
                .map(|_| rng.ascii_ident(1, 8))
                .collect(),
        },
        5 => PayloadPredicate::And(
            (0..(1 + rng.gen_range(3)))
                .map(|_| gen_payload_pred(rng, depth + 1))
                .collect(),
        ),
        _ => PayloadPredicate::Or(
            (0..(1 + rng.gen_range(3)))
                .map(|_| gen_payload_pred(rng, depth + 1))
                .collect(),
        ),
    }
}

fn gen_rpc_request(rng: &mut crate::test_support::PropRng) -> TableRpcRequest {
    let tid = TableId(1 + rng.gen_range_u64(0, 10_000));
    let pid = PartitionId(1 + rng.gen_range_u64(0, 128));
    let key = gen_table_key(rng);
    let item = gen_item(rng);
    let cond = ConditionExpr {
        expression: s("attribute_exists(#k)"),
        expr_attr_names: BTreeMap::from([(s("#k"), rng.ascii_ident(1, 8))]),
        expr_attr_values: BTreeMap::new(),
    };
    let rv = match rng.gen_range(5) {
        0 => ReturnValues::None,
        1 => ReturnValues::AllOld,
        2 => ReturnValues::AllNew,
        3 => ReturnValues::UpdatedOld,
        _ => ReturnValues::UpdatedNew,
    };
    match rng.gen_range(9) {
        0 => TableRpcRequest::PutItem(PutItemReq {
            table_id: tid,
            item,
            condition: rng.next_bool().then_some(cond),
            return_values: rv,
        }),
        1 => TableRpcRequest::GetItem(GetItemReq {
            table_id: tid,
            key,
            consistent_read: rng.next_bool(),
            projection_expr: rng.next_bool().then(|| s("#k")),
            expr_attr_names: BTreeMap::from([(s("#k"), rng.ascii_ident(1, 8))]),
        }),
        2 => TableRpcRequest::DeleteItem(DeleteItemReq {
            table_id: tid,
            key,
            condition: rng.next_bool().then_some(cond),
            return_values: rv,
        }),
        3 => {
            let total = 1 + rng.gen_range(8) as u32;
            TableRpcRequest::Scan(ScanReq {
                table_id: tid,
                index_name: None,
                filter: None,
                projection_expr: rng.next_bool().then(|| s("#k")),
                expr_attr_names: BTreeMap::from([(s("#k"), rng.ascii_ident(1, 8))]),
                consistent_read: rng.next_bool(),
                segment: rng.gen_range(total as usize) as u32,
                total_segments: total,
                limit: 1 + rng.gen_range(100),
                exclusive_start_key: rng.next_bool().then_some(key),
            })
        }
        4 => TableRpcRequest::BatchWrite(BatchWriteReq {
            tables: vec![BatchWriteTableOps {
                table_id: tid,
                ops: vec![BatchWriteOp::Put(item), BatchWriteOp::Delete(key)],
            }],
        }),
        5 => {
            let mut tx = [0u8; 16];
            rng.fill_bytes(&mut tx);
            tx[0] |= 1;
            TableRpcRequest::PrepareTransact(PrepareTransactReq {
                tx_id: TransactId(tx),
                partition_id: pid,
                action: TransactWriteAction::Put {
                    table_id: tid,
                    item,
                    condition: None,
                },
            })
        }
        6 => TableRpcRequest::VectorQuery(VectorQueryReq {
            table_id: tid,
            index_name: format!("vec-{}", rng.ascii_ident(1, 6)),
            partition_key: rng
                .next_bool()
                .then(|| AttributeValue::S(rng.ascii_ident(1, 8))),
            vector: (0..(1 + rng.gen_range(8)))
                .map(|_| rng.next_f32_finite(-1.0, 1.0))
                .collect(),
            top_k: 1 + rng.gen_range(32),
            nprobe: rng.next_bool().then(|| 1 + rng.gen_range(16)),
            oversample: rng.next_bool().then(|| 1 + rng.gen_range(8)),
            filter: None,
            consistent_read: rng.next_bool(),
            include_vector: rng.next_bool(),
            include_item: rng.next_bool(),
        }),
        7 => TableRpcRequest::HybridQuery(HybridQueryReq {
            table_id: tid,
            dense_index: Some(s("dense-idx")),
            dense_vector: Some(
                (0..(1 + rng.gen_range(6)))
                    .map(|_| rng.next_f32_finite(-2.0, 2.0))
                    .collect(),
            ),
            sparse_index: Some(s("sparse-idx")),
            sparse_vector: Some(vec![(1, 0.5), (7, 1.25)]),
            text_query: None,
            fusion: if rng.next_bool() {
                FusionStrategy::Rrf {
                    k: 1 + rng.gen_range(120) as u32,
                }
            } else {
                FusionStrategy::WeightedLinear {
                    dense_weight: 0.6,
                    sparse_weight: 0.4,
                }
            },
            payload_filter: rng.next_bool().then(|| gen_payload_pred(rng, 0)),
            top_k: 1 + rng.gen_range(20),
            nprobe: Some(4),
            ef_search: Some(32),
            consistent_read: rng.next_bool(),
            include_item: rng.next_bool(),
            explain: rng.next_bool(),
        }),
        _ => TableRpcRequest::RouteKey {
            table_id: tid,
            pk_bytes: rng.bytes(48),
        },
    }
}

#[test]
fn prop_table_codecs_roundtrip_and_canonical_order() {
    use crate::test_support::run_prop;

    run_prop(
        "prop_table_codecs_roundtrip_and_canonical_order",
        120,
        0x7AB1_E001,
        |rng, _| {
            // 1. AttributeValue round-trip.
            let attr = gen_attr(rng, 0);
            let enc = encode_attribute_value(&attr).unwrap();
            assert_eq!(&enc[..6], TABLE_WIRE_MAGIC);
            assert_eq!(decode_attribute_value(&enc).unwrap(), attr);

            // 2. Item zero-clone encoding parity with AttributeValue::M.
            let item = gen_item(rng);
            let mut item_buf = Vec::new();
            encode_item_into(&item, &mut item_buf).unwrap();
            assert_eq!(
                item_buf,
                encode_attribute_value(&AttributeValue::M(item.clone())).unwrap()
            );

            // 3. RPC request round-trip across randomized variants.
            let req = gen_rpc_request(rng);
            let req_enc = encode_rpc_request(&req).unwrap();
            assert_eq!(decode_rpc_request(&req_enc).unwrap(), req);

            // 4. TransactWriteAction round-trip.
            let act = TransactWriteAction::Put {
                table_id: TableId(1 + rng.gen_range_u64(0, 500)),
                item: item.clone(),
                condition: None,
            };
            let mut act_buf = Vec::new();
            encode_transact_action_into(&act, &mut act_buf).unwrap();
            assert_eq!(decode_transact_action(&act_buf).unwrap(), act);

            // 5. PartitionDirectorySnapshot round-trip with randomized split keys.
            let mid_len = 1 + rng.gen_range(8);
            let mid = rng.bytes_exact(mid_len);
            let dir = PartitionDirectorySnapshot {
                table_id: TableId(42),
                epoch: 1 + rng.gen_range_u64(0, 1000),
                partitions: vec![
                    PartitionRange {
                        id: PartitionId(1),
                        table_id: TableId(42),
                        start_key: Vec::new(),
                        end_key: Some(mid.clone()),
                        group_id: ReplicaGroupId([1; 16]),
                        epoch: 1,
                    },
                    PartitionRange {
                        id: PartitionId(2),
                        table_id: TableId(42),
                        start_key: mid,
                        end_key: None,
                        group_id: ReplicaGroupId([2; 16]),
                        epoch: 1,
                    },
                ],
            };
            let dir_enc = encode_partition_directory(&dir).unwrap();
            assert_eq!(decode_partition_directory(&dir_enc).unwrap(), dir);

            // 6. Canonical number byte order strictly agrees with cmp_number_str.
            let a = gen_num_str(rng);
            let b = gen_num_str(rng);
            let mut ea = Vec::new();
            let mut eb = Vec::new();
            encode_canonical_number(&a, &mut ea).unwrap();
            encode_canonical_number(&b, &mut eb).unwrap();
            assert_eq!(cmp_number_str(&a, &b).unwrap(), ea.cmp(&eb));
        },
    );
}

#[test]
fn fuzz_table_codecs_reject_corrupted_truncated_and_adversarial_frames() {
    use crate::test_support::{assert_no_panic, run_prop};

    let schema_enc = encode_table_schema(&sample_schema()).unwrap();
    let dir_enc = encode_partition_directory(&sample_directory()).unwrap();
    let range_enc = encode_partition_range(&sample_directory().partitions[1]).unwrap();
    let attr_enc = encode_attribute_value(&AttributeValue::M(sample_item())).unwrap();
    let mut act_enc = Vec::new();
    encode_transact_action_into(
        &TransactWriteAction::Put {
            table_id: TableId(42),
            item: sample_item(),
            condition: None,
        },
        &mut act_enc,
    )
    .unwrap();
    let req_enc = encode_rpc_request(&TableRpcRequest::PutItem(PutItemReq {
        table_id: TableId(42),
        item: sample_item(),
        condition: None,
        return_values: ReturnValues::AllOld,
    }))
    .unwrap();
    let resp_enc = encode_rpc_response(&TableRpcResponse::PutItem(PutItemResp {
        attributes: Some(sample_item()),
    }))
    .unwrap();

    // Cross-kind rejection: every frame kind must fail under every other decoder.
    assert!(decode_attribute_value(&schema_enc).is_err());
    assert!(decode_table_schema(&dir_enc).is_err());
    assert!(decode_partition_range(&dir_enc).is_err());
    assert!(decode_partition_directory(&range_enc).is_err());
    assert!(decode_transact_action(&req_enc).is_err());
    assert!(decode_rpc_request(&resp_enc).is_err());
    assert!(decode_rpc_response(&attr_enc).is_err());

    // Exhaustive truncation on representative frames must always return Err.
    for frame in [
        &attr_enc, &range_enc, &dir_enc, &act_enc, &req_enc, &resp_enc,
    ] {
        for cut in [0, 1, 5, 6, 7, frame.len() / 2, frame.len() - 1] {
            let slice = &frame[..cut.min(frame.len())];
            assert!(decode_attribute_value(slice).is_err());
            assert!(decode_table_schema(slice).is_err());
            assert!(decode_partition_range(slice).is_err());
            assert!(decode_partition_directory(slice).is_err());
            assert!(decode_transact_action(slice).is_err());
            assert!(decode_rpc_request(slice).is_err());
            assert!(decode_rpc_response(slice).is_err());
        }
    }

    // Targeted oversize-length and garbage-tag frames must cleanly return Err.
    for kind in 1u8..=7 {
        for bad_tag in [0x7Fu8, 0x80, 0xFE, 0xFF] {
            let mut frame = Vec::from(*TABLE_WIRE_MAGIC);
            frame.push(kind);
            frame.push(bad_tag);
            frame.extend_from_slice(&u32::MAX.to_be_bytes());
            assert!(decode_attribute_value(&frame).is_err());
            assert!(decode_table_schema(&frame).is_err());
            assert!(decode_partition_range(&frame).is_err());
            assert!(decode_partition_directory(&frame).is_err());
            assert!(decode_transact_action(&frame).is_err());
            assert!(decode_rpc_request(&frame).is_err());
            assert!(decode_rpc_response(&frame).is_err());
        }
    }

    // Targeted nesting depth bomb (> MAX_ATTRIBUTE_DEPTH = 32 nested Lists).
    let mut deep_list = Vec::from(*TABLE_WIRE_MAGIC);
    deep_list.push(1); // FrameKind::AttributeValue
    for _ in 0..40 {
        deep_list.push(5); // AttributeValue::L tag
        deep_list.extend_from_slice(&1u32.to_be_bytes());
    }
    deep_list.push(4); // Null
    assert!(decode_attribute_value(&deep_list).is_err());

    // Targeted non-finite f32 (NaN / Inf) inside Vector attribute frame.
    for bad_bits in [
        f32::NAN.to_bits(),
        f32::INFINITY.to_bits(),
        f32::NEG_INFINITY.to_bits(),
    ] {
        let mut bad_vec = Vec::from(*TABLE_WIRE_MAGIC);
        bad_vec.push(1); // FrameKind::AttributeValue
        bad_vec.push(10); // AttributeValue::V tag
        bad_vec.extend_from_slice(&1u32.to_be_bytes());
        bad_vec.extend_from_slice(&bad_bits.to_be_bytes());
        assert!(decode_attribute_value(&bad_vec).is_err());
    }

    let valid_frames: [&[u8]; 7] = [
        &attr_enc,
        &schema_enc,
        &range_enc,
        &dir_enc,
        &req_enc,
        &resp_enc,
        &act_enc,
    ];

    run_prop(
        "fuzz_table_codecs_reject_corrupted_truncated_and_adversarial_frames",
        240,
        0x7AB1_EF02,
        |rng, _| {
            // Mutate a valid frame (preserving header half the time to hit deep parser paths).
            let idx = rng.gen_range(valid_frames.len());
            let mutated = rng.corrupt_frame(valid_frames[idx], 7);
            assert_no_panic("mutated frame decode", || {
                if let Ok(v) = decode_attribute_value(&mutated) {
                    let re = encode_attribute_value(&v).unwrap();
                    assert_eq!(decode_attribute_value(&re).unwrap(), v);
                }
                if let Ok(v) = decode_table_schema(&mutated) {
                    let re = encode_table_schema(&v).unwrap();
                    assert_eq!(decode_table_schema(&re).unwrap(), v);
                }
                if let Ok(v) = decode_partition_range(&mutated) {
                    let re = encode_partition_range(&v).unwrap();
                    assert_eq!(decode_partition_range(&re).unwrap(), v);
                }
                if let Ok(v) = decode_partition_directory(&mutated) {
                    let re = encode_partition_directory(&v).unwrap();
                    assert_eq!(decode_partition_directory(&re).unwrap(), v);
                }
                if let Ok(v) = decode_transact_action(&mutated) {
                    let mut re = Vec::new();
                    encode_transact_action_into(&v, &mut re).unwrap();
                    assert_eq!(decode_transact_action(&re).unwrap(), v);
                }
                if let Ok(v) = decode_rpc_request(&mutated) {
                    let re = encode_rpc_request(&v).unwrap();
                    assert_eq!(decode_rpc_request(&re).unwrap(), v);
                }
                if let Ok(v) = decode_rpc_response(&mutated) {
                    let re = encode_rpc_response(&v).unwrap();
                    assert_eq!(decode_rpc_response(&re).unwrap(), v);
                }
            });

            // Completely adversarial payload with valid GJTB01 + kind header.
            let mut framed = Vec::from(*TABLE_WIRE_MAGIC);
            framed.push(1 + rng.gen_range(7) as u8);
            framed.extend(rng.adversarial_bytes(96));
            assert_no_panic("adversarial payload decode", || {
                let _ = decode_attribute_value(&framed);
                let _ = decode_table_schema(&framed);
                let _ = decode_partition_range(&framed);
                let _ = decode_partition_directory(&framed);
                let _ = decode_transact_action(&framed);
                let _ = decode_rpc_request(&framed);
                let _ = decode_rpc_response(&framed);
            });
        },
    );
}

#[test]
fn a63_tkv1_codec_contract_and_limits() {
    let sample = vec![
        OwnedTableKvOp::Put(b"\x82tbl/1/r/k1".to_vec(), b"value-one".to_vec()),
        OwnedTableKvOp::Delete(b"\x82tbl/1/r/k2".to_vec()),
        OwnedTableKvOp::Put(
            crate::auto_rag::AUTO_RAG_POLICY_PREFIX.to_vec(),
            b"rag".to_vec(),
        ),
    ];
    let allow = |k: &[u8]| k.starts_with(TABLE_KEY_PREFIX) || is_auto_rag_kv_key(k);
    let limits = Tkv1Limits::default();

    model::binary::assert_unchecksummed_codec_contract(
        &sample,
        model::binary::Magic::TableKvMutation,
        |ops| encode_tkv1_owned(ops),
        |raw| decode_tkv1_owned(raw, &limits, allow),
    );
    model::binary::assert_rejects_legacy_json(|raw| decode_tkv1_owned(raw, &limits, allow));

    // Unknown tag fails closed with Error::Corruption.
    let mut bad_tag = encode_tkv1_owned(&[OwnedTableKvOp::Delete(b"\x82tbl/a".to_vec())]).unwrap();
    bad_tag[8] = 99;
    assert!(matches!(
        decode_tkv1_owned(&bad_tag, &limits, allow),
        Err(model::Error::Corruption(_))
    ));

    // Disallowed key namespace fails closed with Error::InvalidArgument.
    let bad_ns =
        encode_tkv1_owned(&[OwnedTableKvOp::Put(b"unscoped/key".to_vec(), b"v".to_vec())]).unwrap();
    assert!(matches!(
        decode_tkv1_owned(&bad_ns, &limits, allow),
        Err(model::Error::InvalidArgument(_))
    ));

    // Bounded write cost enforcement rejects batches exceeding `max_write_bytes`.
    let encoded = encode_tkv1_owned(&sample).unwrap();
    let tight = Tkv1Limits {
        max_write_bytes: 16,
        ..limits
    };
    assert!(matches!(
        decode_tkv1_owned(&encoded, &tight, allow),
        Err(model::Error::InvalidArgument(_))
    ));
}

#[test]
fn platform_service_wire_tags_are_unique_and_stable() {
    assert_eq!(PlatformService::Console.to_tag(), 14);
    assert_eq!(PlatformService::Function.to_tag(), 15);
    assert_eq!(PlatformService::Kvstore.to_tag(), 16);
    for &service in PlatformService::ALL {
        assert_eq!(
            PlatformService::from_tag(service.to_tag()).unwrap(),
            service
        );
    }
}

#[test]
fn kvstore_platform_table_specs_validate_cleanly() {
    let specs = crate::table::platform_specs::kvstore_platform_table_specs();
    assert_eq!(specs.len(), 3);
    assert_eq!(specs[0].name, "_gamja.kvstore.data");
    assert_eq!(
        specs[0].ttl.as_ref().map(|t| t.attr_name.as_str()),
        Some("ttl_secs")
    );
    assert_eq!(specs[1].name, "_gamja.kvstore.pubsub");
    assert_eq!(
        specs[1].ttl.as_ref().map(|t| t.attr_name.as_str()),
        Some("ttl_secs")
    );
    assert_eq!(specs[2].name, "_gamja.kvstore.clusters");
    assert!(specs[2].ttl.is_none());
    for spec in &specs {
        assert_eq!(spec.service, PlatformService::Kvstore);
        assert_eq!(spec.key_schema.partition_key.name, "pk");
        assert_eq!(spec.key_schema.partition_key.kind, AttributeType::String);
        let sk = spec.key_schema.sort_key.as_ref().expect("sk required");
        assert_eq!(sk.name, "sk");
        assert_eq!(sk.kind, AttributeType::String);
        spec.validate().expect("kvstore spec must validate");
    }
}

#[test]
fn platform_managed_schema_item_bounds_and_codecs() {
    let spec = EnsurePlatformTableSpec {
        name: "_gamja.idp.directory".into(),
        service: PlatformService::Idp,
        key_schema: KeySchema {
            partition_key: KeyAttribute {
                name: "pk".into(),
                kind: AttributeType::String,
            },
            sort_key: Some(KeyAttribute {
                name: "sk".into(),
                kind: AttributeType::String,
            }),
        },
        lsis: Vec::new(),
        gsis: vec![GlobalSecondaryIndex {
            name: "by-email".into(),
            key_schema: KeySchema {
                partition_key: KeyAttribute {
                    name: "email".into(),
                    kind: AttributeType::String,
                },
                sort_key: None,
            },
            projection: Projection::All,
        }],
        ttl: Some(TtlSpec {
            attr_name: "expires_at".into(),
            enabled: true,
        }),
    };
    spec.validate().unwrap();

    let platform_schema = spec
        .to_table_schema(TableId(77), 1_700_000_000_000)
        .unwrap();
    assert!(platform_schema.is_platform_managed());
    assert_eq!(
        platform_schema.platform_service(),
        Some(PlatformService::Idp)
    );
    assert_eq!(platform_schema.max_item_bytes(), MAX_PLATFORM_ITEM_BYTES);
    assert_eq!(
        platform_schema.platform_table_arn().as_deref(),
        Some("arn:gamja:platform-table:::service/idp/_gamja.idp.directory")
    );
    assert!(spec.matches_existing(&platform_schema));

    // Binary codec contract for PlatformManaged TableSchema (GJTB01).
    model::binary::assert_unchecksummed_codec_contract(
        &platform_schema,
        model::binary::Magic::TableWire,
        encode_table_schema,
        decode_table_schema,
    );
    model::binary::assert_rejects_legacy_json(decode_table_schema);

    // EnsurePlatformTablesReq / Reply codec contracts.
    let ensure_req = EnsurePlatformTablesRequest {
        tables: vec![spec.clone()],
    };
    model::binary::assert_unchecksummed_codec_contract(
        &ensure_req,
        model::binary::Magic::TableWire,
        encode_ensure_platform_tables_request,
        decode_ensure_platform_tables_request,
    );
    let ensure_reply = EnsurePlatformTablesReply {
        tables: vec![EnsuredPlatformTable {
            table_id: TableId(77),
            name: "_gamja.idp.directory".into(),
            service: PlatformService::Idp,
            created: true,
        }],
    };
    model::binary::assert_unchecksummed_codec_contract(
        &ensure_reply,
        model::binary::Magic::TableWire,
        encode_ensure_platform_tables_reply,
        decode_ensure_platform_tables_reply,
    );

    // Naming & throughput invariants.
    let mut bad_user = sample_schema();
    bad_user.name = "_gamja.auth.users".into();
    assert!(bad_user.validate().is_err());

    let mut wrong_service = platform_schema.clone();
    wrong_service.name = "_gamja.s3.buckets".into();
    assert!(wrong_service.validate().is_err());

    let mut empty_suffix = platform_schema.clone();
    empty_suffix.name = "_gamja.idp.".into();
    assert!(empty_suffix.validate().is_err());

    let mut bad_case = platform_schema.clone();
    bad_case.name = "_gamja.idp.Users".into();
    assert!(bad_case.validate().is_err());

    let mut nonzero_rcu = platform_schema;
    nonzero_rcu.throughput.read_capacity_units = 1;
    assert!(nonzero_rcu.validate().is_err());

    // 16 MiB item limit on platform RPC codec vs 400 KiB limit on user RPC codec.
    let big_item = Item::from([
        (s("pk"), AttributeValue::S(s("user-1"))),
        (s("blob"), AttributeValue::B(vec![0xab; 512 * 1024])),
    ]);
    assert!(validate_item(&big_item).is_err());
    validate_item_with_limit(&big_item, MAX_PLATFORM_ITEM_BYTES).unwrap();

    let big_put = TableRpcRequest::PutItem(PutItemReq {
        table_id: TableId(77),
        item: big_item.clone(),
        condition: None,
        return_values: ReturnValues::None,
    });
    assert!(encode_rpc_request(&big_put).is_err());
    let framed_req = encode_platform_rpc_request(&big_put).unwrap();
    assert!(decode_rpc_request(&framed_req).is_err());
    assert_eq!(decode_platform_rpc_request(&framed_req).unwrap(), big_put);

    let big_resp = TableRpcResponse::GetItem(GetItemResp {
        item: Some(big_item),
    });
    assert!(encode_rpc_response(&big_resp).is_err());
    let framed_resp = encode_platform_rpc_response(&big_resp).unwrap();
    assert!(decode_rpc_response(&framed_resp).is_err());
    assert_eq!(
        decode_platform_rpc_response(&framed_resp).unwrap(),
        big_resp
    );
}

#[test]
fn wave15b_transact_decision_and_gsi_batch_codec_contracts() {
    let tid = TableId(77);
    let tx_id = TransactId([0xAB; 16]);
    let pid = PartitionId(9);

    let commit = TableRpcRequest::CommitTransact(CommitTransactReq {
        table_id: tid,
        tx_id,
        partition_id: pid,
    });
    model::binary::assert_unchecksummed_codec_contract(
        &commit,
        model::binary::Magic::TableWire,
        encode_rpc_request,
        decode_rpc_request,
    );
    let abort = TableRpcRequest::AbortTransact(AbortTransactReq {
        table_id: tid,
        tx_id,
        partition_id: pid,
    });
    model::binary::assert_unchecksummed_codec_contract(
        &abort,
        model::binary::Magic::TableWire,
        encode_rpc_request,
        decode_rpc_request,
    );

    let bad_commit = TableRpcRequest::CommitTransact(CommitTransactReq {
        table_id: TableId(0),
        tx_id,
        partition_id: pid,
    });
    assert!(encode_rpc_request(&bad_commit).is_err());

    let gsi_batch = TableRpcRequest::ApplyGsiBatch(ApplyGsiBatchReq {
        table_id: tid,
        partition_id: pid,
        mutations: vec![
            GsiMutation::Put {
                index_name: s("by_tag"),
                gsi_pk: KeyScalar::String(s("storage")),
                gsi_sk: Some(KeyScalar::Number(s("10"))),
                base_key: TableKey {
                    pk: KeyScalar::String(s("row-1")),
                    sk: Some(KeyScalar::Number(s("1"))),
                },
                projected_item: Item::from([
                    (s("pk"), AttributeValue::S(s("row-1"))),
                    (s("tag"), AttributeValue::S(s("storage"))),
                ]),
            },
            GsiMutation::Delete {
                index_name: s("by_tag"),
                gsi_pk: KeyScalar::String(s("stale")),
                gsi_sk: None,
                base_key: TableKey {
                    pk: KeyScalar::String(s("row-2")),
                    sk: None,
                },
            },
        ],
    });
    model::binary::assert_unchecksummed_codec_contract(
        &gsi_batch,
        model::binary::Magic::TableWire,
        encode_rpc_request,
        decode_rpc_request,
    );

    // Deterministic GSI partition routing & QueryReq GSI PK extraction.
    let schema = sample_schema();
    let gsi_name = schema.gsis[0].name.clone();
    let gsi_pk_attr = schema.gsis[0].key_schema.partition_key.name.clone();
    let q = QueryReq {
        table_id: schema.id,
        index_name: Some(gsi_name.clone()),
        key_condition: KeyCondition {
            expression: format!("{gsi_pk_attr} = :g"),
            expr_attr_names: BTreeMap::new(),
            expr_attr_values: BTreeMap::from([(s(":g"), AttributeValue::S(s("alpha")))]),
        },
        filter: None,
        projection_expr: None,
        expr_attr_names: BTreeMap::new(),
        consistent_read: false,
        scan_index_forward: true,
        limit: 10,
        exclusive_start_key: None,
    };
    assert!(q.extract_base_partition_key_bytes(&schema).is_none());
    let (idx_name, gsi_pk_bytes) = q.extract_gsi_partition_key_bytes(&schema).unwrap();
    assert_eq!(idx_name, gsi_name);
    assert_eq!(
        gsi_pk_bytes,
        KeyScalar::String(s("alpha")).encode_order_key().unwrap()
    );

    // Distribution across 4 partitions is deterministic and non-degenerate.
    let mut buckets = [0usize; 4];
    for i in 0..64 {
        let pk_ord = KeyScalar::String(format!("gsi-key-{i}"))
            .encode_order_key()
            .unwrap();
        let p = gsi_partition_index(&gsi_name, &pk_ord, 4).unwrap();
        assert_eq!(p, gsi_partition_index(&gsi_name, &pk_ord, 4).unwrap());
        buckets[p] += 1;
    }
    assert!(
        buckets.iter().all(|&count| count > 0),
        "buckets={buckets:?}"
    );
    assert!(gsi_partition_index(&gsi_name, &gsi_pk_bytes, 0).is_err());
    assert_eq!(gsi_partition_index(&gsi_name, &gsi_pk_bytes, 1).unwrap(), 0);
}

#[test]
fn pre_upgrade_v1_schema_and_mixed_version_rpc_codecs_decode_cleanly() {
    // Exact pre-PR v1 standalone TableSchema wire bytes (FrameKind = 2, no trailing incarnation u64).
    let mut v1_body = Vec::new();
    v1_body.extend_from_slice(&42u64.to_be_bytes()); // TableId(42)
    v1_body.extend_from_slice(&6u32.to_be_bytes()); // name len = 6
    v1_body.extend_from_slice(b"orders");
    v1_body.push(0); // TableOwnership::User
    v1_body.extend_from_slice(&2u32.to_be_bytes()); // pk name len = 2
    v1_body.extend_from_slice(b"pk");
    v1_body.push(0); // AttributeType::String
    v1_body.push(0); // sort_key = None
    for _ in 0..6 {
        v1_body.extend_from_slice(&0u32.to_be_bytes()); // lsis, gsis, vector, sparse, payload, multi_vector
    }
    v1_body.push(0); // ttl = None
    v1_body.extend_from_slice(&5u64.to_be_bytes()); // read_capacity_units
    v1_body.extend_from_slice(&5u64.to_be_bytes()); // write_capacity_units
    v1_body.extend_from_slice(&1_700_000_000_000u64.to_be_bytes()); // created_at_ms

    let mut v1_frame = Vec::with_capacity(7 + v1_body.len());
    v1_frame.extend_from_slice(super::TABLE_WIRE_MAGIC);
    v1_frame.push(2); // legacy FrameKind::TableSchema (v1)
    v1_frame.extend_from_slice(&v1_body);

    let decoded_v1 = decode_table_schema(&v1_frame).expect("pre-upgrade v1 schema must decode");
    assert_eq!(decoded_v1.id, TableId(42));
    assert_eq!(decoded_v1.name, "orders");
    assert_eq!(decoded_v1.created_at_ms, 1_700_000_000_000);
    assert_eq!(decoded_v1.incarnation, 0);
    assert_ne!(decoded_v1.incarnation_fingerprint(), 0);

    // Every truncation and any trailing byte on a legacy v1 frame must still fail closed.
    for cut in 0..v1_frame.len() {
        assert!(decode_table_schema(&v1_frame[..cut]).is_err());
    }
    let mut v1_trailing = v1_frame.clone();
    v1_trailing.push(0);
    assert!(decode_table_schema(&v1_trailing).is_err());

    // Golden prior v2 schema: tag 10 + original v1 body + incarnation.
    let mut v2_frame = v1_frame.clone();
    v2_frame[6] = 10;
    v2_frame.extend_from_slice(&0x1122_3344_5566_7788u64.to_be_bytes());
    let decoded_v2 = decode_table_schema(&v2_frame).unwrap();
    assert!(!decoded_v2.stream_enabled());
    assert_eq!(decoded_v2.schema_version, 0);
    assert_eq!(decoded_v2.stream_specification, None);
    let upgraded = decoded_v2.clone();
    let encoded_v3 = encode_table_schema(&upgraded).unwrap();
    assert_eq!(encoded_v3[6], 11);
    assert_eq!(decode_table_schema(&encoded_v3).unwrap(), upgraded);
    for cut in 0..encoded_v3.len() {
        assert!(decode_table_schema(&encoded_v3[..cut]).is_err());
    }
    assert_ne!(
        decoded_v1.incarnation_fingerprint(),
        decoded_v2.incarnation_fingerprint()
    );

    // Hard cut (#889): the id-carrying CreateTable tags 23 (v1) and 28 (v2) are gone; only the
    // id-less spec tag 29 decodes, and it preserves the incarnation.
    for legacy_tag in [23u8, 28] {
        let mut legacy_create_req = Vec::new();
        legacy_create_req.extend_from_slice(super::TABLE_WIRE_MAGIC);
        legacy_create_req.push(5); // FrameKind::RpcRequest
        legacy_create_req.push(legacy_tag);
        legacy_create_req.extend_from_slice(&v1_body);
        assert!(decode_rpc_request(&legacy_create_req).is_err());
    }
    let upgraded_spec = super::TableSpec::from(upgraded.clone());
    let spec_create_req = encode_rpc_request(&TableRpcRequest::CreateTable(Box::new(
        upgraded_spec.clone(),
    )))
    .unwrap();
    assert_eq!(spec_create_req[7], 30);
    assert_eq!(
        decode_rpc_request(&spec_create_req).unwrap(),
        TableRpcRequest::CreateTable(Box::new(upgraded_spec.clone()))
    );

    // Mixed-version RPC 2: legacy v1 TableSchema response (tag 13) and multi-entry TableList (tag 20).
    let mut legacy_schema_resp = Vec::new();
    legacy_schema_resp.extend_from_slice(super::TABLE_WIRE_MAGIC);
    legacy_schema_resp.push(6); // FrameKind::RpcResponse
    legacy_schema_resp.push(13); // legacy RespTag::TableSchema (v1)
    legacy_schema_resp.extend_from_slice(&v1_body);
    assert_eq!(
        decode_rpc_response(&legacy_schema_resp).unwrap(),
        TableRpcResponse::TableSchema(Box::new(decoded_v1.clone()))
    );

    let mut v1_body_second = v1_body.clone();
    v1_body_second[..8].copy_from_slice(&43u64.to_be_bytes());
    let mut expected_second = decoded_v1.clone();
    expected_second.id = TableId(43);
    let mut legacy_list_resp = Vec::new();
    legacy_list_resp.extend_from_slice(super::TABLE_WIRE_MAGIC);
    legacy_list_resp.push(6); // FrameKind::RpcResponse
    legacy_list_resp.push(20); // legacy RespTag::TableList (v1)
    legacy_list_resp.extend_from_slice(&2u32.to_be_bytes());
    legacy_list_resp.extend_from_slice(&v1_body);
    legacy_list_resp.extend_from_slice(&v1_body_second);
    assert_eq!(
        decode_rpc_response(&legacy_list_resp).unwrap(),
        TableRpcResponse::TableList(vec![decoded_v1.clone(), expected_second])
    );

    // Upgraded TableSchema (tag 21) and multi-entry TableList (tag 22) preserve distinct incarnations.
    let mut upgraded_second = upgraded.clone();
    upgraded_second.id = TableId(43);
    upgraded_second.incarnation = 0x99aa_bbcc_ddee_ff01;
    let v2_schema_resp =
        encode_rpc_response(&TableRpcResponse::TableSchema(Box::new(upgraded.clone()))).unwrap();
    assert_eq!(v2_schema_resp[7], 23);
    assert_eq!(
        decode_rpc_response(&v2_schema_resp).unwrap(),
        TableRpcResponse::TableSchema(Box::new(upgraded.clone()))
    );
    let v2_list_resp = encode_rpc_response(&TableRpcResponse::TableList(vec![
        upgraded.clone(),
        upgraded_second.clone(),
    ]))
    .unwrap();
    assert_eq!(v2_list_resp[7], 24);
    assert_eq!(
        decode_rpc_response(&v2_list_resp).unwrap(),
        TableRpcResponse::TableList(vec![upgraded, upgraded_second])
    );

    // Fenced RPC roundtrip + fail-closed rejection of empty fences and nested Fenced.
    let fenced_req = TableRpcRequest::Fenced {
        fences: vec![(TableId(42), decoded_v1.incarnation_fingerprint())],
        inner: Box::new(TableRpcRequest::GetTableSchema(TableId(42))),
    };
    let fenced_bytes = encode_rpc_request(&fenced_req).unwrap();
    assert_eq!(decode_rpc_request(&fenced_bytes).unwrap(), fenced_req);
    assert!(
        encode_rpc_request(&TableRpcRequest::Fenced {
            fences: Vec::new(),
            inner: Box::new(TableRpcRequest::ListTables),
        })
        .is_err()
    );
    assert!(
        encode_rpc_request(&TableRpcRequest::Fenced {
            fences: vec![(TableId(42), 1)],
            inner: Box::new(fenced_req.clone()),
        })
        .is_err()
    );

    // Explicit wire-version negotiation & V1 encoding for rolling upgrades.
    assert_eq!(
        TableWireVersion::from_header_value(None).unwrap(),
        TableWireVersion::V1
    );
    assert_eq!(
        TableWireVersion::from_header_value(Some("1")).unwrap(),
        TableWireVersion::V1
    );
    assert_eq!(
        TableWireVersion::from_header_value(Some("2")).unwrap(),
        TableWireVersion::V2
    );
    assert_eq!(
        TableWireVersion::from_header_value(Some("3")).unwrap(),
        TableWireVersion::V3
    );
    assert!(TableWireVersion::from_header_value(Some("0")).is_err());
    assert!(TableWireVersion::from_header_value(Some("v2")).is_err());

    let v1_create_req = encode_rpc_request_versioned(
        &TableRpcRequest::CreateTable(Box::new(upgraded_spec.clone())),
        TableWireVersion::V1,
    )
    .unwrap();
    assert_eq!(v1_create_req[7], 29);
    assert_eq!(
        decode_rpc_request(&v1_create_req).unwrap(),
        decode_rpc_request(&spec_create_req).unwrap()
    );

    // Fenced requests must fail closed when encoding as V1 (cannot silently drop fences).
    let fence_err = encode_rpc_request_versioned(&fenced_req, TableWireVersion::V1).unwrap_err();
    assert!(matches!(fence_err, model::Error::Conflict(_)));

    let v1_schema_resp = encode_rpc_response_versioned(
        &TableRpcResponse::TableSchema(Box::new(decoded_v2.clone())),
        TableWireVersion::V1,
    )
    .unwrap();
    assert_eq!(v1_schema_resp, legacy_schema_resp);
    assert_eq!(v1_schema_resp[7], 13);

    let v1_list_resp = encode_rpc_response_versioned(
        &TableRpcResponse::TableList(vec![decoded_v2.clone()]),
        TableWireVersion::V1,
    )
    .unwrap();
    assert_eq!(v1_list_resp[7], 20);
    assert_eq!(
        decode_rpc_response(&v1_list_resp).unwrap(),
        TableRpcResponse::TableList(vec![decoded_v1.clone()])
    );

    // Platform variants respect TableWireVersion identically.
    let plat_v1_create = encode_platform_rpc_request_versioned(
        &TableRpcRequest::CreateTable(Box::new(upgraded_spec)),
        TableWireVersion::V1,
    )
    .unwrap();
    assert_eq!(plat_v1_create[7], 29);
    assert!(encode_platform_rpc_request_versioned(&fenced_req, TableWireVersion::V1).is_err());
    let plat_v1_schema = encode_platform_rpc_response_versioned(
        &TableRpcResponse::TableSchema(Box::new(decoded_v2)),
        TableWireVersion::V1,
    )
    .unwrap();
    assert_eq!(plat_v1_schema[7], 13);
}

#[test]
fn stream_schema_v3_roundtrip_and_wire_versions_fail_closed() {
    let mut schema = sample_schema();
    let spec = StreamSpecification {
        enabled: true,
        view_type: Some(StreamViewType::NewAndOldImages),
        label_ms: 1234,
    };
    let update = TableSchemaUpdate::SetStreamSpecification(spec.clone());
    assert!(schema.apply_schema_update(0, &update).unwrap());
    assert_eq!(schema.schema_version, 1);
    assert_eq!(schema.stream_specification, Some(spec));
    assert!(!schema.apply_schema_update(1, &update).unwrap());
    let prior = schema.clone();
    assert!(schema.apply_schema_update(0, &update).is_err());
    assert_eq!(schema, prior);
    assert_eq!(
        decode_table_schema(&encode_table_schema(&schema).unwrap()).unwrap(),
        schema
    );
    model::binary::assert_unchecksummed_codec_contract(
        &schema,
        model::binary::Magic::TableWire,
        encode_table_schema,
        decode_table_schema,
    );
    let resp = TableRpcResponse::TableSchema(Box::new(schema.clone()));
    model::binary::assert_unchecksummed_codec_contract(
        &resp,
        model::binary::Magic::TableWire,
        encode_rpc_response,
        decode_rpc_response,
    );
    assert!(encode_rpc_response_versioned(&resp, TableWireVersion::V2).is_err());
    assert_eq!(
        decode_rpc_response(&encode_rpc_response(&resp).unwrap()).unwrap(),
        resp
    );
    let req = TableRpcRequest::UpdateTableSchema {
        table_id: schema.id,
        expected_schema_version: 1,
        update,
    };
    assert!(encode_rpc_request_versioned(&req, TableWireVersion::V2).is_err());
    assert_eq!(
        decode_rpc_request(&encode_rpc_request(&req).unwrap()).unwrap(),
        req
    );
}
