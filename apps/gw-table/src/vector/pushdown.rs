//! Parallel partition scatter-gather pushdown and selective `BatchGet` hydration
//! for multi-partition vector, hybrid, and multi-vector queries.

use super::http::VectorGatewayBackend;
use crate::mapper::batch::ReadRoutes;
use crate::{
    coordinator_2pc::PartitionExecutor,
    error::{DynamoError, DynamoErrorCode, DynamoErrorMapper},
};
use contracts::table::{
    BatchGetReq, BatchGetTableKeys, Item, MAX_BATCH_GET_ITEMS, PartitionRange, TableId, TableKey,
    TableSchema, VectorSearchPort, batch_read,
};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    sync::Arc,
};

/// Telemetry summarizing multi-partition pushdown fan-out and selective winner hydration.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PushdownStats {
    pub pushdown_partitions: usize,
    pub local_topk_merged: usize,
    pub hydrated_items: usize,
}

/// Dispatches a read-only vector/hybrid/multivec query concurrently across `partitions`.
pub(crate) fn scatter_gather_partitions<Resp, F>(
    partitions: &[PartitionRange],
    table_id: TableId,
    vector_backend: &dyn VectorGatewayBackend,
    op: F,
) -> Result<Vec<Resp>, DynamoError>
where
    Resp: Send + 'static,
    F: Fn(&dyn VectorSearchPort) -> model::Result<Resp> + Send + Sync + 'static,
{
    let ports: Vec<Arc<dyn VectorSearchPort>> = partitions
        .iter()
        .map(|part| vector_backend.vector_port_for_partition(table_id, part.id))
        .collect::<Result<_, _>>()?;

    if ports.len() <= 1 {
        return ports
            .into_iter()
            .map(|port| op(port.as_ref()).map_err(DynamoErrorMapper::from_model_error))
            .collect();
    }

    let results = model::exec::global_fanout_pool()
        .map(ports, move |port| {
            op(port.as_ref()).map_err(DynamoErrorMapper::from_model_error)
        })
        .map_err(|_| {
            DynamoError::new(
                DynamoErrorCode::InternalServerError,
                "partition scatter-gather worker panicked",
            )
        })?;
    results.into_iter().collect()
}

/// The merge pipeline visits winners in rank order. Keep their original keys
/// even when the projected response no longer contains the stripped attribute.
pub(crate) fn hydrate_missing_items(
    schema: &TableSchema,
    keys: &[TableKey],
    consistent_read: bool,
    strip_attr: Option<&str>,
    executor: &dyn PartitionExecutor,
) -> Result<HashMap<Vec<u8>, Item>, DynamoError> {
    let mut seen = HashSet::new();
    let mut unique = Vec::new();
    for key in keys {
        if seen.insert(canonical_key_bytes(key)?) {
            unique.push(key.clone());
        }
    }
    let mut hydrated = HashMap::new();
    for chunk in unique.chunks(MAX_BATCH_GET_ITEMS) {
        let mut pending = chunk;
        // At most one page per winner. Every successful page consumes at
        // least one occurrence, even if the row was deleted after ranking.
        while !pending.is_empty() {
            let req = BatchGetReq {
                page_bytes: None,
                tables: vec![BatchGetTableKeys {
                    table_id: schema.id,
                    keys: pending.to_vec(),
                    consistent_read,
                    projection_expr: None,
                    expr_attr_names: BTreeMap::new(),
                }],
            };
            let mut keys = pending.iter();
            let consumed = batch_read::visit(
                &req,
                schema.max_item_bytes(),
                usize::MAX,
                &ReadRoutes(executor),
                |_, item| {
                    let key = keys.next().ok_or_else(|| {
                        DynamoError::new(
                            DynamoErrorCode::InternalServerError,
                            "unexpected vector hydration occurrence",
                        )
                    })?;
                    if let Some(mut row) = item {
                        if let Some(attr) = strip_attr {
                            row.remove(attr);
                        }
                        hydrated.insert(canonical_key_bytes(key)?, row);
                    }
                    Ok(true)
                },
            )?
            .processed;
            if consumed == 0 {
                return Err(DynamoError::new(
                    DynamoErrorCode::InternalServerError,
                    "vector hydration made no progress",
                ));
            }
            pending = &pending[consumed..];
        }
    }
    Ok(hydrated)
}

pub(crate) fn canonical_key_bytes(key: &TableKey) -> Result<Vec<u8>, DynamoError> {
    key.encode_composite_key()
        .map_err(|e| DynamoError::validation(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{MapCluster, TestTablePort, impl_table_port, make_schema, split_dir};
    use contracts::table::{
        AttributeValue, BatchGetResp, BatchGetTableItems, CompactVectorsReq, CompactVectorsResp,
        HybridQueryReq, HybridQueryResp, KeyScalar, MultiVectorQueryReq, MultiVectorQueryResp,
        PartitionId, VectorQueryReq, VectorQueryResp, partition_out_of_split_range,
    };
    use model::{Error as ModelError, Result as ModelResult};
    use std::sync::atomic::{AtomicBool, Ordering};

    struct MockVecPort {
        pid: PartitionId,
        panic: bool,
    }

    impl VectorSearchPort for MockVecPort {
        fn vector_query(&self, _: &VectorQueryReq) -> ModelResult<VectorQueryResp> {
            if self.panic {
                panic!("simulated vector worker panic");
            }
            Ok(VectorQueryResp {
                hits: Vec::new(),
                probed_lists: self.pid.0 as usize,
            })
        }
        fn compact_vectors(&self, _: &CompactVectorsReq) -> ModelResult<CompactVectorsResp> {
            Err(ModelError::NotFound)
        }
        fn hybrid_query(&self, _: &HybridQueryReq) -> ModelResult<HybridQueryResp> {
            Err(ModelError::NotFound)
        }
        fn multi_vector_query(&self, _: &MultiVectorQueryReq) -> ModelResult<MultiVectorQueryResp> {
            Err(ModelError::NotFound)
        }
    }

    struct MockVecBackend {
        ports: BTreeMap<PartitionId, Arc<dyn VectorSearchPort>>,
    }

    impl VectorGatewayBackend for MockVecBackend {
        fn vector_port_for_partition(
            &self,
            _: TableId,
            partition_id: PartitionId,
        ) -> Result<Arc<dyn VectorSearchPort>, DynamoError> {
            self.ports
                .get(&partition_id)
                .cloned()
                .ok_or_else(|| DynamoError::not_found("port"))
        }
        fn primary_vector_port(&self) -> Result<Arc<dyn VectorSearchPort>, DynamoError> {
            Err(DynamoError::not_found("unused"))
        }
        fn compact_vectors_cluster(
            &self,
            _: &CompactVectorsReq,
        ) -> Result<CompactVectorsResp, DynamoError> {
            Err(DynamoError::not_found("unused"))
        }
    }

    fn dummy_vec_req() -> VectorQueryReq {
        VectorQueryReq {
            table_id: TableId(1),
            index_name: "idx".into(),
            partition_key: None,
            vector: vec![1.0],
            top_k: 5,
            nprobe: None,
            oversample: None,
            filter: None,
            consistent_read: false,
            include_vector: false,
            include_item: false,
        }
    }

    #[test]
    fn scatter_gather_inlines_singleton_preserves_order_and_isolates_panic() {
        let dir = split_dir(TableId(1), 1, &["m", "t"]);
        let backend = MockVecBackend {
            ports: BTreeMap::from([
                (
                    PartitionId(1),
                    Arc::new(MockVecPort {
                        pid: PartitionId(1),
                        panic: false,
                    }) as Arc<dyn VectorSearchPort>,
                ),
                (
                    PartitionId(2),
                    Arc::new(MockVecPort {
                        pid: PartitionId(2),
                        panic: false,
                    }) as Arc<dyn VectorSearchPort>,
                ),
                (
                    PartitionId(3),
                    Arc::new(MockVecPort {
                        pid: PartitionId(3),
                        panic: false,
                    }) as Arc<dyn VectorSearchPort>,
                ),
            ]),
        };

        // Singleton runs inline on the caller thread.
        let caller_tid = std::thread::current().id();
        let single_tids =
            scatter_gather_partitions(&dir.partitions[..1], TableId(1), &backend, |_| {
                Ok(std::thread::current().id())
            })
            .unwrap();
        assert_eq!(single_tids, vec![caller_tid]);

        // Multi-partition preserves exact partition order.
        let req = dummy_vec_req();
        let resps = scatter_gather_partitions(&dir.partitions, TableId(1), &backend, move |p| {
            p.vector_query(&req)
        })
        .unwrap();
        let probed: Vec<usize> = resps.into_iter().map(|r| r.probed_lists).collect();
        assert_eq!(probed, vec![1, 2, 3]);

        // Worker panic is isolated and mapped to InternalServerError.
        let panic_backend = MockVecBackend {
            ports: BTreeMap::from([
                (
                    PartitionId(1),
                    Arc::new(MockVecPort {
                        pid: PartitionId(1),
                        panic: false,
                    }) as Arc<dyn VectorSearchPort>,
                ),
                (
                    PartitionId(2),
                    Arc::new(MockVecPort {
                        pid: PartitionId(2),
                        panic: true,
                    }) as Arc<dyn VectorSearchPort>,
                ),
            ]),
        };
        let req = dummy_vec_req();
        let err =
            scatter_gather_partitions(&dir.partitions[..2], TableId(1), &panic_backend, move |p| {
                p.vector_query(&req)
            })
            .unwrap_err();
        assert_eq!(err.code, DynamoErrorCode::InternalServerError);
        assert!(err.message.contains("scatter-gather worker panicked"));
    }

    struct MockHydratePort {
        items: BTreeMap<String, Item>,
        fail_moved_once: AtomicBool,
        panic_batch: bool,
    }

    impl TestTablePort for MockHydratePort {
        fn batch_get(&self, req: &BatchGetReq) -> ModelResult<BatchGetResp> {
            if self.panic_batch {
                panic!("simulated hydration worker panic");
            }
            if self.fail_moved_once.swap(false, Ordering::AcqRel) {
                return Err(partition_out_of_split_range(TableId(1), 1));
            }
            Ok(BatchGetResp {
                tables: req
                    .tables
                    .iter()
                    .map(|t| BatchGetTableItems {
                        table_id: t.table_id,
                        items: t
                            .keys
                            .iter()
                            .filter_map(|k| match &k.pk {
                                KeyScalar::String(pk) => self.items.get(pk).cloned(),
                                _ => None,
                            })
                            .collect(),
                        unprocessed_keys: Vec::new(),
                    })
                    .collect(),
            })
        }
    }
    impl_table_port!(MockHydratePort);

    fn mk_item(pk: &str) -> Item {
        BTreeMap::from([
            ("pk".into(), AttributeValue::S(pk.into())),
            ("vec".into(), AttributeValue::S("strip-me".into())),
            ("v".into(), AttributeValue::S(format!("val-{pk}"))),
        ])
    }

    fn pk_key(pk: &str) -> TableKey {
        TableKey {
            pk: KeyScalar::String(pk.into()),
            sk: None,
        }
    }

    #[test]
    fn hydrate_missing_items_handles_parallel_move_and_panic() {
        let schema = make_schema(1, "docs", false, 0, 0);
        let dir = split_dir(TableId(1), 1, &["m"]);
        let p1 = Arc::new(MockHydratePort {
            items: BTreeMap::from([("alpha".into(), mk_item("alpha"))]),
            fail_moved_once: AtomicBool::new(false),
            panic_batch: false,
        });
        let p2 = Arc::new(MockHydratePort {
            items: BTreeMap::from([("zeta".into(), mk_item("zeta"))]),
            fail_moved_once: AtomicBool::new(true),
            panic_batch: false,
        });
        let exec = MapCluster::with_ports(
            Some(schema.clone()),
            Some(dir.clone()),
            BTreeMap::from([(PartitionId(1), p1), (PartitionId(2), p2)]),
        );

        let keys = vec![pk_key("alpha"), pk_key("zeta"), pk_key("alpha")];
        let hydrated =
            hydrate_missing_items(&schema, &keys, true, Some("vec"), exec.as_ref()).unwrap();
        assert_eq!(hydrated.len(), 2);
        let alpha = &hydrated[&canonical_key_bytes(&pk_key("alpha")).unwrap()];
        let zeta = &hydrated[&canonical_key_bytes(&pk_key("zeta")).unwrap()];
        assert_eq!(alpha.get("v"), Some(&AttributeValue::S("val-alpha".into())));
        assert_eq!(zeta.get("v"), Some(&AttributeValue::S("val-zeta".into())));
        assert!(!alpha.contains_key("vec"));
        assert!(!zeta.contains_key("vec"));

        // Panic during parallel hydration maps to InternalServerError.
        let p_ok = Arc::new(MockHydratePort {
            items: BTreeMap::from([("alpha".into(), mk_item("alpha"))]),
            fail_moved_once: AtomicBool::new(false),
            panic_batch: false,
        });
        let p_panic = Arc::new(MockHydratePort {
            items: BTreeMap::new(),
            fail_moved_once: AtomicBool::new(false),
            panic_batch: true,
        });
        let panic_exec = MapCluster::with_ports(
            Some(schema.clone()),
            Some(dir),
            BTreeMap::from([(PartitionId(1), p_ok), (PartitionId(2), p_panic)]),
        );
        let err =
            hydrate_missing_items(&schema, &keys, false, None, panic_exec.as_ref()).unwrap_err();
        assert_eq!(err.code, DynamoErrorCode::InternalServerError);
        assert!(err.message.contains("panic"));
    }
}
