use super::*;
use crate::{
    test_support::{MapCluster, TestTablePort, impl_table_port, make_schema, split_dir, test_adm},
    vector::pushdown::{canonical_key_bytes, hydrate_missing_items},
};
use contracts::table::{
    AttributeValue, BatchGetResp, BatchGetTableItems, Item, KeyScalar, MAX_ITEM_BYTES,
    TableRpcRequest, TableRpcResponse, codec::BatchGetBudget, decode_rpc_request,
    encode_rpc_request, encode_rpc_response, partition_out_of_split_range,
};
use parking_lot::{Condvar, Mutex};
use serde_json::json;
use std::{
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};

const NAME: &str = "cerulean-series";
const CAP: usize = 72 * 1024;

#[derive(Default)]
struct Measurements {
    grants: usize,
    live: usize,
    completion: Vec<usize>,
}

#[derive(Default)]
struct Probe {
    state: Mutex<Measurements>,
    ready: Condvar,
}

struct Port {
    index: usize,
    probe: Arc<Probe>,
    first: AtomicBool,
    moved: AtomicBool,
    blocked: AtomicBool,
    yield_second: AtomicBool,
}

fn row(pk: &str) -> Item {
    BTreeMap::from([
        ("marker".into(), AttributeValue::S(format!("\n{pk}\""))),
        (
            "data".into(),
            AttributeValue::B(vec![pk.as_bytes()[0]; 8192]),
        ),
    ])
}

impl TestTablePort for Port {
    fn batch_get(&self, req: &BatchGetReq) -> model::Result<BatchGetResp> {
        let wire = encode_rpc_request(&TableRpcRequest::BatchGet(req.clone()))?;
        assert_eq!(
            decode_rpc_request(&wire)?,
            TableRpcRequest::BatchGet(req.clone())
        );
        let grant = req.page_bytes.expect("reserved credit") as usize;
        if self.moved.swap(false, Ordering::AcqRel) {
            return Err(partition_out_of_split_range(TableId(79), 1));
        }
        let mut budget = BatchGetBudget::new(req, MAX_ITEM_BYTES, usize::MAX)?;
        let mut stopped = self.blocked.load(Ordering::Acquire);
        let mut tables = Vec::new();
        for (index, entry) in req.tables.iter().enumerate() {
            assert!(entry.consistent_read);
            assert_eq!(entry.keys.len(), 1);
            if entry.projection_expr.is_some() {
                assert_eq!(entry.projection_expr.as_deref(), Some("#m, #d"));
                assert_eq!(entry.expr_attr_names["#m"], "marker");
            }
            let KeyScalar::String(pk) = &entry.keys[0].pk else {
                panic!("string fixture")
            };
            let item = (pk != "absent").then(|| row(pk));
            stopped |= index == 1 && self.yield_second.swap(false, Ordering::AcqRel);
            if !stopped {
                stopped = !budget.admit(
                    item.as_ref()
                        .map(BatchGetBudget::item_bytes)
                        .transpose()?
                        .unwrap_or_default(),
                )?;
            }
            tables.push(BatchGetTableItems {
                table_id: entry.table_id,
                items: if stopped {
                    Vec::new()
                } else {
                    item.into_iter().collect()
                },
                unprocessed_keys: if stopped {
                    entry.keys.clone()
                } else {
                    Vec::new()
                },
            });
        }
        let result = BatchGetResp { tables };
        let live = encode_rpc_response(&TableRpcResponse::BatchGet(result.clone()))?.len();
        assert!(live <= grant);
        if self.first.swap(false, Ordering::AcqRel) {
            let mut state = self.probe.state.lock();
            state.grants += grant;
            state.live += live;
            // The last partition owns the first requested key. Make it finish
            // after another partition has already materialized its result.
            if self.index == 4 && state.completion.is_empty() {
                assert!(
                    !self
                        .probe
                        .ready
                        .wait_for(&mut state, Duration::from_secs(5))
                        .timed_out()
                );
            }
            state.completion.push(self.index);
            self.probe.ready.notify_all();
        }
        Ok(result)
    }
}
impl_table_port!(Port);

fn cluster(count: usize) -> (Arc<MapCluster<Port>>, Arc<Probe>) {
    let schema = make_schema(79, NAME, false, 0, 0);
    let dir = split_dir(schema.id, 1, &["g", "m", "t"][..count - 1]);
    let probe = Arc::new(Probe::default());
    let ports = (1..=count)
        .map(|index| {
            (
                PartitionId(index as u64),
                Arc::new(Port {
                    index,
                    probe: probe.clone(),
                    first: AtomicBool::new(true),
                    moved: AtomicBool::new(false),
                    blocked: AtomicBool::new(false),
                    yield_second: AtomicBool::new(false),
                }),
            )
        })
        .collect();
    (
        MapCluster::with_ports(Some(schema), Some(dir), ports),
        probe,
    )
}

fn key(pk: &str) -> TableKey {
    TableKey {
        pk: KeyScalar::String(pk.into()),
        sk: None,
    }
}

#[test]
fn live_frames_share_one_grant_and_reconstruct_projected_interleaved_slots() {
    for n in [1, 2, 4] {
        let (ex, probe) = cluster(n);
        if n == 4 {
            ex.port(PartitionId(2)).moved.store(true, Ordering::Release);
            *ex.refreshed_dir.lock().unwrap() =
                Some(Arc::new(split_dir(TableId(79), 2, &["g", "m", "t"])));
        }
        let names = [
            "zulu", "amber", "nadir", "haze", "absent", "zulu", "amber", "nadir", "haze", "amber",
            "zulu",
        ];
        let mut req = BatchGetReq {
            page_bytes: Some(CAP as u32),
            tables: vec![BatchGetTableKeys {
                table_id: TableId(79),
                keys: names.iter().map(|name| key(name)).collect(),
                consistent_read: true,
                projection_expr: Some("#m, #d".into()),
                expr_attr_names: BTreeMap::from([
                    ("#m".into(), "marker".into()),
                    ("#d".into(), "data".into()),
                ]),
            }],
        };
        let mut markers = Vec::new();
        let mut peak = 0;
        let mut pages = 0;
        while !req.tables[0].keys.is_empty() {
            let (reply, progress) =
                batch_read::collect(&req, MAX_ITEM_BYTES, &ReadRoutes(ex.as_ref())).unwrap();
            assert!(
                encode_rpc_response(&TableRpcResponse::BatchGet(reply.clone()))
                    .unwrap()
                    .len()
                    <= CAP
            );
            peak = peak.max(progress.peak_live_bytes);
            let entry = reply.tables.into_iter().next().unwrap();
            if pages == 0 {
                assert_eq!(entry.items.len(), 8);
            }
            assert!(req.tables[0].keys.ends_with(&entry.unprocessed_keys));
            assert!(entry.unprocessed_keys.len() < req.tables[0].keys.len());
            req.tables[0].keys = entry.unprocessed_keys;
            markers.extend(
                entry
                    .items
                    .into_iter()
                    .map(|mut item| item.remove("marker").unwrap()),
            );
            pages += 1;
        }
        assert_eq!(pages, 2);
        assert_eq!(
            markers,
            names
                .iter()
                .filter(|&&k| k != "absent")
                .map(|k| row(k)["marker"].clone())
                .collect::<Vec<_>>()
        );
        let stats = probe.state.lock();
        assert_eq!(stats.completion.len(), n);
        assert!(peak >= stats.live && peak <= CAP);
        assert!(stats.live <= stats.grants && stats.grants <= CAP);
        if n == 4 {
            assert_ne!(stats.completion[0], 4);
            assert_eq!(ex.directory(TableId(79)).unwrap().epoch, 2);
        }
        eprintln!(
            "shards={n} peak_live={peak} first_wave_live={} reserved={} cap={CAP}",
            stats.live, stats.grants
        );
    }
}

#[test]
fn gateway_exact_json_budget_preserves_options_on_retry() {
    let (ex, _) = cluster(4);
    let names = ["zulu", "amber", "nadir", "haze", "absent", "zulu"];
    let keys: Vec<_> = names.iter().map(|name| json!({"pk":{"S":name}})).collect();
    let options = json!({"ConsistentRead":true,"ProjectionExpression":"#m, #d",
        "ExpressionAttributeNames":{"#m":"marker","#d":"data"},"Keys":keys});
    let mut body = json!({"RequestItems":{(NAME):options}});
    let mut deferred = options.clone();
    deferred["Keys"] = json!(&keys[2..]);
    let first = json!({"Responses":{(NAME):[encode_item(&row("zulu")).unwrap(),encode_item(&row("amber")).unwrap()]},"UnprocessedKeys":{(NAME):deferred}});
    let limit = serde_json::to_vec(&first).unwrap().len();
    let adm = test_adm();
    let smaller = batch_get_with_limit(&body, ex.as_ref(), &adm, limit - 1).unwrap();
    assert_eq!(smaller["Responses"][NAME].as_array().unwrap().len(), 1);
    let mut all = Vec::new();
    for page in 0..3 {
        let reply = batch_get_with_limit(&body, ex.as_ref(), &adm, limit).unwrap();
        if page == 0 {
            assert_eq!(reply, first);
        }
        assert!(serde_json::to_vec(&reply).unwrap().len() <= limit);
        all.extend(reply["Responses"][NAME].as_array().unwrap().iter().cloned());
        body["RequestItems"] = reply["UnprocessedKeys"].clone();
    }
    assert_eq!(body["RequestItems"], json!({}));
    assert_eq!(
        all,
        names
            .iter()
            .filter(|&&k| k != "absent")
            .map(|k| Value::Object(encode_item(&row(k)).unwrap()))
            .collect::<Vec<_>>()
    );
    assert!(
        batch_get_with_limit(
            &json!({"RequestItems":{(NAME):options}}),
            ex.as_ref(),
            &adm,
            500
        )
        .is_err()
    );
}

#[test]
fn vector_deferred_winner_is_hydrated_or_fails_on_stall() {
    let (ex, _) = cluster(4);
    let schema = make_schema(79, NAME, false, 0, 0);
    let keys = ["zulu", "amber", "nadir", "haze", "zephyr"].map(key);
    let last = ex.port(PartitionId(4));
    last.yield_second.store(true, Ordering::Release);
    let result = hydrate_missing_items(&schema, &keys, true, Some("data"), ex.as_ref()).unwrap();
    for key in &keys {
        let KeyScalar::String(pk) = &key.pk else {
            panic!("string key")
        };
        let winner = &result[&canonical_key_bytes(key).unwrap()];
        assert_eq!(winner["marker"], row(pk)["marker"]);
        assert!(!winner.contains_key("data"));
    }
    last.blocked.store(true, Ordering::Release);
    let err = hydrate_missing_items(&schema, &keys, true, None, ex.as_ref()).unwrap_err();
    assert!(err.message.contains("no progress"));
}
