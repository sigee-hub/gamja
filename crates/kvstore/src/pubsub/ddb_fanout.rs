//! Cross-pod Pub/Sub fan-out row format over `_gamja.kvstore.pubsub` (`TablePort`) with
//! deterministic 16-way channel striping and a 30-second TTL.

use std::collections::BTreeMap;
use std::time::Duration;

use bytes::Bytes;
use contracts::table::{
    AttributeValue, Item, KeyCondition, MAX_ITEM_BYTES, PutItemReq, QueryReq, ReturnValues,
    TableId, TablePort, validated_item_bytes,
};

use super::state::PubSubScope;
use crate::resp::RespValue;

/// Number of partition stripes (`00..=15`) per `(namespace, cluster)` for Pub/Sub fan-out.
pub const PUBSUB_STRIPES: u8 = 16;

/// Short TTL (seconds) for cross-pod Pub/Sub fan-out rows in `_gamja.kvstore.pubsub`.
pub const PUBSUB_TTL_SECS: u64 = 30;

/// Maximum rows returned per cross-pod Pub/Sub `QueryReq` page.
pub const PUBSUB_QUERY_LIMIT: usize = 256;

/// Default base interval for active-stripe DDB polling (jittered via `JitterSchedule`).
pub const DEFAULT_POLL_INTERVAL: Duration = Duration::from_millis(50);

/// Primary key and payload attribute names for `_gamja.kvstore.pubsub`.
pub const ATTR_PK: &str = "pk";
pub const ATTR_SK: &str = "sk";
pub const ATTR_CH: &str = "ch";
pub const ATTR_PAYLOAD: &str = "payload";
pub const ATTR_TTL_SECS: &str = "ttl_secs";

/// Decoded cross-pod Pub/Sub event read from `_gamja.kvstore.pubsub`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DdbPubSubEvent {
    pub sk: String,
    pub ts_ms: u64,
    pub seq: u32,
    pub origin_pod: String,
    pub channel: String,
    pub payload: Bytes,
}

/// Deterministic 16-way stripe index (`0..16`) for a Pub/Sub channel name.
pub fn channel_stripe(channel: &[u8]) -> u8 {
    (fnv1a64(channel) % u64::from(PUBSUB_STRIPES)) as u8
}

/// Deterministic 64-bit FNV-1a hash shared by channel striping and origin-pod fingerprints.
pub(crate) fn fnv1a64(data: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in data {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

/// Format the `_gamja.kvstore.pubsub` partition key: `P:{ns}:{cluster}:{stripe:02}`.
pub fn pubsub_pk(namespace: &str, cluster: &str, stripe: u8) -> String {
    format!("P:{namespace}:{cluster}:{stripe:02}")
}

/// Format the `_gamja.kvstore.pubsub` sort key: `{ts_ms_hex16}:{seq_hex8}:{pod_id}`.
pub fn pubsub_sk(ts_ms: u64, seq: u32, pod_id: &str) -> String {
    format!("{ts_ms:016x}:{seq:08x}:{pod_id}")
}

/// Format the inclusive lookback floor cursor at `ts_ms`: every row published at
/// `>= ts_ms` (with `seq >= 1`) satisfies `sk > window_floor_sk(ts_ms)`.
pub fn window_floor_sk(ts_ms: u64) -> String {
    format!("{ts_ms:016x}:00000000:")
}

/// Parsed `{ts_ms_hex16}:{seq_hex8}:{pod_id}` sort key components.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PubSubSortKey<'a> {
    pub ts_ms: u64,
    pub seq: u32,
    pub origin_pod: &'a str,
}

/// Parse a `_gamja.kvstore.pubsub` sort key; `None` for malformed rows.
pub fn parse_pubsub_sk(sk: &str) -> Option<PubSubSortKey<'_>> {
    let mut parts = sk.splitn(3, ':');
    let ts = parts.next()?;
    let seq = parts.next()?;
    let pod = parts.next()?;
    if ts.len() != 16 || seq.len() != 8 || pod.is_empty() {
        return None;
    }
    Some(PubSubSortKey {
        ts_ms: u64::from_str_radix(ts, 16).ok()?,
        seq: u32::from_str_radix(seq, 16).ok()?,
        origin_pod: pod,
    })
}

/// Extract the `origin_pod` segment from a sort key `{ts_ms_hex16}:{seq_hex8}:{pod_id}`.
pub fn parse_origin_pod(sk: &str) -> Option<&str> {
    parse_pubsub_sk(sk).map(|key| key.origin_pod)
}

/// One fully validated `_gamja.kvstore.pubsub` fan-out row, built before any local delivery
/// so a rejected publish never mutates subscriber queues.
#[derive(Debug, Clone)]
pub struct PubSubRow {
    pub sk: String,
    item: Item,
}

impl PubSubRow {
    /// Build and validate one short-TTL (`ts_secs + 30`) fan-out row.
    pub fn build(
        scope: &PubSubScope,
        channel: &str,
        payload: &[u8],
        ts_ms: u64,
        seq: u32,
        pod_id: &str,
    ) -> Result<Self, RespValue> {
        let stripe = channel_stripe(channel.as_bytes());
        let pk = pubsub_pk(&scope.namespace, &scope.cluster, stripe);
        let sk = pubsub_sk(ts_ms, seq, pod_id);
        let ttl_secs = (ts_ms / 1_000).saturating_add(PUBSUB_TTL_SECS);

        let mut item: Item = BTreeMap::new();
        item.insert(ATTR_PK.to_owned(), AttributeValue::S(pk));
        item.insert(ATTR_SK.to_owned(), AttributeValue::S(sk.clone()));
        item.insert(ATTR_CH.to_owned(), AttributeValue::S(channel.to_owned()));
        item.insert(ATTR_PAYLOAD.to_owned(), AttributeValue::B(Vec::new()));
        item.insert(
            ATTR_TTL_SECS.to_owned(),
            AttributeValue::N(ttl_secs.to_string()),
        );
        let metadata = validated_item_bytes(&item, MAX_ITEM_BYTES)
            .map_err(|e| RespValue::error(format!("ERR pubsub payload invalid: {e}")))?;
        // Binary values are charged by length. The placeholder includes the attribute name.
        if payload.len() > MAX_ITEM_BYTES - metadata {
            return Err(RespValue::error(
                "ERR pubsub payload invalid: item exceeds size bound",
            ));
        }
        item.insert(ATTR_PAYLOAD.to_owned(), AttributeValue::B(payload.to_vec()));
        Ok(Self { sk, item })
    }

    /// Persist this validated row to `_gamja.kvstore.pubsub`.
    pub fn put(self, table: &dyn TablePort, table_id: TableId) -> Result<String, RespValue> {
        let req = PutItemReq {
            table_id,
            item: self.item,
            condition: None,
            return_values: ReturnValues::None,
        };
        table
            .put_item(&req)
            .map_err(|e| RespValue::error(format!("ERR pubsub fanout write failed: {e}")))?;
        Ok(self.sk)
    }
}

/// Query one page of up to `limit` (`<= 256`) rows with `sk > after_sk` for one stripe.
pub fn poll_pubsub_stripe(
    table: &dyn TablePort,
    table_id: TableId,
    pk: &str,
    after_sk: &str,
    limit: usize,
) -> model::Result<Vec<DdbPubSubEvent>> {
    let bounded_limit = limit.clamp(1, PUBSUB_QUERY_LIMIT);
    let mut expr_attr_values = BTreeMap::new();
    expr_attr_values.insert(":pk".to_owned(), AttributeValue::S(pk.to_owned()));
    expr_attr_values.insert(":after".to_owned(), AttributeValue::S(after_sk.to_owned()));

    let req = QueryReq {
        table_id,
        index_name: None,
        key_condition: KeyCondition {
            expression: "pk = :pk AND sk > :after".to_owned(),
            expr_attr_names: BTreeMap::new(),
            expr_attr_values,
        },
        filter: None,
        projection_expr: None,
        expr_attr_names: BTreeMap::new(),
        consistent_read: true,
        scan_index_forward: true,
        limit: bounded_limit,
        exclusive_start_key: None,
    };
    let resp = table.query(&req)?;
    let mut events = Vec::with_capacity(resp.items.len());
    for mut item in resp.items {
        let Some(AttributeValue::S(sk)) = item.remove(ATTR_SK) else {
            continue;
        };
        let Some(key) = parse_pubsub_sk(&sk) else {
            continue;
        };
        let Some(AttributeValue::S(channel)) = item.remove(ATTR_CH) else {
            continue;
        };
        let payload = match item.remove(ATTR_PAYLOAD) {
            Some(AttributeValue::B(b)) => Bytes::from(b.into_boxed_slice()),
            _ => Bytes::new(),
        };
        events.push(DdbPubSubEvent {
            ts_ms: key.ts_ms,
            seq: key.seq,
            origin_pod: key.origin_pod.to_owned(),
            sk,
            channel,
            payload,
        });
    }
    Ok(events)
}
