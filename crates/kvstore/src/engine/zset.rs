//! Sorted Set (ZSet) commands: `ZADD`, `ZREM`, `ZRANGE`, `ZSCORE`, `ZCARD`.

use std::collections::{BTreeMap, HashMap, HashSet};

use bytes::Bytes;
use contracts::table::order_key::ordered_f64;
use contracts::table::{
    AttributeValue, Item, MAX_QUERY_LIMIT, MAX_TRANSACT_WRITE_ITEMS, TableKey, TransactWriteAction,
};

use super::schema::{
    self, ATTR_MEMBER, ATTR_PK, ATTR_SCORE, ATTR_SK, ERR_WRONGTYPE, KeyMeta, KeyType, Keyspace,
    MAX_CMD_KEYS,
};
use super::storage::{MAX_TX_CONFLICT_RETRIES, WriteErr, conflict_err};
use super::{KvEngine, QuerySkFilter, arity_err};
use crate::resp::{RespValue, RespVersion};

// Reserve 2 slots per transaction for `M` + optional `K:`; each ZADD member takes up to 3 actions.
const MAX_ZADD_TX_MEMBERS: usize = (MAX_TRANSACT_WRITE_ITEMS - 2) / 3;
// Each ZREM member takes 2 actions (`ZM:` + `ZS:`).
const MAX_ZREM_TX_MEMBERS: usize = (MAX_TRANSACT_WRITE_ITEMS - 2) / 2;

fn build_zm_item(pk: &str, sk: String, score: f64) -> Item {
    let mut item = BTreeMap::new();
    item.insert(ATTR_PK.to_owned(), AttributeValue::S(pk.to_owned()));
    item.insert(ATTR_SK.to_owned(), AttributeValue::S(sk));
    item.insert(
        ATTR_SCORE.to_owned(),
        AttributeValue::B(score.to_be_bytes().to_vec()),
    );
    item
}

fn build_zs_item(pk: &str, sk: String, score: f64, member: Vec<u8>) -> Item {
    let mut item = BTreeMap::new();
    item.insert(ATTR_PK.to_owned(), AttributeValue::S(pk.to_owned()));
    item.insert(ATTR_SK.to_owned(), AttributeValue::S(sk));
    item.insert(
        ATTR_SCORE.to_owned(),
        AttributeValue::B(score.to_be_bytes().to_vec()),
    );
    item.insert(ATTR_MEMBER.to_owned(), AttributeValue::B(member));
    item
}

fn decode_score(item: &Item) -> Option<f64> {
    let Some(AttributeValue::B(bytes)) = item.get(ATTR_SCORE) else {
        return None;
    };
    let arr: [u8; 8] = bytes.as_slice().try_into().ok()?;
    Some(f64::from_be_bytes(arr))
}

/// `ZADD key score member [score member ...]`
pub fn cmd_zadd(engine: &KvEngine, ks: &Keyspace, args: &[Bytes]) -> RespValue {
    if args.len() < 3 || !(args.len() - 1).is_multiple_of(2) {
        return arity_err("ZADD");
    }
    let pair_count = (args.len() - 1) / 2;
    if pair_count > MAX_CMD_KEYS {
        return RespValue::error(format!("ERR too many members (max {MAX_CMD_KEYS})"));
    }
    let pk = match schema::data_pk(ks, &args[0]) {
        Ok(pk) => pk,
        Err(e) => return e,
    };

    let mut order: Vec<Vec<u8>> = Vec::with_capacity(pair_count);
    let mut dedup: HashMap<Vec<u8>, f64> = HashMap::with_capacity(pair_count);
    for pair in args[1..].as_chunks::<2>().0 {
        let score = match schema::parse_f64_arg(&pair[0]) {
            Ok(s) => s,
            Err(e) => return e,
        };
        let member = pair[1].to_vec();
        if let Err(e) = schema::zset_score_sk(0, score, &member) {
            return e;
        }
        if !dedup.contains_key(&member) {
            order.push(member.clone());
        }
        dedup.insert(member, score);
    }

    let pairs: Vec<(Vec<u8>, f64)> = order
        .into_iter()
        .filter_map(|m| dedup.get(&m).copied().map(|sc| (m, sc)))
        .collect();

    let mut total_added = 0u64;
    for chunk in pairs.chunks(MAX_ZADD_TX_MEMBERS) {
        match zadd_chunk(engine, ks, &args[0], &pk, chunk) {
            Ok(n) => total_added += n,
            Err(e) => return e,
        }
    }
    RespValue::integer(total_added as i64)
}

fn zadd_chunk(
    engine: &KvEngine,
    ks: &Keyspace,
    raw_key: &[u8],
    pk: &str,
    chunk: &[(Vec<u8>, f64)],
) -> Result<u64, RespValue> {
    for _attempt in 0..MAX_TX_CONFLICT_RETRIES {
        let raw_meta = engine.get_raw_meta(pk)?;
        let now = engine.now_ms();
        let (mut meta, is_new) = match raw_meta.as_ref().filter(|m| m.is_live(now)) {
            Some(m) => {
                if m.kind != KeyType::ZSet {
                    return Err(RespValue::error(ERR_WRONGTYPE));
                }
                let mut next = m.clone();
                next.rev = KeyMeta::next_rev(Some(m));
                (next, false)
            }
            None => {
                let version = engine.next_version_for_pk(pk, raw_meta.as_ref())?;
                (
                    KeyMeta {
                        kind: KeyType::ZSet,
                        version,
                        rev: KeyMeta::next_rev(raw_meta.as_ref()),
                        incarnation: engine.next_incarnation(),
                        exp_ms: None,
                        val: None,
                        head: 0,
                        tail: 0,
                        len: 0,
                    },
                    true,
                )
            }
        };

        let mut planned = Vec::with_capacity(chunk.len());
        for (member, score) in chunk {
            let zm_sk = schema::zset_member_sk(meta.version, member)?;
            let zs_sk = schema::zset_score_sk(meta.version, *score, member)?;
            planned.push((member, *score, zm_sk, zs_sk));
        }

        let existing_scores: HashMap<String, f64> = if is_new {
            HashMap::new()
        } else {
            let keys: Vec<TableKey> = planned
                .iter()
                .map(|(_, _, zm_sk, _)| schema::table_key(pk.to_owned(), zm_sk.clone()))
                .collect();
            engine
                .batch_get_chunked(&keys)?
                .into_iter()
                .filter_map(|item| {
                    let sk = match item.get(ATTR_SK) {
                        Some(AttributeValue::S(s)) => s.clone(),
                        _ => return None,
                    };
                    let sc = decode_score(&item)?;
                    Some((sk, sc))
                })
                .collect()
        };

        let mut added = 0u64;
        let mut actions = Vec::with_capacity(planned.len() * 3 + 2);
        for (member, score, zm_sk, zs_sk) in planned {
            let old_score = existing_scores.get(&zm_sk).copied();
            let zm_cond = match old_score {
                Some(prev) => {
                    if ordered_f64(prev) == ordered_f64(score) {
                        continue;
                    }
                    let old_zs_sk = schema::zset_score_sk(meta.version, prev, member)?;
                    actions.push(TransactWriteAction::Delete {
                        table_id: engine.table_id(),
                        key: schema::table_key(pk.to_owned(), old_zs_sk),
                        condition: None,
                    });
                    schema::zset_member_score_condition(prev)
                }
                None => {
                    added += 1;
                    meta.len = meta.len.saturating_add(1);
                    schema::attr_not_exists_condition()
                }
            };
            actions.push(TransactWriteAction::Put {
                table_id: engine.table_id(),
                item: build_zm_item(pk, zm_sk, score),
                condition: Some(zm_cond),
            });
            actions.push(TransactWriteAction::Put {
                table_id: engine.table_id(),
                item: build_zs_item(pk, zs_sk, score, member.clone()),
                condition: None,
            });
        }

        if actions.is_empty() && !is_new {
            return Ok(0);
        }

        actions.push(TransactWriteAction::Put {
            table_id: engine.table_id(),
            item: schema::meta_item(pk.to_owned(), &mut meta),
            condition: Some(schema::meta_cas_condition(raw_meta.as_ref())),
        });
        if is_new {
            let idx = schema::key_index_item(ks, raw_key, meta.version, meta.exp_ms)?;
            actions.push(TransactWriteAction::Put {
                table_id: engine.table_id(),
                item: idx,
                condition: None,
            });
        }

        match engine.transact_write_cond(actions) {
            Ok(()) => return Ok(added),
            Err(WriteErr::Conflict) => continue,
            Err(WriteErr::Fatal(e)) => return Err(e),
        }
    }
    Err(conflict_err())
}

/// `ZREM key member [member ...]`
pub fn cmd_zrem(engine: &KvEngine, ks: &Keyspace, args: &[Bytes]) -> RespValue {
    if args.len() < 2 {
        return arity_err("ZREM");
    }
    let members = &args[1..];
    if members.len() > MAX_CMD_KEYS {
        return RespValue::error(format!("ERR too many members (max {MAX_CMD_KEYS})"));
    }
    let pk = match schema::data_pk(ks, &args[0]) {
        Ok(pk) => pk,
        Err(e) => return e,
    };

    let mut seen = HashSet::with_capacity(members.len());
    let mut unique: Vec<&[u8]> = Vec::with_capacity(members.len());
    for m in members {
        if let Err(e) = schema::zset_member_sk(0, m) {
            return e;
        }
        if seen.insert(m.as_ref()) {
            unique.push(m.as_ref());
        }
    }

    let mut total_removed = 0u64;
    for chunk in unique.chunks(MAX_ZREM_TX_MEMBERS) {
        match zrem_chunk(engine, ks, &args[0], &pk, chunk) {
            Ok(n) => total_removed += n,
            Err(e) => return e,
        }
    }
    RespValue::integer(total_removed as i64)
}

fn zrem_chunk(
    engine: &KvEngine,
    ks: &Keyspace,
    raw_key: &[u8],
    pk: &str,
    chunk: &[&[u8]],
) -> Result<u64, RespValue> {
    for _attempt in 0..MAX_TX_CONFLICT_RETRIES {
        let Some(prev) = engine.get_live_meta(pk)? else {
            return Ok(0);
        };
        if prev.kind != KeyType::ZSet {
            return Err(RespValue::error(ERR_WRONGTYPE));
        }

        let mut planned = Vec::with_capacity(chunk.len());
        let mut keys = Vec::with_capacity(chunk.len());
        for &m in chunk {
            let zm_sk = schema::zset_member_sk(prev.version, m)?;
            keys.push(schema::table_key(pk.to_owned(), zm_sk.clone()));
            planned.push((m, zm_sk));
        }

        let existing_scores: HashMap<String, f64> = engine
            .batch_get_chunked(&keys)?
            .into_iter()
            .filter_map(|item| {
                let sk = match item.get(ATTR_SK) {
                    Some(AttributeValue::S(s)) => s.clone(),
                    _ => return None,
                };
                let sc = decode_score(&item)?;
                Some((sk, sc))
            })
            .collect();
        if existing_scores.is_empty() {
            return Ok(0);
        }

        let mut removed = 0u64;
        let mut actions = Vec::with_capacity(existing_scores.len() * 2 + 2);
        for (member, zm_sk) in planned {
            let Some(&score) = existing_scores.get(&zm_sk) else {
                continue;
            };
            removed += 1;
            let zs_sk = schema::zset_score_sk(prev.version, score, member)?;
            actions.push(TransactWriteAction::Delete {
                table_id: engine.table_id(),
                key: schema::table_key(pk.to_owned(), zm_sk),
                condition: Some(schema::zset_member_score_condition(score)),
            });
            actions.push(TransactWriteAction::Delete {
                table_id: engine.table_id(),
                key: schema::table_key(pk.to_owned(), zs_sk),
                condition: None,
            });
        }

        let mut next = prev.clone();
        next.len = next.len.saturating_sub(removed);
        next.rev = KeyMeta::next_rev(Some(&prev));

        if next.len == 0 {
            let mut tombstone = prev.tombstone();
            actions.push(TransactWriteAction::Put {
                table_id: engine.table_id(),
                item: schema::meta_item(pk.to_owned(), &mut tombstone),
                condition: Some(schema::meta_cas_condition(Some(&prev))),
            });
            let idx = schema::key_index_key(ks, raw_key)?;
            actions.push(TransactWriteAction::Delete {
                table_id: engine.table_id(),
                key: idx,
                condition: None,
            });
        } else {
            actions.push(TransactWriteAction::Put {
                table_id: engine.table_id(),
                item: schema::meta_item(pk.to_owned(), &mut next),
                condition: Some(schema::meta_cas_condition(Some(&prev))),
            });
        }

        match engine.transact_write_cond(actions) {
            Ok(()) => {
                if next.len == 0 {
                    let tombstone = prev.tombstone();
                    let _ = engine.reclaim_retired_rows_pk(pk, Some(&tombstone), None, 256);
                }
                return Ok(removed);
            }
            Err(WriteErr::Conflict) => continue,
            Err(WriteErr::Fatal(e)) => return Err(e),
        }
    }
    Err(conflict_err())
}

/// `ZRANGE key start stop [WITHSCORES]`
///
/// Uses the ordered `ZS:` index (where lowercase hex member tie-breaking preserves exact
/// raw-byte order) and retrieves only the pages needed for the requested `[lo..=hi]` ranks.
pub(super) fn cmd_zrange(
    engine: &KvEngine,
    ks: &Keyspace,
    args: &[Bytes],
    mut budget: super::ReplyBudget,
) -> RespValue {
    if args.len() < 3 || args.len() > 4 {
        return arity_err("ZRANGE");
    }
    let start = match schema::parse_i64_arg(&args[1]) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let stop = match schema::parse_i64_arg(&args[2]) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let with_scores = if args.len() == 4 {
        match std::str::from_utf8(&args[3]) {
            Ok(s) if s.eq_ignore_ascii_case("WITHSCORES") => true,
            _ => return RespValue::error("ERR syntax error"),
        }
    } else {
        false
    };

    let pk = match schema::data_pk(ks, &args[0]) {
        Ok(pk) => pk,
        Err(e) => return e,
    };
    let Some(meta) = (match engine.get_live_meta(&pk) {
        Ok(m) => m,
        Err(e) => return e,
    }) else {
        return budget.empty(RespValue::Array(Vec::new()));
    };
    if meta.kind != KeyType::ZSet {
        return RespValue::error(ERR_WRONGTYPE);
    }
    let Some((lo, hi)) = schema::normalize_range(start, stop, meta.len) else {
        return budget.empty(RespValue::Array(Vec::new()));
    };

    let total_len = meta.len as usize;
    let from_back = total_len > 0 && lo > total_len.saturating_sub(1).saturating_sub(hi);
    let prefix = schema::zset_score_prefix(meta.version);
    let (target_lo, target_hi) = if from_back {
        (total_len - 1 - hi, total_len - 1 - lo)
    } else {
        (lo, hi)
    };
    let need_total = target_hi + 1;

    if let Err(e) = budget.charge(super::aggregate_header_len(0), &[]) {
        return e;
    }
    let mut out = Vec::new();
    let mut seen = 0usize;
    let mut start_key = None;

    while seen < need_total {
        let page_limit = (need_total - seen).min(budget.page_limit(MAX_QUERY_LIMIT));
        let resp = match engine.query_pk_dir(
            &pk,
            QuerySkFilter::BeginsWith(&prefix),
            page_limit,
            start_key,
            !from_back,
        ) {
            Ok(r) => r,
            Err(e) => return e,
        };
        if resp.items.is_empty() {
            break;
        }
        for mut item in resp.items {
            if let (Some(AttributeValue::B(member)), Some(score)) =
                (item.remove(ATTR_MEMBER), decode_score(&item))
            {
                if seen >= target_lo {
                    let member = RespValue::BulkString(Bytes::from(member));
                    if with_scores {
                        let pair = [member, RespValue::Double(score)];
                        if let Err(e) = budget.push_scored(&mut out, pair) {
                            return e;
                        }
                    } else if let Err(e) = budget.push(&mut out, member) {
                        return e;
                    }
                }
                seen += 1;
                if seen >= need_total {
                    break;
                }
            }
        }
        match resp.last_evaluated_key {
            Some(lk) if seen < need_total => start_key = Some(lk),
            _ => break,
        }
    }

    if from_back {
        out.reverse();
        if with_scores && budget.version == RespVersion::Resp2 {
            for pair in out.as_chunks_mut::<2>().0 {
                pair.swap(0, 1);
            }
        }
    }
    RespValue::Array(out)
}

/// `ZSCORE key member`
pub fn cmd_zscore(engine: &KvEngine, ks: &Keyspace, args: &[Bytes]) -> RespValue {
    if args.len() != 2 {
        return arity_err("ZSCORE");
    }
    let pk = match schema::data_pk(ks, &args[0]) {
        Ok(pk) => pk,
        Err(e) => return e,
    };
    let Some(meta) = (match engine.get_live_meta(&pk) {
        Ok(m) => m,
        Err(e) => return e,
    }) else {
        return RespValue::Null;
    };
    if meta.kind != KeyType::ZSet {
        return RespValue::error(ERR_WRONGTYPE);
    }
    let zm_sk = match schema::zset_member_sk(meta.version, &args[1]) {
        Ok(sk) => sk,
        Err(e) => return e,
    };
    match engine.get_item(schema::table_key(pk, zm_sk)) {
        Ok(Some(item)) => match decode_score(&item) {
            Some(sc) => RespValue::Double(sc),
            None => RespValue::Null,
        },
        Ok(None) => RespValue::Null,
        Err(e) => e,
    }
}

/// `ZCARD key`
pub fn cmd_zcard(engine: &KvEngine, ks: &Keyspace, args: &[Bytes]) -> RespValue {
    if args.len() != 1 {
        return arity_err("ZCARD");
    }
    let pk = match schema::data_pk(ks, &args[0]) {
        Ok(pk) => pk,
        Err(e) => return e,
    };
    let Some(meta) = (match engine.get_live_meta(&pk) {
        Ok(m) => m,
        Err(e) => return e,
    }) else {
        return RespValue::integer(0);
    };
    if meta.kind != KeyType::ZSet {
        return RespValue::error(ERR_WRONGTYPE);
    }
    RespValue::integer(meta.len as i64)
}
