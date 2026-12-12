//! Key lifecycle and 16-way striped `SCAN` commands.

use std::collections::{HashMap, HashSet};

use bytes::Bytes;
use contracts::table::{
    AttributeValue, KeyScalar, MAX_QUERY_LIMIT, MAX_TRANSACT_WRITE_ITEMS, TableKey,
    TransactWriteAction,
};

use super::schema::{
    self, ATTR_EXP_MS, ATTR_PK, ATTR_RAW_KEY, ATTR_SK, KEYSPACE_STRIPES, KeyMeta, KeyType,
    Keyspace, MAX_CMD_KEYS, META_SK,
};
use super::storage::{MAX_TX_CONFLICT_RETRIES, WriteErr, conflict_err};
use super::{KvEngine, QuerySkFilter, ScanCursorState, arity_err};
use crate::resp::RespValue;

mod pattern;

const DEFAULT_SCAN_COUNT: usize = 10;
const MAX_SCAN_PAGES_PER_CALL: usize = 16;
const MAX_DEL_TX_KEYS: usize = MAX_TRANSACT_WRITE_ITEMS / 2;
const INLINE_RECLAIM_LIMIT: usize = 256;

/// `DEL key [key ...]`
pub fn cmd_del(engine: &KvEngine, ks: &Keyspace, args: &[Bytes]) -> RespValue {
    if args.is_empty() {
        return arity_err("DEL");
    }
    if args.len() > MAX_CMD_KEYS {
        return RespValue::error(format!("ERR too many keys (max {MAX_CMD_KEYS})"));
    }

    let mut seen = HashSet::with_capacity(args.len());
    let mut unique: Vec<(&[u8], String)> = Vec::with_capacity(args.len());
    for raw in args {
        if seen.insert(raw.as_ref()) {
            match schema::data_pk(ks, raw) {
                Ok(pk) => unique.push((raw.as_ref(), pk)),
                Err(e) => return e,
            }
        }
    }

    let mut total_deleted: i64 = 0;
    for chunk in unique.chunks(MAX_DEL_TX_KEYS) {
        match del_chunk_atomic(engine, ks, chunk) {
            Ok(n) => total_deleted += n,
            Err(e) => return e,
        }
    }
    RespValue::integer(total_deleted)
}

fn del_chunk_atomic(
    engine: &KvEngine,
    ks: &Keyspace,
    chunk: &[(&[u8], String)],
) -> Result<i64, RespValue> {
    let meta_keys: Vec<TableKey> = chunk
        .iter()
        .map(|(_, pk)| schema::table_key(pk.clone(), META_SK))
        .collect();

    for _attempt in 0..MAX_TX_CONFLICT_RETRIES {
        let items = engine.batch_get_chunked(&meta_keys)?;
        let now = engine.now_ms();
        let mut existing: HashMap<String, KeyMeta> = HashMap::with_capacity(items.len());
        for mut item in items {
            if let Some(AttributeValue::S(pk)) = item.remove(ATTR_PK) {
                let meta = schema::parse_meta(item)?;
                existing.insert(pk, meta);
            }
        }

        let mut deleted: i64 = 0;
        let mut actions = Vec::with_capacity(existing.len() * 2);
        let mut reclaim_targets: Vec<(String, KeyMeta)> = Vec::new();

        for &(raw_key, ref pk) in chunk {
            let Some(meta) = existing.get(pk) else {
                continue;
            };
            if matches!(meta.kind, KeyType::Deleted) {
                continue;
            }
            if meta.is_live(now) {
                deleted += 1;
            }
            let mut tombstone = meta.tombstone();
            actions.push(TransactWriteAction::Put {
                table_id: engine.table_id(),
                item: schema::meta_item(pk.clone(), &mut tombstone),
                condition: Some(schema::meta_cas_condition(Some(meta))),
            });
            let idx_key = schema::key_index_key(ks, raw_key)?;
            actions.push(TransactWriteAction::Delete {
                table_id: engine.table_id(),
                key: idx_key,
                condition: None,
            });
            reclaim_targets.push((pk.clone(), tombstone));
        }

        if actions.is_empty() {
            return Ok(0);
        }

        match engine.transact_write_cond(actions) {
            Ok(()) => {
                for (pk, tombstone) in reclaim_targets {
                    let _ = engine.reclaim_retired_rows_pk(
                        &pk,
                        Some(&tombstone),
                        None,
                        INLINE_RECLAIM_LIMIT,
                    );
                }
                return Ok(deleted);
            }
            Err(WriteErr::Conflict) => continue,
            Err(WriteErr::Fatal(e)) => return Err(e),
        }
    }
    Err(conflict_err())
}

/// `EXISTS key [key ...]`
pub fn cmd_exists(engine: &KvEngine, ks: &Keyspace, args: &[Bytes]) -> RespValue {
    if args.is_empty() {
        return arity_err("EXISTS");
    }
    if args.len() > MAX_CMD_KEYS {
        return RespValue::error(format!("ERR too many keys (max {MAX_CMD_KEYS})"));
    }

    let mut pk_by_arg = Vec::with_capacity(args.len());
    let mut seen = HashSet::with_capacity(args.len());
    let mut meta_keys = Vec::with_capacity(args.len());
    for raw in args {
        let pk = match schema::data_pk(ks, raw) {
            Ok(pk) => pk,
            Err(e) => return e,
        };
        if seen.insert(pk.clone()) {
            meta_keys.push(schema::table_key(pk.clone(), META_SK));
        }
        pk_by_arg.push(pk);
    }

    let items = match engine.batch_get_chunked(&meta_keys) {
        Ok(items) => items,
        Err(e) => return e,
    };

    let now = engine.now_ms();
    let mut live_pks = HashSet::with_capacity(items.len());
    for mut item in items {
        if let Some(AttributeValue::S(pk)) = item.remove(ATTR_PK)
            && schema::parse_meta(item).is_ok_and(|m| m.is_live(now))
        {
            live_pks.insert(pk);
        }
    }

    let count = pk_by_arg
        .iter()
        .filter(|pk| live_pks.contains(pk.as_str()))
        .count();
    RespValue::integer(count as i64)
}

/// Bound the absolute deadline so even a clock rollback cannot overflow PTTL.
pub(super) fn expiry_deadline_ms(now: u64, ttl: i64, is_ms: bool) -> Option<u64> {
    let delta = if is_ms { ttl } else { ttl.checked_mul(1_000)? };
    let deadline = i64::try_from(now).ok()?.checked_add(delta)?;
    u64::try_from(deadline).ok()
}

/// `EXPIRE key seconds` / `PEXPIRE key milliseconds`
pub fn cmd_expire(engine: &KvEngine, ks: &Keyspace, args: &[Bytes], is_ms: bool) -> RespValue {
    let cmd_name = if is_ms { "PEXPIRE" } else { "EXPIRE" };
    if args.len() != 2 {
        return arity_err(cmd_name);
    }
    let pk = match schema::data_pk(ks, &args[0]) {
        Ok(pk) => pk,
        Err(e) => return e,
    };
    let ttl_val = match schema::parse_i64_arg(&args[1]) {
        Ok(v) => v,
        Err(e) => return e,
    };

    for _attempt in 0..MAX_TX_CONFLICT_RETRIES {
        let Some(prev) = (match engine.get_live_meta(&pk) {
            Ok(m) => m,
            Err(e) => return e,
        }) else {
            return RespValue::integer(0);
        };

        if ttl_val <= 0 {
            let idx_key = match schema::key_index_key(ks, &args[0]) {
                Ok(k) => k,
                Err(e) => return e,
            };
            let mut tombstone = prev.tombstone();
            let actions = vec![
                TransactWriteAction::Put {
                    table_id: engine.table_id(),
                    item: schema::meta_item(pk.clone(), &mut tombstone),
                    condition: Some(schema::meta_cas_condition(Some(&prev))),
                },
                TransactWriteAction::Delete {
                    table_id: engine.table_id(),
                    key: idx_key,
                    condition: None,
                },
            ];
            match engine.transact_write_cond(actions) {
                Ok(()) => {
                    if !matches!(prev.kind, KeyType::String) {
                        let _ = engine.reclaim_retired_rows_pk(
                            &pk,
                            Some(&tombstone),
                            None,
                            INLINE_RECLAIM_LIMIT,
                        );
                    }
                    return RespValue::integer(1);
                }
                Err(WriteErr::Conflict) => continue,
                Err(WriteErr::Fatal(e)) => return e,
            }
        }

        let Some(exp_ms) = expiry_deadline_ms(engine.now_ms(), ttl_val, is_ms) else {
            return RespValue::error("ERR invalid expire time");
        };

        let condition = schema::meta_cas_condition(Some(&prev));
        let mut next = prev;
        next.exp_ms = Some(exp_ms);
        next.rev = KeyMeta::next_rev(Some(&next));
        let idx_item = match schema::key_index_item(ks, &args[0], next.version, next.exp_ms) {
            Ok(i) => i,
            Err(e) => return e,
        };
        let actions = vec![
            TransactWriteAction::Put {
                table_id: engine.table_id(),
                item: schema::meta_item(pk.clone(), &mut next),
                condition: Some(condition),
            },
            TransactWriteAction::Put {
                table_id: engine.table_id(),
                item: idx_item,
                condition: None,
            },
        ];
        match engine.transact_write_cond(actions) {
            Ok(()) => return RespValue::integer(1),
            Err(WriteErr::Conflict) => continue,
            Err(WriteErr::Fatal(e)) => return e,
        }
    }
    conflict_err()
}

/// `TTL key` / `PTTL key`
pub fn cmd_ttl(engine: &KvEngine, ks: &Keyspace, args: &[Bytes], is_ms: bool) -> RespValue {
    let cmd_name = if is_ms { "PTTL" } else { "TTL" };
    if args.len() != 1 {
        return arity_err(cmd_name);
    }
    let pk = match schema::data_pk(ks, &args[0]) {
        Ok(pk) => pk,
        Err(e) => return e,
    };
    let Some(meta) = (match engine.get_live_meta(&pk) {
        Ok(m) => m,
        Err(e) => return e,
    }) else {
        return RespValue::integer(-2);
    };
    let Some(exp_ms) = meta.exp_ms else {
        return RespValue::integer(-1);
    };
    let rem_ms = exp_ms.saturating_sub(engine.now_ms());
    let remaining = if is_ms {
        rem_ms
    } else {
        rem_ms.div_ceil(1_000)
    };
    match i64::try_from(remaining) {
        Ok(value) => RespValue::integer(value),
        Err(_) => RespValue::error("ERR invalid expire time"),
    }
}

/// `TYPE key`
pub fn cmd_type(engine: &KvEngine, ks: &Keyspace, args: &[Bytes]) -> RespValue {
    if args.len() != 1 {
        return arity_err("TYPE");
    }
    let pk = match schema::data_pk(ks, &args[0]) {
        Ok(pk) => pk,
        Err(e) => return e,
    };
    match engine.get_live_meta(&pk) {
        Ok(Some(meta)) => RespValue::simple_string(meta.kind.type_name()),
        Ok(None) => RespValue::simple_string("none"),
        Err(e) => e,
    }
}

/// `SCAN cursor [MATCH glob] [COUNT n]` across 16 keyspace stripes via bounded `QueryReq`.
///
/// Emits standard numeric (`u64`) wire cursors that distinguish every continuation state
/// (including continuing after an empty key `""` vs starting a stripe) and performs
/// lossless raw-byte glob matching for binary keys.
pub(super) fn cmd_scan(
    engine: &KvEngine,
    ks: &Keyspace,
    args: &[Bytes],
    mut budget: super::ReplyBudget,
) -> RespValue {
    if args.is_empty() {
        return arity_err("SCAN");
    }
    if let Err(e) = ks.validate() {
        return e;
    }
    let state = match parse_scan_cursor(engine, ks, &args[0]) {
        Ok(s) => s,
        Err(e) => return e,
    };
    let mut stripe = state.stripe;
    let mut start_sk = state.resume_after_sk;

    let mut pattern: Option<&[u8]> = None;
    let mut count = DEFAULT_SCAN_COUNT;
    let mut idx = 1;
    while idx < args.len() {
        let Ok(opt) = std::str::from_utf8(&args[idx]) else {
            return RespValue::error("ERR syntax error");
        };
        match opt.to_ascii_uppercase().as_str() {
            "MATCH" => {
                if idx + 1 >= args.len() {
                    return RespValue::error("ERR syntax error");
                }
                pattern = Some(args[idx + 1].as_ref());
                idx += 2;
            }
            "COUNT" => {
                if idx + 1 >= args.len() {
                    return RespValue::error("ERR syntax error");
                }
                let n = match schema::parse_i64_arg(&args[idx + 1]) {
                    Ok(v) if v > 0 => (v as usize).min(MAX_QUERY_LIMIT),
                    _ => return RespValue::error("ERR syntax error"),
                };
                count = n;
                idx += 2;
            }
            _ => return RespValue::error("ERR syntax error"),
        }
    }

    let pattern = pattern.map(pattern::ScanPattern::compile);
    let now = engine.now_ms();
    let mut results = Vec::new();
    let mut pages_queried = 0usize;
    // Reserve the outer array and shortest cursor. The nested array grows
    // through push(), and a continuation can require extra cursor digits.
    let terminal = RespValue::bulk("0");
    if let Err(e) = budget.reserve_scan_frame(&terminal) {
        return e;
    }
    while stripe < KEYSPACE_STRIPES {
        let pk = match schema::stripe_pk(ks, stripe) {
            Ok(pk) => pk,
            Err(e) => return e,
        };
        let exclusive_start = start_sk.take().map(|sk| schema::table_key(pk.clone(), sk));
        let remaining = count.saturating_sub(results.len()).max(1);
        let page_limit = budget.page_limit(remaining.min(MAX_QUERY_LIMIT));

        let resp = match engine.query_pk(&pk, QuerySkFilter::All, page_limit, exclusive_start) {
            Ok(r) => r,
            Err(e) => return e,
        };
        pages_queried += 1;

        for mut item in resp.items {
            let exp_ms = match schema::get_u64_attr(&item, ATTR_EXP_MS) {
                Ok(v) => v,
                Err(e) => return e,
            };
            if !schema::is_live(exp_ms, now) {
                continue;
            }
            let raw_key = match item.remove(ATTR_RAW_KEY) {
                Some(AttributeValue::B(b)) => b,
                _ => match item.get(ATTR_SK) {
                    Some(AttributeValue::S(sk)) => match schema::decode_key_bytes(sk) {
                        Ok(b) => b,
                        Err(e) => return e,
                    },
                    _ => continue,
                },
            };
            if let Some(pat) = &pattern
                && !pat.matches(&raw_key)
            {
                continue;
            }
            if let Err(e) = budget.push(&mut results, RespValue::BulkString(Bytes::from(raw_key))) {
                return e;
            }
        }

        if let Some(last_key) = resp.last_evaluated_key {
            start_sk = Some(match last_key.sk {
                Some(KeyScalar::String(s)) => s,
                _ => String::new(),
            });
        } else {
            stripe += 1;
        }
        if results.len() >= count || pages_queried >= MAX_SCAN_PAGES_PER_CALL {
            break;
        }
    }

    let cursor = if stripe < KEYSPACE_STRIPES {
        let token = engine.next_scan_token();
        let cursor = RespValue::bulk(token.to_string());
        if let Err(e) = budget.replace_scan_cursor(&terminal, &cursor, results.len()) {
            return e;
        }
        engine.scan_cursors.insert(
            (ks.clone(), token),
            ScanCursorState {
                stripe,
                resume_after_sk: start_sk,
            },
        );
        cursor
    } else {
        terminal
    };
    RespValue::Array(vec![cursor, RespValue::Array(results)])
}

fn parse_scan_cursor(
    engine: &KvEngine,
    ks: &Keyspace,
    raw: &[u8],
) -> Result<ScanCursorState, RespValue> {
    let s = std::str::from_utf8(raw).map_err(|_| RespValue::error("ERR invalid cursor"))?;
    let token = s
        .parse::<u64>()
        .map_err(|_| RespValue::error("ERR invalid cursor"))?;
    if token == 0 {
        return Ok(ScanCursorState {
            stripe: 0,
            resume_after_sk: None,
        });
    }
    engine
        .lookup_scan_cursor(ks, token)
        .ok_or_else(|| RespValue::error("ERR invalid cursor"))
}
