//! String commands: `GET`, `SET`, `MGET`, `MSET`, `INCR`, `DECR`, `INCRBY`.

use std::collections::HashMap;

use bytes::Bytes;
use contracts::table::{AttributeValue, MAX_TRANSACT_WRITE_ITEMS, TableKey, TransactWriteAction};

use super::schema::{
    self, ATTR_PK, ERR_WRONGTYPE, KeyMeta, KeyType, Keyspace, MAX_CMD_KEYS, META_SK,
};
use super::storage::{MAX_TX_CONFLICT_RETRIES, WriteErr, conflict_err};
use super::{KvEngine, arity_err};
use crate::resp::RespValue;

/// Maximum unique keys accepted by atomic `MSET` (`2` actions per key: `M` + `K:`).
pub const MAX_MSET_KEYS: usize = MAX_TRANSACT_WRITE_ITEMS / 2;

const INLINE_RECLAIM_LIMIT: usize = 256;

/// `GET key`
pub fn cmd_get(engine: &KvEngine, ks: &Keyspace, args: &[Bytes]) -> RespValue {
    if args.len() != 1 {
        return arity_err("GET");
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
    if meta.kind != KeyType::String {
        return RespValue::error(ERR_WRONGTYPE);
    }
    RespValue::BulkString(Bytes::from(meta.val.unwrap_or_default()))
}

/// `SET key value [EX seconds | PX milliseconds] [NX | XX]`
pub fn cmd_set(engine: &KvEngine, ks: &Keyspace, args: &[Bytes]) -> RespValue {
    if args.len() < 2 {
        return arity_err("SET");
    }
    let key = &args[0];
    let val = &args[1];
    let pk = match schema::data_pk(ks, key) {
        Ok(pk) => pk,
        Err(e) => return e,
    };

    let mut ttl = None;
    let mut only_if_absent = false;
    let mut only_if_present = false;

    let mut idx = 2;
    while idx < args.len() {
        let Ok(opt) = std::str::from_utf8(&args[idx]) else {
            return RespValue::error("ERR syntax error");
        };
        match opt.to_ascii_uppercase().as_str() {
            unit @ ("EX" | "PX") => {
                if ttl.is_some() || idx + 1 >= args.len() {
                    return RespValue::error("ERR syntax error");
                }
                let duration = match schema::parse_i64_arg(&args[idx + 1]) {
                    Ok(v) if v > 0 => v,
                    _ => return RespValue::error("ERR invalid expire time in 'set' command"),
                };
                ttl = Some((duration, unit == "PX"));
                idx += 2;
            }
            "NX" => {
                if only_if_present {
                    return RespValue::error("ERR syntax error");
                }
                only_if_absent = true;
                idx += 1;
            }
            "XX" => {
                if only_if_absent {
                    return RespValue::error("ERR syntax error");
                }
                only_if_present = true;
                idx += 1;
            }
            _ => return RespValue::error("ERR syntax error"),
        }
    }

    for _attempt in 0..MAX_TX_CONFLICT_RETRIES {
        let raw_meta = match engine.get_raw_meta(&pk) {
            Ok(m) => m,
            Err(e) => return e,
        };
        let now = engine.now_ms();
        let exp_ms = match ttl {
            Some((duration, is_ms)) => {
                match super::key_scan::expiry_deadline_ms(now, duration, is_ms) {
                    Some(exp) => Some(exp),
                    None => return RespValue::error("ERR invalid expire time in 'set' command"),
                }
            }
            None => None,
        };
        let live = raw_meta.as_ref().is_some_and(|m| m.is_live(now));
        if (only_if_absent && live) || (only_if_present && !live) {
            return RespValue::Null;
        }

        let version = match engine.next_version_for_pk(&pk, raw_meta.as_ref()) {
            Ok(v) => v,
            Err(e) => return e,
        };
        let mut new_meta = KeyMeta {
            kind: KeyType::String,
            version,
            rev: KeyMeta::next_rev(raw_meta.as_ref()),
            incarnation: engine.next_incarnation(),
            exp_ms,
            val: Some(val.to_vec()),
            head: 0,
            tail: 0,
            len: 0,
        };
        let idx_item = match schema::key_index_item(ks, key, version, exp_ms) {
            Ok(i) => i,
            Err(e) => return e,
        };
        let actions = vec![
            TransactWriteAction::Put {
                table_id: engine.table_id(),
                item: schema::meta_item(pk.clone(), &mut new_meta),
                condition: Some(schema::meta_cas_condition(raw_meta.as_ref())),
            },
            TransactWriteAction::Put {
                table_id: engine.table_id(),
                item: idx_item,
                condition: None,
            },
        ];
        match engine.transact_write_cond(actions) {
            Ok(()) => {
                if raw_meta
                    .as_ref()
                    .is_some_and(|m| !matches!(m.kind, KeyType::String))
                {
                    let _ = engine.reclaim_retired_rows_pk(
                        &pk,
                        Some(&new_meta),
                        Some(version),
                        INLINE_RECLAIM_LIMIT,
                    );
                }
                return RespValue::ok();
            }
            Err(WriteErr::Conflict) => continue,
            Err(WriteErr::Fatal(e)) => return e,
        }
    }
    conflict_err()
}

/// `MGET key [key ...]`
pub(super) fn cmd_mget(
    engine: &KvEngine,
    ks: &Keyspace,
    args: &[Bytes],
    budget: super::ReplyBudget,
) -> RespValue {
    if args.is_empty() {
        return arity_err("MGET");
    }
    if args.len() > MAX_CMD_KEYS {
        return RespValue::error(format!("ERR too many keys (max {MAX_CMD_KEYS})"));
    }

    let now = engine.now_ms();
    budget.multi_get(
        engine,
        args,
        |raw| {
            let pk = schema::data_pk(ks, raw)?;
            Ok((pk.clone(), schema::table_key(pk, META_SK)))
        },
        |mut item| {
            let AttributeValue::S(pk) = item.remove(ATTR_PK)? else {
                return None;
            };
            let meta = schema::parse_meta(item).ok()?;
            (meta.is_live(now) && meta.kind == KeyType::String)
                .then(|| (pk, Bytes::from(meta.val.unwrap_or_default())))
        },
    )
}

/// `MSET key value [key value ...]` (committed atomically via a single `TransactWriteReq`).
pub fn cmd_mset(engine: &KvEngine, ks: &Keyspace, args: &[Bytes]) -> RespValue {
    if args.is_empty() || !args.len().is_multiple_of(2) {
        return arity_err("MSET");
    }
    let pair_count = args.len() / 2;
    if pair_count > MAX_CMD_KEYS {
        return RespValue::error(format!("ERR too many keys (max {MAX_CMD_KEYS})"));
    }

    // Deduplicate keys preserving last-writer-wins semantics for atomic transaction safety.
    let mut order: Vec<String> = Vec::with_capacity(pair_count);
    let mut dedup: HashMap<String, (&[u8], &[u8])> = HashMap::with_capacity(pair_count);
    for pair in args.as_chunks::<2>().0 {
        let pk = match schema::data_pk(ks, &pair[0]) {
            Ok(pk) => pk,
            Err(e) => return e,
        };
        if !dedup.contains_key(&pk) {
            order.push(pk.clone());
        }
        dedup.insert(pk, (pair[0].as_ref(), pair[1].as_ref()));
    }
    if order.len() > MAX_MSET_KEYS {
        return RespValue::error(format!(
            "ERR MSET exceeds maximum atomic key count ({MAX_MSET_KEYS})"
        ));
    }

    let existing_keys: Vec<TableKey> = order
        .iter()
        .map(|pk| schema::table_key(pk.clone(), META_SK))
        .collect();

    for _attempt in 0..MAX_TX_CONFLICT_RETRIES {
        let existing_items = match engine.batch_get_chunked(&existing_keys) {
            Ok(items) => items,
            Err(e) => return e,
        };
        let mut existing_meta: HashMap<String, KeyMeta> =
            HashMap::with_capacity(existing_items.len());
        for mut item in existing_items {
            if let Some(AttributeValue::S(pk)) = item.remove(ATTR_PK) {
                match schema::parse_meta(item) {
                    Ok(meta) => {
                        existing_meta.insert(pk, meta);
                    }
                    Err(e) => return e,
                }
            }
        }

        let mut actions = Vec::with_capacity(order.len() * 2);
        for pk in &order {
            let Some(&(raw_key, raw_val)) = dedup.get(pk) else {
                continue;
            };
            let prev = existing_meta.get(pk);
            let version = match engine.next_version_for_pk(pk, prev) {
                Ok(v) => v,
                Err(e) => return e,
            };
            let mut meta = KeyMeta {
                kind: KeyType::String,
                version,
                rev: KeyMeta::next_rev(prev),
                incarnation: engine.next_incarnation(),
                exp_ms: None,
                val: Some(raw_val.to_vec()),
                head: 0,
                tail: 0,
                len: 0,
            };
            actions.push(TransactWriteAction::Put {
                table_id: engine.table_id(),
                item: schema::meta_item(pk.clone(), &mut meta),
                condition: Some(schema::meta_cas_condition(prev)),
            });
            match schema::key_index_item(ks, raw_key, version, None) {
                Ok(idx) => actions.push(TransactWriteAction::Put {
                    table_id: engine.table_id(),
                    item: idx,
                    condition: None,
                }),
                Err(e) => return e,
            }
        }

        match engine.transact_write_cond(actions) {
            Ok(()) => return RespValue::ok(),
            Err(WriteErr::Conflict) => continue,
            Err(WriteErr::Fatal(e)) => return e,
        }
    }
    conflict_err()
}

/// `INCR key`, `DECR key`, `INCRBY key increment`
pub fn cmd_incr_by(
    engine: &KvEngine,
    ks: &Keyspace,
    args: &[Bytes],
    fixed_delta: Option<i64>,
) -> RespValue {
    let (key, delta) = match fixed_delta {
        Some(d) => {
            if args.len() != 1 {
                return arity_err(if d == 1 { "INCR" } else { "DECR" });
            }
            (&args[0], d)
        }
        None => {
            if args.len() != 2 {
                return arity_err("INCRBY");
            }
            let d = match schema::parse_i64_arg(&args[1]) {
                Ok(v) => v,
                Err(e) => return e,
            };
            (&args[0], d)
        }
    };

    let pk = match schema::data_pk(ks, key) {
        Ok(pk) => pk,
        Err(e) => return e,
    };

    for _attempt in 0..MAX_TX_CONFLICT_RETRIES {
        let raw_meta = match engine.get_raw_meta(&pk) {
            Ok(m) => m,
            Err(e) => return e,
        };
        let now = engine.now_ms();
        let live_meta = raw_meta.as_ref().filter(|m| m.is_live(now));

        let (current, version, incarnation, exp_ms, need_index) = match live_meta {
            Some(meta) => {
                if meta.kind != KeyType::String {
                    return RespValue::error(ERR_WRONGTYPE);
                }
                let cur = match schema::parse_i64_arg(meta.val.as_deref().unwrap_or_default()) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                (cur, meta.version, meta.incarnation, meta.exp_ms, false)
            }
            None => {
                let ver = match engine.next_version_for_pk(&pk, raw_meta.as_ref()) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                (0, ver, engine.next_incarnation(), None, true)
            }
        };

        let Some(next_val) = current.checked_add(delta) else {
            return RespValue::error("ERR increment or decrement would overflow");
        };
        let mut new_meta = KeyMeta {
            kind: KeyType::String,
            version,
            rev: KeyMeta::next_rev(raw_meta.as_ref()),
            incarnation,
            exp_ms,
            val: Some(next_val.to_string().into_bytes()),
            head: 0,
            tail: 0,
            len: 0,
        };
        let cond = schema::meta_cas_condition(raw_meta.as_ref());

        let write_res = if need_index {
            let idx_item = match schema::key_index_item(ks, key, version, exp_ms) {
                Ok(i) => i,
                Err(e) => return e,
            };
            let actions = vec![
                TransactWriteAction::Put {
                    table_id: engine.table_id(),
                    item: schema::meta_item(pk.clone(), &mut new_meta),
                    condition: Some(cond),
                },
                TransactWriteAction::Put {
                    table_id: engine.table_id(),
                    item: idx_item,
                    condition: None,
                },
            ];
            engine.transact_write_cond(actions)
        } else {
            engine.put_item_cond(schema::meta_item(pk.clone(), &mut new_meta), Some(cond))
        };

        match write_res {
            Ok(()) => return RespValue::integer(next_val),
            Err(WriteErr::Conflict) => continue,
            Err(WriteErr::Fatal(e)) => return e,
        }
    }
    conflict_err()
}
