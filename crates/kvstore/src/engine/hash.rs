//! Hash commands: `HGET`, `HSET`, `HMGET`, `HGETALL`, `HDEL`, `HINCRBY`.

use std::collections::{HashMap, HashSet};

use bytes::Bytes;
use contracts::table::{
    AttributeValue, Item, MAX_QUERY_LIMIT, MAX_TRANSACT_WRITE_ITEMS, TableKey, TransactWriteAction,
};

use super::schema::{
    self, ATTR_SK, ATTR_VAL, ERR_WRONGTYPE, KeyMeta, KeyType, Keyspace, MAX_CMD_KEYS,
};
use super::storage::{MAX_TX_CONFLICT_RETRIES, WriteErr, conflict_err};
use super::{KvEngine, QuerySkFilter, arity_err};
use crate::resp::RespValue;

/// `HGET key field`
pub fn cmd_hget(engine: &KvEngine, ks: &Keyspace, args: &[Bytes]) -> RespValue {
    if args.len() != 2 {
        return arity_err("HGET");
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
    if meta.kind != KeyType::Hash {
        return RespValue::error(ERR_WRONGTYPE);
    }
    let sk = match schema::hash_sk(meta.version, &args[1]) {
        Ok(sk) => sk,
        Err(e) => return e,
    };
    match engine.get_item(schema::table_key(pk, sk)) {
        Ok(Some(mut item)) => match item.remove(ATTR_VAL) {
            Some(AttributeValue::B(b)) => RespValue::BulkString(Bytes::from(b)),
            _ => RespValue::Null,
        },
        Ok(None) => RespValue::Null,
        Err(e) => e,
    }
}

/// `HSET key field value [field value ...]`
pub fn cmd_hset(engine: &KvEngine, ks: &Keyspace, args: &[Bytes]) -> RespValue {
    if args.len() < 3 || !(args.len() - 1).is_multiple_of(2) {
        return arity_err("HSET");
    }
    let pair_count = (args.len() - 1) / 2;
    if pair_count > MAX_CMD_KEYS {
        return RespValue::error(format!("ERR too many fields (max {MAX_CMD_KEYS})"));
    }
    let pk = match schema::data_pk(ks, &args[0]) {
        Ok(pk) => pk,
        Err(e) => return e,
    };

    let mut order: Vec<&[u8]> = Vec::with_capacity(pair_count);
    let mut dedup: HashMap<&[u8], &[u8]> = HashMap::with_capacity(pair_count);
    for pair in args[1..].as_chunks::<2>().0 {
        let sk = match schema::hash_sk(0, &pair[0]) {
            Ok(sk) => sk,
            Err(e) => return e,
        };
        if let Some(previous) = dedup.insert(pair[0].as_ref(), pair[1].as_ref()) {
            // Overwritten values never reach transaction preflight. The generation
            // in the sort key has fixed width, so its value cannot affect size.
            let item = schema::binary_item(&pk, sk, previous.to_vec());
            if let Err(e) = super::storage::preflight_item(&item) {
                return e;
            }
        } else {
            order.push(pair[0].as_ref());
        }
    }
    // Every distinct field requires a put plus one shared root. Bound value
    // materialization before reading old rows or copying large payloads.
    if order.len() >= MAX_TRANSACT_WRITE_ITEMS {
        return RespValue::error("ERR HSET exceeds transaction action limit");
    }

    let pairs: Vec<(&[u8], &[u8])> = order
        .into_iter()
        .filter_map(|f| dedup.get(f).copied().map(|v| (f, v)))
        .collect();

    match hset_atomic(engine, ks, &args[0], &pk, &pairs) {
        Ok(n) => RespValue::integer(n as i64),
        Err(e) => e,
    }
}

fn hset_atomic(
    engine: &KvEngine,
    ks: &Keyspace,
    raw_key: &[u8],
    pk: &str,
    operands: &[(&[u8], &[u8])],
) -> Result<u64, RespValue> {
    for _attempt in 0..MAX_TX_CONFLICT_RETRIES {
        let raw_meta = engine.get_raw_meta(pk)?;
        let now = engine.now_ms();
        let (mut meta, is_new) = match raw_meta.as_ref().filter(|m| m.is_live(now)) {
            Some(m) => {
                if m.kind != KeyType::Hash {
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
                        kind: KeyType::Hash,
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

        let mut planned = Vec::with_capacity(operands.len());
        for &(field, val) in operands {
            let sk = schema::hash_sk(meta.version, field)?;
            planned.push((sk, val));
        }

        let existing_count = if is_new {
            0usize
        } else {
            let check_keys: Vec<TableKey> = planned
                .iter()
                .map(|(sk, _)| schema::table_key(pk.to_owned(), sk.clone()))
                .collect();
            engine.batch_get_chunked(&check_keys)?.len()
        };

        let added = planned.len().saturating_sub(existing_count) as u64;
        meta.len = meta.len.saturating_add(added);

        let mut actions = Vec::with_capacity(planned.len() + 2);
        for (sk, val) in planned {
            actions.push(TransactWriteAction::Put {
                table_id: engine.table_id(),
                item: schema::binary_item(pk, sk, val.to_vec()),
                condition: None,
            });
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

/// `HMGET key field [field ...]`
pub fn cmd_hmget(engine: &KvEngine, ks: &Keyspace, args: &[Bytes]) -> RespValue {
    if args.len() < 2 {
        return arity_err("HMGET");
    }
    let fields = &args[1..];
    if fields.len() > MAX_CMD_KEYS {
        return RespValue::error(format!("ERR too many fields (max {MAX_CMD_KEYS})"));
    }
    let pk = match schema::data_pk(ks, &args[0]) {
        Ok(pk) => pk,
        Err(e) => return e,
    };
    let Some(meta) = (match engine.get_live_meta(&pk) {
        Ok(m) => m,
        Err(e) => return e,
    }) else {
        return RespValue::Array(vec![RespValue::Null; fields.len()]);
    };
    if meta.kind != KeyType::Hash {
        return RespValue::error(ERR_WRONGTYPE);
    }

    let mut sks = Vec::with_capacity(fields.len());
    let mut seen = HashSet::with_capacity(fields.len());
    let mut keys = Vec::with_capacity(fields.len());
    for f in fields {
        let sk = match schema::hash_sk(meta.version, f) {
            Ok(sk) => sk,
            Err(e) => return e,
        };
        if seen.insert(sk.clone()) {
            keys.push(schema::table_key(pk.clone(), sk.clone()));
        }
        sks.push(sk);
    }

    let items = match engine.batch_get_chunked(&keys) {
        Ok(items) => items,
        Err(e) => return e,
    };
    let mut vals: HashMap<String, Bytes> = HashMap::with_capacity(items.len());
    for mut item in items {
        if let (Some(AttributeValue::S(sk)), Some(AttributeValue::B(val))) =
            (item.remove(ATTR_SK), item.remove(ATTR_VAL))
        {
            vals.insert(sk, Bytes::from(val));
        }
    }

    let out = sks
        .into_iter()
        .map(|sk| match vals.get(&sk) {
            Some(b) => RespValue::BulkString(b.clone()),
            None => RespValue::Null,
        })
        .collect();
    RespValue::Array(out)
}

/// `HGETALL key`
pub fn cmd_hgetall(engine: &KvEngine, ks: &Keyspace, args: &[Bytes]) -> RespValue {
    if args.len() != 1 {
        return arity_err("HGETALL");
    }
    let pk = match schema::data_pk(ks, &args[0]) {
        Ok(pk) => pk,
        Err(e) => return e,
    };
    let Some(meta) = (match engine.get_live_meta(&pk) {
        Ok(m) => m,
        Err(e) => return e,
    }) else {
        return RespValue::Map(Vec::new());
    };
    if meta.kind != KeyType::Hash {
        return RespValue::error(ERR_WRONGTYPE);
    }

    let prefix = schema::hash_prefix(meta.version);
    let mut pairs = Vec::new();
    let mut start_key = None;
    loop {
        let resp = match engine.query_pk(
            &pk,
            QuerySkFilter::BeginsWith(&prefix),
            MAX_QUERY_LIMIT,
            start_key,
        ) {
            Ok(r) => r,
            Err(e) => return e,
        };
        if let Err(e) = append_hash_page(&mut pairs, resp.items, &prefix) {
            return e;
        }
        match resp.last_evaluated_key {
            Some(lk) => start_key = Some(lk),
            None => break,
        }
    }
    RespValue::Map(pairs)
}

/// `HDEL key field [field ...]`
pub fn cmd_hdel(engine: &KvEngine, ks: &Keyspace, args: &[Bytes]) -> RespValue {
    if args.len() < 2 {
        return arity_err("HDEL");
    }
    let fields = &args[1..];
    if fields.len() > MAX_CMD_KEYS {
        return RespValue::error(format!("ERR too many fields (max {MAX_CMD_KEYS})"));
    }
    let pk = match schema::data_pk(ks, &args[0]) {
        Ok(pk) => pk,
        Err(e) => return e,
    };

    let mut seen = HashSet::with_capacity(fields.len());
    let mut unique: Vec<&[u8]> = Vec::with_capacity(fields.len());
    for f in fields {
        if let Err(e) = schema::hash_sk(0, f) {
            return e;
        }
        if seen.insert(f.as_ref()) {
            unique.push(f.as_ref());
        }
    }

    match hdel_atomic(engine, ks, &args[0], &pk, &unique) {
        Ok(n) => RespValue::integer(n as i64),
        Err(e) => e,
    }
}

fn hdel_atomic(
    engine: &KvEngine,
    ks: &Keyspace,
    raw_key: &[u8],
    pk: &str,
    operands: &[&[u8]],
) -> Result<u64, RespValue> {
    for _attempt in 0..MAX_TX_CONFLICT_RETRIES {
        let Some(prev) = engine.get_live_meta(pk)? else {
            return Ok(0);
        };
        if prev.kind != KeyType::Hash {
            return Err(RespValue::error(ERR_WRONGTYPE));
        }

        let mut keys = Vec::with_capacity(operands.len());
        for &f in operands {
            let sk = schema::hash_sk(prev.version, f)?;
            keys.push(schema::table_key(pk.to_owned(), sk));
        }
        let existing = engine.batch_get_chunked(&keys)?;
        if existing.is_empty() {
            return Ok(0);
        }

        let removed = existing.len() as u64;
        let mut next = prev.clone();
        next.len = next.len.saturating_sub(removed);
        next.rev = KeyMeta::next_rev(Some(&prev));

        let mut actions = Vec::with_capacity(existing.len() + 2);
        for item in existing {
            if let Some(AttributeValue::S(sk)) = item.get(ATTR_SK) {
                actions.push(TransactWriteAction::Delete {
                    table_id: engine.table_id(),
                    key: schema::table_key(pk.to_owned(), sk.clone()),
                    condition: None,
                });
            }
        }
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

/// `HINCRBY key field increment`
pub fn cmd_hincrby(engine: &KvEngine, ks: &Keyspace, args: &[Bytes]) -> RespValue {
    if args.len() != 3 {
        return arity_err("HINCRBY");
    }
    let delta = match schema::parse_i64_arg(&args[2]) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let pk = match schema::data_pk(ks, &args[0]) {
        Ok(pk) => pk,
        Err(e) => return e,
    };

    for _attempt in 0..MAX_TX_CONFLICT_RETRIES {
        let raw_meta = match engine.get_raw_meta(&pk) {
            Ok(m) => m,
            Err(e) => return e,
        };
        let now = engine.now_ms();
        let (mut meta, is_new_key) = match raw_meta.as_ref().filter(|m| m.is_live(now)) {
            Some(m) => {
                if m.kind != KeyType::Hash {
                    return RespValue::error(ERR_WRONGTYPE);
                }
                let mut next = m.clone();
                next.rev = KeyMeta::next_rev(Some(m));
                (next, false)
            }
            None => {
                let version = match engine.next_version_for_pk(&pk, raw_meta.as_ref()) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                (
                    KeyMeta {
                        kind: KeyType::Hash,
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

        let sk = match schema::hash_sk(meta.version, &args[1]) {
            Ok(sk) => sk,
            Err(e) => return e,
        };
        let existing_field = if is_new_key {
            None
        } else {
            match engine.get_item(schema::table_key(pk.clone(), sk.clone())) {
                Ok(item) => item,
                Err(e) => return e,
            }
        };

        let current = match existing_field {
            Some(ref item) => match item.get(ATTR_VAL) {
                Some(AttributeValue::B(b)) => match schema::parse_i64_arg(b) {
                    Ok(v) => v,
                    Err(_) => return RespValue::error("ERR hash value is not an integer"),
                },
                _ => return RespValue::error("ERR hash value is not an integer"),
            },
            None => 0,
        };
        let Some(next_val) = current.checked_add(delta) else {
            return RespValue::error("ERR increment or decrement would overflow");
        };

        if existing_field.is_none() {
            meta.len = meta.len.saturating_add(1);
        }

        let mut actions = vec![
            TransactWriteAction::Put {
                table_id: engine.table_id(),
                item: schema::binary_item(&pk, sk, next_val.to_string().into_bytes()),
                condition: None,
            },
            TransactWriteAction::Put {
                table_id: engine.table_id(),
                item: schema::meta_item(pk.clone(), &mut meta),
                condition: Some(schema::meta_cas_condition(raw_meta.as_ref())),
            },
        ];
        if is_new_key {
            match schema::key_index_item(ks, &args[0], meta.version, meta.exp_ms) {
                Ok(idx) => actions.push(TransactWriteAction::Put {
                    table_id: engine.table_id(),
                    item: idx,
                    condition: None,
                }),
                Err(e) => return e,
            }
        }
        match engine.transact_write_cond(actions) {
            Ok(()) => return RespValue::integer(next_val),
            Err(WriteErr::Conflict) => continue,
            Err(WriteErr::Fatal(e)) => return e,
        }
    }
    conflict_err()
}

pub(super) fn append_hash_page(
    pairs: &mut Vec<(RespValue, RespValue)>,
    items: Vec<Item>,
    prefix: &str,
) -> Result<(), RespValue> {
    for mut item in items {
        if let (Some(AttributeValue::S(sk)), Some(AttributeValue::B(val))) =
            (item.remove(ATTR_SK), item.remove(ATTR_VAL))
            && let Some(field_enc) = sk.strip_prefix(prefix)
        {
            let raw_field = schema::decode_key_bytes(field_enc)?;
            pairs.push((
                RespValue::BulkString(Bytes::from(raw_field)),
                RespValue::BulkString(Bytes::from(val)),
            ));
        }
    }
    Ok(())
}
