//! Set commands: `SADD`, `SREM`, `SMEMBERS`, `SISMEMBER`, `SCARD`.

use std::collections::{BTreeMap, HashSet};

use bytes::Bytes;
use contracts::table::{
    AttributeValue, Item, MAX_QUERY_LIMIT, MAX_TRANSACT_WRITE_ITEMS, TableKey, TransactWriteAction,
};

use super::schema::{
    self, ATTR_MEMBER, ATTR_PK, ATTR_SK, ERR_WRONGTYPE, KeyMeta, KeyType, Keyspace, MAX_CMD_KEYS,
};
use super::storage::{MAX_TX_CONFLICT_RETRIES, WriteErr, conflict_err};
use super::{KvEngine, QuerySkFilter, arity_err};
use crate::resp::RespValue;

const MAX_SET_TX_MEMBERS: usize = MAX_TRANSACT_WRITE_ITEMS - 2;

fn build_set_item(pk: &str, sk: String, member: Vec<u8>) -> Item {
    let mut item = BTreeMap::new();
    item.insert(ATTR_PK.to_owned(), AttributeValue::S(pk.to_owned()));
    item.insert(ATTR_SK.to_owned(), AttributeValue::S(sk));
    item.insert(ATTR_MEMBER.to_owned(), AttributeValue::B(member));
    item
}

/// `SADD key member [member ...]`
pub fn cmd_sadd(engine: &KvEngine, ks: &Keyspace, args: &[Bytes]) -> RespValue {
    if args.len() < 2 {
        return arity_err("SADD");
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
        if let Err(e) = schema::set_sk(0, m) {
            return e;
        }
        if seen.insert(m.as_ref()) {
            unique.push(m.as_ref());
        }
    }

    let mut total_added = 0u64;
    for chunk in unique.chunks(MAX_SET_TX_MEMBERS) {
        match sadd_chunk(engine, ks, &args[0], &pk, chunk) {
            Ok(n) => total_added += n,
            Err(e) => return e,
        }
    }
    RespValue::integer(total_added as i64)
}

fn sadd_chunk(
    engine: &KvEngine,
    ks: &Keyspace,
    raw_key: &[u8],
    pk: &str,
    chunk: &[&[u8]],
) -> Result<u64, RespValue> {
    for _attempt in 0..MAX_TX_CONFLICT_RETRIES {
        let raw_meta = engine.get_raw_meta(pk)?;
        let now = engine.now_ms();
        let (mut meta, is_new) = match raw_meta.as_ref().filter(|m| m.is_live(now)) {
            Some(m) => {
                if m.kind != KeyType::Set {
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
                        kind: KeyType::Set,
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
        for &m in chunk {
            let sk = schema::set_sk(meta.version, m)?;
            planned.push((sk, m));
        }

        let existing_sks: HashSet<String> = if is_new {
            HashSet::new()
        } else {
            let keys: Vec<TableKey> = planned
                .iter()
                .map(|(sk, _)| schema::table_key(pk.to_owned(), sk.clone()))
                .collect();
            engine
                .batch_get_chunked(&keys)?
                .into_iter()
                .filter_map(|item| match item.get(ATTR_SK) {
                    Some(AttributeValue::S(sk)) => Some(sk.clone()),
                    _ => None,
                })
                .collect()
        };

        let mut added = 0u64;
        let mut actions = Vec::with_capacity(planned.len() + 2);
        for (sk, raw_member) in planned {
            if !existing_sks.contains(&sk) {
                added += 1;
                actions.push(TransactWriteAction::Put {
                    table_id: engine.table_id(),
                    item: build_set_item(pk, sk, raw_member.to_vec()),
                    condition: None,
                });
            }
        }
        if added == 0 && !is_new {
            return Ok(0);
        }

        meta.len = meta.len.saturating_add(added);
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

/// `SREM key member [member ...]`
pub fn cmd_srem(engine: &KvEngine, ks: &Keyspace, args: &[Bytes]) -> RespValue {
    if args.len() < 2 {
        return arity_err("SREM");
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
        if let Err(e) = schema::set_sk(0, m) {
            return e;
        }
        if seen.insert(m.as_ref()) {
            unique.push(m.as_ref());
        }
    }

    let mut total_removed = 0u64;
    for chunk in unique.chunks(MAX_SET_TX_MEMBERS) {
        match srem_chunk(engine, ks, &args[0], &pk, chunk) {
            Ok(n) => total_removed += n,
            Err(e) => return e,
        }
    }
    RespValue::integer(total_removed as i64)
}

fn srem_chunk(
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
        if prev.kind != KeyType::Set {
            return Err(RespValue::error(ERR_WRONGTYPE));
        }

        let mut keys = Vec::with_capacity(chunk.len());
        for &m in chunk {
            let sk = schema::set_sk(prev.version, m)?;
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

/// `SMEMBERS key`
pub(super) fn cmd_smembers(
    engine: &KvEngine,
    ks: &Keyspace,
    args: &[Bytes],
    mut budget: super::ReplyBudget,
) -> RespValue {
    if args.len() != 1 {
        return arity_err("SMEMBERS");
    }
    let pk = match schema::data_pk(ks, &args[0]) {
        Ok(pk) => pk,
        Err(e) => return e,
    };
    let Some(meta) = (match engine.get_live_meta(&pk) {
        Ok(m) => m,
        Err(e) => return e,
    }) else {
        return budget.empty(RespValue::Set(Vec::new()));
    };
    if meta.kind != KeyType::Set {
        return RespValue::error(ERR_WRONGTYPE);
    }

    let prefix = schema::set_prefix(meta.version);
    if let Err(e) = budget.charge(super::aggregate_header_len(0), &[]) {
        return e;
    }
    let mut out = Vec::new();
    let mut start_key = None;
    loop {
        let resp = match engine.query_pk(
            &pk,
            QuerySkFilter::BeginsWith(&prefix),
            budget.page_limit(MAX_QUERY_LIMIT),
            start_key,
        ) {
            Ok(r) => r,
            Err(e) => return e,
        };
        for mut item in resp.items {
            if let Some(AttributeValue::B(member)) = item.remove(ATTR_MEMBER)
                && let Err(e) = budget.push(&mut out, RespValue::BulkString(Bytes::from(member)))
            {
                return e;
            }
        }
        match resp.last_evaluated_key {
            Some(lk) => start_key = Some(lk),
            None => break,
        }
    }
    RespValue::Set(out)
}

/// `SISMEMBER key member`
pub fn cmd_sismember(engine: &KvEngine, ks: &Keyspace, args: &[Bytes]) -> RespValue {
    if args.len() != 2 {
        return arity_err("SISMEMBER");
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
    if meta.kind != KeyType::Set {
        return RespValue::error(ERR_WRONGTYPE);
    }
    let sk = match schema::set_sk(meta.version, &args[1]) {
        Ok(sk) => sk,
        Err(e) => return e,
    };
    match engine.get_item(schema::table_key(pk, sk)) {
        Ok(Some(_)) => RespValue::integer(1),
        Ok(None) => RespValue::integer(0),
        Err(e) => e,
    }
}

/// `SCARD key`
pub fn cmd_scard(engine: &KvEngine, ks: &Keyspace, args: &[Bytes]) -> RespValue {
    if args.len() != 1 {
        return arity_err("SCARD");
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
    if meta.kind != KeyType::Set {
        return RespValue::error(ERR_WRONGTYPE);
    }
    RespValue::integer(meta.len as i64)
}
