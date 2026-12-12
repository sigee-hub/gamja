//! List commands: `LPUSH`, `RPUSH`, `LPOP`, `RPOP`, `LRANGE`, `LLEN`.

use std::collections::BTreeMap;

use bytes::Bytes;
use contracts::table::{
    AttributeValue, Item, MAX_QUERY_LIMIT, MAX_TRANSACT_WRITE_ITEMS, TransactWriteAction,
};

use super::schema::{
    self, ATTR_SK, ATTR_VAL, ERR_WRONGTYPE, KeyMeta, KeyType, Keyspace, MAX_CMD_KEYS,
};
use super::storage::{MAX_TX_CONFLICT_RETRIES, WriteErr, conflict_err};
use super::{KvEngine, QuerySkFilter, arity_err};
use crate::resp::RespValue;

/// `LPUSH key element [element ...]` / `RPUSH key element [element ...]`
pub fn cmd_push(engine: &KvEngine, ks: &Keyspace, args: &[Bytes], left: bool) -> RespValue {
    let cmd_name = if left { "LPUSH" } else { "RPUSH" };
    if args.len() < 2 {
        return arity_err(cmd_name);
    }
    let elements = &args[1..];
    if elements.len() > MAX_CMD_KEYS {
        return RespValue::error(format!("ERR too many elements (max {MAX_CMD_KEYS})"));
    }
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
        let (mut meta, is_new) = match raw_meta.as_ref().filter(|m| m.is_live(now)) {
            Some(m) => {
                if m.kind != KeyType::List {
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
                        kind: KeyType::List,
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

        // A new list also publishes its key index. Never stage shared slots
        // outside the transaction fenced by this incarnation and revision.
        let action_count = elements.len() + 1 + usize::from(is_new);
        if action_count > MAX_TRANSACT_WRITE_ITEMS {
            return RespValue::error("ERR list push exceeds atomic transaction limit");
        }
        let mut actions = Vec::with_capacity(action_count);
        for elem in elements {
            let seq = if left {
                let Some(next_head) = meta.head.checked_sub(1) else {
                    return RespValue::error("ERR list sequence underflow");
                };
                meta.head = next_head;
                next_head
            } else {
                let cur_tail = meta.tail;
                let Some(next_tail) = cur_tail.checked_add(1) else {
                    return RespValue::error("ERR list sequence overflow");
                };
                meta.tail = next_tail;
                cur_tail
            };
            meta.len = meta.len.saturating_add(1);
            let sk = schema::list_sk(meta.version, seq);
            actions.push(TransactWriteAction::Put {
                table_id: engine.table_id(),
                item: schema::binary_item(&pk, sk, elem.to_vec()),
                condition: None,
            });
        }
        actions.push(TransactWriteAction::Put {
            table_id: engine.table_id(),
            item: schema::meta_item(pk.clone(), &mut meta),
            condition: Some(schema::meta_cas_condition(raw_meta.as_ref())),
        });
        if is_new {
            let item = match schema::key_index_item(ks, &args[0], meta.version, meta.exp_ms) {
                Ok(item) => item,
                Err(e) => return e,
            };
            actions.push(TransactWriteAction::Put {
                table_id: engine.table_id(),
                item,
                condition: None,
            });
        }

        match engine.transact_write_cond(actions) {
            Ok(()) => return RespValue::integer(meta.len as i64),
            Err(WriteErr::Conflict) => continue,
            Err(WriteErr::Fatal(e)) => return e,
        }
    }
    conflict_err()
}

/// `LPOP key [count]` / `RPOP key [count]`
pub(super) fn cmd_pop(
    engine: &KvEngine,
    ks: &Keyspace,
    args: &[Bytes],
    left: bool,
    budget: super::ReplyBudget,
) -> RespValue {
    let cmd_name = if left { "LPOP" } else { "RPOP" };
    if args.is_empty() || args.len() > 2 {
        return arity_err(cmd_name);
    }
    let multi_count: Option<usize> = if args.len() == 2 {
        match schema::parse_i64_arg(&args[1]) {
            Ok(n) if n > MAX_CMD_KEYS as i64 => {
                return RespValue::error(format!("ERR too many elements (max {MAX_CMD_KEYS})"));
            }
            Ok(n) if n >= 0 => Some(n as usize),
            _ => return RespValue::error("ERR value is out of range, must be positive"),
        }
    } else {
        None
    };

    let pk = match schema::data_pk(ks, &args[0]) {
        Ok(pk) => pk,
        Err(e) => return e,
    };

    for _attempt in 0..MAX_TX_CONFLICT_RETRIES {
        let Some(prev) = (match engine.get_live_meta(&pk) {
            Ok(m) => m,
            Err(e) => return e,
        }) else {
            return budget.empty(RespValue::Null);
        };
        if prev.kind != KeyType::List {
            return RespValue::error(ERR_WRONGTYPE);
        }
        if prev.len == 0 {
            return budget.empty(RespValue::Null);
        }

        let pop_n = match multi_count {
            Some(0) => return budget.empty(RespValue::Array(Vec::new())),
            Some(n) => (n as u64).min(prev.len) as usize,
            None => 1,
        };

        // Each element needs a delete, plus the root CAS and, on drain, the index.
        let action_count = pop_n + 1 + usize::from(pop_n as u64 == prev.len);
        if action_count > MAX_TRANSACT_WRITE_ITEMS {
            return RespValue::error("ERR list pop exceeds atomic transaction limit");
        }

        let mut meta = prev.clone();
        meta.rev = KeyMeta::next_rev(Some(&prev));
        let mut seqs = Vec::with_capacity(pop_n);
        for _ in 0..pop_n {
            if left {
                seqs.push(meta.head);
                meta.head = meta.head.saturating_add(1);
            } else {
                meta.tail = meta.tail.saturating_sub(1);
                seqs.push(meta.tail);
            }
            meta.len = meta.len.saturating_sub(1);
        }

        let delete_keys: Vec<_> = seqs
            .iter()
            .map(|&seq| schema::table_key(pk.clone(), schema::list_sk(meta.version, seq)))
            .collect();
        let mut attempt = super::ReplyBudget::new(
            budget.remaining.min(crate::resp::MAX_FRAME_BYTES),
            budget.version,
        );
        let header = if multi_count.is_some() {
            super::aggregate_header_len(pop_n)
        } else {
            0
        };
        let mut by_sk = BTreeMap::new();
        let mut rest = delete_keys.as_slice();
        while let Some(chunk) = attempt.next_batch(&mut rest) {
            let items = match engine.batch_get_chunked(chunk) {
                Ok(items) => items,
                Err(e) => return e,
            };
            for mut item in items {
                if let (Some(AttributeValue::S(sk)), Some(AttributeValue::B(val))) =
                    (item.remove(ATTR_SK), item.remove(ATTR_VAL))
                {
                    let value = RespValue::BulkString(Bytes::from(val));
                    if attempt
                        .charge(header, std::slice::from_ref(&value))
                        .is_err()
                    {
                        return RespValue::error("ERR list pop exceeds response frame limit");
                    }
                    by_sk.insert(sk, value);
                }
            }
        }

        let mut values = seqs
            .into_iter()
            .map(|seq| by_sk.remove(&schema::list_sk(meta.version, seq)));
        let response = if multi_count.is_some() {
            values.collect::<Option<Vec<_>>>().map(RespValue::Array)
        } else {
            values.next().flatten()
        };
        let Some(response) = response else {
            // A concurrent pop may have removed a slot after we read the root.
            match engine.get_live_meta(&pk) {
                Ok(current) if current.as_ref() != Some(&prev) => continue,
                Ok(_) => return RespValue::error("ERR corrupt list element"),
                Err(e) => return e,
            }
        };

        let table_id = engine.table_id();
        let mut actions = Vec::with_capacity(action_count);
        for key in delete_keys {
            actions.push(TransactWriteAction::Delete {
                table_id,
                key,
                condition: None,
            });
        }
        let drained = meta.len == 0;
        if drained {
            meta = prev.tombstone();
            let index = match schema::key_index_key(ks, &args[0]) {
                Ok(idx) => idx,
                Err(e) => return e,
            };
            actions.push(TransactWriteAction::Delete {
                table_id,
                key: index,
                condition: None,
            });
        }
        actions.push(TransactWriteAction::Put {
            table_id,
            item: schema::meta_item(pk.clone(), &mut meta),
            condition: Some(schema::meta_cas_condition(Some(&prev))),
        });
        match engine.transact_write_cond(actions) {
            Ok(()) => {
                if drained {
                    // Fence cleanup of older staged rows on the committed tombstone.
                    // A cleanup failure cannot undo the pop or make it safe to retry.
                    let _ = engine.reclaim_retired_rows_pk(&pk, Some(&meta), None, 256);
                }
                return response;
            }
            Err(WriteErr::Conflict) => continue,
            Err(WriteErr::Fatal(e)) => return e,
        }
    }
    conflict_err()
}

/// `LRANGE key start stop`
pub(super) fn cmd_lrange(
    engine: &KvEngine,
    ks: &Keyspace,
    args: &[Bytes],
    mut budget: super::ReplyBudget,
) -> RespValue {
    if args.len() != 3 {
        return arity_err("LRANGE");
    }
    let start = match schema::parse_i64_arg(&args[1]) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let stop = match schema::parse_i64_arg(&args[2]) {
        Ok(v) => v,
        Err(e) => return e,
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
    if meta.kind != KeyType::List {
        return RespValue::error(ERR_WRONGTYPE);
    }

    let Some((lo_idx, hi_idx)) = schema::normalize_range(start, stop, meta.len) else {
        return budget.empty(RespValue::Array(Vec::new()));
    };
    let Some(lo_seq) = meta.head.checked_add(lo_idx as i64) else {
        return RespValue::error("ERR list sequence overflow");
    };
    let Some(hi_seq) = meta.head.checked_add(hi_idx as i64) else {
        return RespValue::error("ERR list sequence overflow");
    };
    let lo_sk = schema::list_sk(meta.version, lo_seq);
    let hi_sk = schema::list_sk(meta.version, hi_seq);

    if let Err(e) = budget.charge(super::aggregate_header_len(0), &[]) {
        return e;
    }
    let mut out = Vec::new();
    let mut start_key = None;
    loop {
        let resp = match engine.query_pk(
            &pk,
            QuerySkFilter::Between(&lo_sk, &hi_sk),
            budget.page_limit(MAX_QUERY_LIMIT),
            start_key,
        ) {
            Ok(r) => r,
            Err(e) => return e,
        };
        if let Err(e) = append_list_page(&mut out, resp.items, &mut budget) {
            return e;
        }
        match resp.last_evaluated_key {
            Some(lk) => start_key = Some(lk),
            None => break,
        }
    }
    RespValue::Array(out)
}

/// `LLEN key`
pub fn cmd_llen(engine: &KvEngine, ks: &Keyspace, args: &[Bytes]) -> RespValue {
    if args.len() != 1 {
        return arity_err("LLEN");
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
    if meta.kind != KeyType::List {
        return RespValue::error(ERR_WRONGTYPE);
    }
    RespValue::integer(meta.len as i64)
}

pub(super) fn append_list_page(
    out: &mut Vec<RespValue>,
    items: Vec<Item>,
    budget: &mut super::ReplyBudget,
) -> Result<(), RespValue> {
    for mut item in items {
        if let Some(AttributeValue::B(val)) = item.remove(ATTR_VAL) {
            budget.push(out, RespValue::BulkString(Bytes::from(val)))?;
        }
    }
    Ok(())
}
