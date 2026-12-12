use super::{Counters, RegistryTables, map_table_err};
use crate::wire::Result;
use contracts::table::{
    AttributeValue, BatchGetReq, BatchGetTableKeys, ConditionExpr, KeyScalar,
    MAX_TRANSACT_WRITE_ITEMS, ReturnValues, TableId, TableKey, TransactWriteAction,
    TransactWriteReq, UpdateExpr, UpdateItemReq,
};
use std::{
    collections::BTreeMap,
    sync::atomic::{AtomicUsize, Ordering},
};

pub(crate) const QUOTA_STRIPES: usize = 64;
pub(crate) const QUOTA_SK: &str = "counters";
const MAX_QUOTA_CAS_RETRIES: usize = 12;
const BYTE_STRIPE_UNIT: u64 = 64 * 1024;
static UPLOAD_STRIPE_CURSOR: AtomicUsize = AtomicUsize::new(0);
static BYTE_STRIPE_CURSOR: AtomicUsize = AtomicUsize::new(0);

#[inline]
pub(crate) fn quota_stripe_pk(stripe: usize) -> String {
    debug_assert!(stripe < QUOTA_STRIPES);
    format!("quota#{stripe:02}")
}

#[inline]
pub(crate) fn quota_stripe_key(stripe: usize) -> TableKey {
    TableKey {
        pk: KeyScalar::String(quota_stripe_pk(stripe)),
        sk: Some(KeyScalar::String(QUOTA_SK.to_owned())),
    }
}

#[inline]
fn active_upload_stripes(max_uploads: u64) -> usize {
    usize::try_from(max_uploads)
        .unwrap_or(QUOTA_STRIPES)
        .clamp(1, QUOTA_STRIPES)
}

#[inline]
fn active_byte_stripes(max_spool_bytes: u64) -> usize {
    usize::try_from(max_spool_bytes / BYTE_STRIPE_UNIT)
        .unwrap_or(QUOTA_STRIPES)
        .clamp(1, QUOTA_STRIPES)
}

#[inline]
fn stripe_cap(max_total: u64, active: usize, stripe: usize) -> u64 {
    if stripe >= active {
        return 0;
    }
    let active_u64 = active as u64;
    let base = max_total / active_u64;
    let rem = max_total % active_u64;
    base + u64::from((stripe as u64) < rem)
}

fn parse_stripe_index(pk: &str) -> Option<usize> {
    let raw = pk.strip_prefix("quota#")?;
    let idx = raw.parse::<usize>().ok()?;
    (idx < QUOTA_STRIPES).then_some(idx)
}

fn read_u64(item: &contracts::table::Item, attr: &str) -> u64 {
    item.get(attr)
        .and_then(|v| match v {
            AttributeValue::N(n) => n.parse::<u64>().ok(),
            _ => None,
        })
        .unwrap_or(0)
}

pub(super) fn read_stripes(
    tables: &RegistryTables,
    uploads_id: TableId,
) -> model::Result<[(u64, u64); QUOTA_STRIPES]> {
    let keys: Vec<TableKey> = (0..QUOTA_STRIPES).map(quota_stripe_key).collect();
    let resp = tables.client.tables().batch_get(&BatchGetReq {
        page_bytes: None,
        tables: vec![BatchGetTableKeys {
            table_id: uploads_id,
            keys,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
            consistent_read: true,
        }],
    })?;
    let mut stripes = [(0u64, 0u64); QUOTA_STRIPES];
    for entry in resp.tables {
        for item in entry.items {
            let Some(AttributeValue::S(pk)) = item.get("record_kind") else {
                continue;
            };
            let Some(idx) = parse_stripe_index(pk) else {
                continue;
            };
            stripes[idx] = (read_u64(&item, "uploads"), read_u64(&item, "bytes"));
        }
    }
    Ok(stripes)
}

pub(crate) fn load_counters(tables: &RegistryTables) -> Result<Counters> {
    let Some(uploads_id) = tables.uploads_opt().map_err(map_table_err)? else {
        return Ok(Counters::default());
    };
    let stripes = read_stripes(tables, uploads_id).map_err(map_table_err)?;
    let (mut uploads, mut bytes) = (0u64, 0u64);
    for (u, b) in stripes {
        uploads = uploads.saturating_add(u);
        bytes = bytes.saturating_add(b);
    }
    Ok(Counters { uploads, bytes })
}

pub(super) fn upload_inc_action(
    uploads_id: TableId,
    stripe: usize,
    cap: u64,
) -> TransactWriteAction {
    TransactWriteAction::Update {
        table_id: uploads_id,
        key: quota_stripe_key(stripe),
        update: UpdateExpr {
            expression: "ADD uploads :one".to_owned(),
            expr_attr_names: BTreeMap::new(),
            expr_attr_values: BTreeMap::from([(":one".to_owned(), AttributeValue::N("1".into()))]),
        },
        condition: Some(ConditionExpr {
            expression: "attribute_not_exists(uploads) OR uploads < :max".to_owned(),
            expr_attr_names: BTreeMap::new(),
            expr_attr_values: BTreeMap::from([(
                ":max".to_owned(),
                AttributeValue::N(cap.to_string()),
            )]),
        }),
    }
}

pub(super) fn upload_dec_action(uploads_id: TableId, stripe: usize) -> TransactWriteAction {
    TransactWriteAction::Update {
        table_id: uploads_id,
        key: quota_stripe_key(stripe),
        update: UpdateExpr {
            expression: "ADD uploads :neg".to_owned(),
            expr_attr_names: BTreeMap::new(),
            expr_attr_values: BTreeMap::from([(":neg".to_owned(), AttributeValue::N("-1".into()))]),
        },
        condition: Some(ConditionExpr {
            expression: "uploads >= :one".to_owned(),
            expr_attr_names: BTreeMap::new(),
            expr_attr_values: BTreeMap::from([(":one".to_owned(), AttributeValue::N("1".into()))]),
        }),
    }
}

pub(super) fn transact_with_upload_slot_inc(
    tables: &RegistryTables,
    uploads_id: TableId,
    max_uploads: u64,
    extra: Vec<TransactWriteAction>,
) -> model::Result<()> {
    if max_uploads == 0 {
        return Err(model::Error::Conflict("upload quota exhausted".into()));
    }
    let active = active_upload_stripes(max_uploads);
    let start = UPLOAD_STRIPE_CURSOR.fetch_add(1, Ordering::Relaxed) % active;
    let fast_cap = stripe_cap(max_uploads, active, start);
    if fast_cap >= 1 {
        let mut items = Vec::with_capacity(extra.len() + 1);
        items.push(upload_inc_action(uploads_id, start, fast_cap));
        items.extend(extra.iter().cloned());
        match tables.client.tables().transact_write(&TransactWriteReq {
            client_request_token: None,
            items,
        }) {
            Ok(_) => return Ok(()),
            Err(model::Error::Conflict(_)) => {}
            Err(err) => return Err(err),
        }
    }
    let mut last_target: Option<(usize, u64)> = None;
    for attempt in 0..MAX_QUOTA_CAS_RETRIES {
        let stripes = read_stripes(tables, uploads_id)?;
        let total: u64 = stripes.iter().map(|&(u, _)| u).sum();
        if total >= max_uploads {
            return Err(model::Error::Conflict("upload quota exhausted".into()));
        }
        if let Some((prev_idx, prev_u)) = last_target
            && stripes[prev_idx].0 == prev_u
        {
            return Err(model::Error::Conflict("upload transaction conflict".into()));
        }
        let offset = (start + attempt) % active;
        let Some(target) = (0..active)
            .map(|i| (offset + i) % active)
            .find(|&s| stripes[s].0 < stripe_cap(max_uploads, active, s))
        else {
            return Err(model::Error::Conflict("upload quota exhausted".into()));
        };
        let cap = stripe_cap(max_uploads, active, target);
        last_target = Some((target, stripes[target].0));
        let mut items = Vec::with_capacity(extra.len() + 1);
        items.push(upload_inc_action(uploads_id, target, cap));
        items.extend(extra.iter().cloned());
        match tables.client.tables().transact_write(&TransactWriteReq {
            client_request_token: None,
            items,
        }) {
            Ok(_) => return Ok(()),
            Err(model::Error::Conflict(_)) => continue,
            Err(err) => return Err(err),
        }
    }
    Err(model::Error::Conflict(
        "upload quota CAS retries exhausted".into(),
    ))
}

pub(super) fn transact_with_upload_slot_dec(
    tables: &RegistryTables,
    uploads_id: TableId,
    extra: Vec<TransactWriteAction>,
) -> model::Result<()> {
    let mut last_target: Option<(usize, u64)> = None;
    for _ in 0..MAX_QUOTA_CAS_RETRIES {
        let stripes = read_stripes(tables, uploads_id)?;
        if let Some((prev_idx, prev_u)) = last_target
            && stripes[prev_idx].0 == prev_u
        {
            return Err(model::Error::Conflict("upload transaction conflict".into()));
        }
        let Some((target, _)) = stripes
            .iter()
            .enumerate()
            .filter(|&(_, &(u, _))| u > 0)
            .max_by_key(|&(_, &(u, _))| u)
        else {
            return Err(model::Error::Conflict("upload quota underflow".into()));
        };
        last_target = Some((target, stripes[target].0));
        let mut items = Vec::with_capacity(extra.len() + 1);
        items.extend(extra.iter().cloned());
        items.push(upload_dec_action(uploads_id, target));
        match tables.client.tables().transact_write(&TransactWriteReq {
            client_request_token: None,
            items,
        }) {
            Ok(_) => return Ok(()),
            Err(model::Error::Conflict(_)) => continue,
            Err(err) => return Err(err),
        }
    }
    Err(model::Error::Conflict(
        "upload release CAS retries exhausted".into(),
    ))
}

fn byte_add_update(grant: u64, max_pre: u64) -> (UpdateExpr, ConditionExpr) {
    (
        UpdateExpr {
            expression: "ADD bytes :grant".to_owned(),
            expr_attr_names: BTreeMap::new(),
            expr_attr_values: BTreeMap::from([(
                ":grant".to_owned(),
                AttributeValue::N(grant.to_string()),
            )]),
        },
        ConditionExpr {
            expression: "attribute_not_exists(bytes) OR bytes <= :cap".to_owned(),
            expr_attr_names: BTreeMap::new(),
            expr_attr_values: BTreeMap::from([(
                ":cap".to_owned(),
                AttributeValue::N(max_pre.to_string()),
            )]),
        },
    )
}

fn byte_sub_update(returned: u64) -> (UpdateExpr, ConditionExpr) {
    (
        UpdateExpr {
            expression: "ADD bytes :neg".to_owned(),
            expr_attr_names: BTreeMap::new(),
            expr_attr_values: BTreeMap::from([(
                ":neg".to_owned(),
                AttributeValue::N(format!("-{returned}")),
            )]),
        },
        ConditionExpr {
            expression: "bytes >= :min".to_owned(),
            expr_attr_names: BTreeMap::new(),
            expr_attr_values: BTreeMap::from([(
                ":min".to_owned(),
                AttributeValue::N(returned.to_string()),
            )]),
        },
    )
}

pub(crate) fn reserve_spool_bytes(
    tables: &RegistryTables,
    grant: u64,
    max_spool_bytes: u64,
) -> model::Result<()> {
    if grant == 0 {
        return Ok(());
    }
    if grant > max_spool_bytes {
        return Err(model::Error::Conflict("spool quota exhausted".into()));
    }
    let uploads_id = tables.uploads()?;
    let active = active_byte_stripes(max_spool_bytes);
    let start = BYTE_STRIPE_CURSOR.fetch_add(1, Ordering::Relaxed) % active;
    let fast_cap = stripe_cap(max_spool_bytes, active, start);
    if grant <= fast_cap {
        let (update, condition) = byte_add_update(grant, fast_cap - grant);
        match tables.client.tables().update_item(&UpdateItemReq {
            table_id: uploads_id,
            key: quota_stripe_key(start),
            update,
            condition: Some(condition),
            return_values: ReturnValues::None,
        }) {
            Ok(_) => return Ok(()),
            Err(model::Error::Conflict(_)) => {}
            Err(err) => return Err(err),
        }
    }

    let mut reserved: Vec<(usize, u64)> = Vec::new();
    let mut rem = grant;
    for attempt in 0..MAX_QUOTA_CAS_RETRIES {
        let stripes = read_stripes(tables, uploads_id)?;
        let total: u64 = stripes.iter().map(|&(_, b)| b).sum();
        if total.saturating_add(rem) > max_spool_bytes {
            rollback_bytes(tables, uploads_id, &reserved);
            return Err(model::Error::Conflict("spool quota exhausted".into()));
        }
        let offset = (start + attempt) % active;
        let mut plan = Vec::new();
        let mut need = rem;
        for i in 0..active {
            if need == 0 {
                break;
            }
            let idx = (offset + i) % active;
            let cap = stripe_cap(max_spool_bytes, active, idx);
            let avail = cap.saturating_sub(stripes[idx].1);
            let take = avail.min(need);
            if take > 0 {
                plan.push((idx, take, cap - take));
                need -= take;
            }
        }
        if need > 0 {
            rollback_bytes(tables, uploads_id, &reserved);
            return Err(model::Error::Conflict("spool quota exhausted".into()));
        }
        let chunk_len = plan.len().min(MAX_TRANSACT_WRITE_ITEMS);
        let chunk = &plan[..chunk_len];
        let res = if chunk.len() == 1 {
            let (idx, take, max_pre) = chunk[0];
            let (update, condition) = byte_add_update(take, max_pre);
            tables
                .client
                .tables()
                .update_item(&UpdateItemReq {
                    table_id: uploads_id,
                    key: quota_stripe_key(idx),
                    update,
                    condition: Some(condition),
                    return_values: ReturnValues::None,
                })
                .map(|_| ())
        } else {
            let items = chunk
                .iter()
                .map(|&(idx, take, max_pre)| {
                    let (update, condition) = byte_add_update(take, max_pre);
                    TransactWriteAction::Update {
                        table_id: uploads_id,
                        key: quota_stripe_key(idx),
                        update,
                        condition: Some(condition),
                    }
                })
                .collect();
            tables
                .client
                .tables()
                .transact_write(&TransactWriteReq {
                    client_request_token: None,
                    items,
                })
                .map(|_| ())
        };
        match res {
            Ok(()) => {
                let got: u64 = chunk.iter().map(|&(_, t, _)| t).sum();
                reserved.extend(chunk.iter().map(|&(i, t, _)| (i, t)));
                rem -= got;
                if rem == 0 {
                    return Ok(());
                }
            }
            Err(model::Error::Conflict(_)) => continue,
            Err(err) => {
                rollback_bytes(tables, uploads_id, &reserved);
                return Err(err);
            }
        }
    }
    rollback_bytes(tables, uploads_id, &reserved);
    Err(model::Error::Conflict(
        "spool quota CAS retries exhausted".into(),
    ))
}

fn rollback_bytes(tables: &RegistryTables, uploads_id: TableId, reserved: &[(usize, u64)]) {
    for chunk in reserved.chunks(MAX_TRANSACT_WRITE_ITEMS) {
        let items = chunk
            .iter()
            .map(|&(idx, amt)| {
                let (update, condition) = byte_sub_update(amt);
                TransactWriteAction::Update {
                    table_id: uploads_id,
                    key: quota_stripe_key(idx),
                    update,
                    condition: Some(condition),
                }
            })
            .collect();
        let _ = tables.client.tables().transact_write(&TransactWriteReq {
            client_request_token: None,
            items,
        });
    }
}

pub(crate) fn release_spool_bytes(tables: &RegistryTables, mut returned: u64) -> model::Result<()> {
    if returned == 0 {
        return Ok(());
    }
    let uploads_id = tables.uploads()?;
    for _ in 0..MAX_QUOTA_CAS_RETRIES {
        let stripes = read_stripes(tables, uploads_id)?;
        let total: u64 = stripes.iter().map(|&(_, b)| b).sum();
        if total < returned {
            return Err(model::Error::Conflict("spool quota underflow".into()));
        }
        let mut order: Vec<usize> = (0..QUOTA_STRIPES).collect();
        order.sort_unstable_by(|&a, &b| stripes[b].1.cmp(&stripes[a].1));
        let mut plan = Vec::new();
        let mut need = returned;
        for idx in order {
            if need == 0 {
                break;
            }
            let take = stripes[idx].1.min(need);
            if take > 0 {
                plan.push((idx, take));
                need -= take;
            }
        }
        let chunk_len = plan.len().min(MAX_TRANSACT_WRITE_ITEMS);
        let chunk = &plan[..chunk_len];
        let res = if chunk.len() == 1 {
            let (idx, take) = chunk[0];
            let (update, condition) = byte_sub_update(take);
            tables
                .client
                .tables()
                .update_item(&UpdateItemReq {
                    table_id: uploads_id,
                    key: quota_stripe_key(idx),
                    update,
                    condition: Some(condition),
                    return_values: ReturnValues::None,
                })
                .map(|_| ())
        } else {
            let items = chunk
                .iter()
                .map(|&(idx, take)| {
                    let (update, condition) = byte_sub_update(take);
                    TransactWriteAction::Update {
                        table_id: uploads_id,
                        key: quota_stripe_key(idx),
                        update,
                        condition: Some(condition),
                    }
                })
                .collect();
            tables
                .client
                .tables()
                .transact_write(&TransactWriteReq {
                    client_request_token: None,
                    items,
                })
                .map(|_| ())
        };
        match res {
            Ok(()) => {
                let released: u64 = chunk.iter().map(|&(_, t)| t).sum();
                returned -= released;
                if returned == 0 {
                    return Ok(());
                }
            }
            Err(model::Error::Conflict(_)) => continue,
            Err(err) => return Err(err),
        }
    }
    Err(model::Error::Conflict(
        "spool release CAS retries exhausted".into(),
    ))
}
