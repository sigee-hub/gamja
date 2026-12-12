use super::Locks;
use crate::{Error, Result, request};
use contracts::table::{
    AttributeValue, BatchGetReq, BatchGetTableKeys, ConditionExpr, GetItemReq, Item, KeyCondition,
    KeyScalar, MAX_QUERY_LIMIT, MAX_TRANSACT_WRITE_ITEMS, PlatformTableClient, QueryReq, TableId,
    TableKey, TransactWriteAction, TransactWriteReq, platform_specs::webdav_locks_spec,
};
use dav_server::{davpath::DavPath, ls::DavLock};
use model::{ChunkId, exec::global_fanout_pool};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    time::{Duration, UNIX_EPOCH},
};
use xmltree::Element;

pub(super) const MAX_LOCKS: u64 = 256;
pub(super) const MAX_PRUNE_PER_SCAN: usize = 15;
pub(super) const MAX_CAS_RETRIES: usize = 16;
pub(super) const MAX_PATH_DEPTH: usize = 90;
// Bound outstanding prefix result buffers independently of path depth.
pub(super) const MAX_PREFIX_FANOUT: usize = 8;
pub(super) const LOCK_SK_PREFIX: &str = "l/";
pub(super) const FENCE_SK_PREFIX: &str = "f/";

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct Record {
    pub(super) path: String,
    pub(super) token: String,
    pub(super) principal: String,
    pub(super) owner: Option<String>,
    pub(super) expires: u64,
    pub(super) shared: bool,
    pub(super) deep: bool,
}

impl Record {
    pub(super) fn dav(&self) -> Result<DavLock> {
        let path = DavPath::new(&request::path::url(&self.path))
            .map_err(|_| Error::Corruption("invalid DAV lock path".into()))?;
        Ok(DavLock {
            token: self.token.clone(),
            path: Box::new(path),
            principal: Some(self.principal.clone()),
            owner: self
                .owner
                .as_ref()
                .and_then(|s| Element::parse(s.as_bytes()).ok())
                .map(Box::new),
            timeout_at: Some(UNIX_EPOCH + Duration::from_secs(self.expires)),
            timeout: Some(Duration::from_secs(self.expires.saturating_sub(now()))),
            shared: self.shared,
            deep: self.deep,
        })
    }
}

pub(super) fn now() -> u64 {
    model::time::now_secs()
}

pub(super) fn table_id(tables: &PlatformTableClient) -> Result<TableId> {
    tables.ensure_table(&webdav_locks_spec())
}

pub(super) fn lock_sk(path: &str, token_id: &str) -> String {
    format!("{LOCK_SK_PREFIX}{path}\0{token_id}")
}

pub(super) fn fence_sk(path: &str) -> String {
    format!("{FENCE_SK_PREFIX}{path}")
}

pub(super) fn path_key(scope_key: &str, sort_key: &str) -> TableKey {
    TableKey {
        pk: KeyScalar::String(scope_key.to_owned()),
        sk: Some(KeyScalar::String(sort_key.to_owned())),
    }
}

pub(super) fn lock_key(scope_key: &str, path: &str, token_id: &str) -> TableKey {
    path_key(scope_key, &lock_sk(path, token_id))
}

/// Return all ancestor paths from root `""` down to `path` inclusive.
pub(super) fn ancestor_paths(path: &str) -> Result<Vec<String>> {
    let mut out = vec![String::new()];
    if path.is_empty() {
        return Ok(out);
    }
    let mut acc = String::with_capacity(path.len());
    for seg in path.split('/') {
        if seg.is_empty() {
            continue;
        }
        if !acc.is_empty() {
            acc.push('/');
        }
        acc.push_str(seg);
        out.push(acc.clone());
        if out.len() > MAX_PATH_DEPTH {
            return Err(Error::InvalidArgument(
                "DAV lock path depth exceeds bound".into(),
            ));
        }
    }
    Ok(out)
}

pub(super) fn rev_condition(rev: ChunkId) -> ConditionExpr {
    ConditionExpr {
        expression: "rev = :rev".to_owned(),
        expr_attr_names: BTreeMap::new(),
        expr_attr_values: BTreeMap::from([(":rev".to_owned(), AttributeValue::B(rev.0.to_vec()))]),
    }
}

pub(super) fn missing_condition() -> ConditionExpr {
    ConditionExpr {
        expression: "attribute_not_exists(scope_key)".to_owned(),
        expr_attr_names: BTreeMap::new(),
        expr_attr_values: BTreeMap::new(),
    }
}

pub(super) fn lock_item(scope_key: &str, token_id: &str, record: &Record) -> Result<Item> {
    let bytes = encode(record)?;
    let rev = ChunkId::from_bytes(&bytes);
    Ok(BTreeMap::from([
        (
            "scope_key".to_owned(),
            AttributeValue::S(scope_key.to_owned()),
        ),
        (
            "path_token".to_owned(),
            AttributeValue::S(lock_sk(&record.path, token_id)),
        ),
        (
            "token_id".to_owned(),
            AttributeValue::S(token_id.to_owned()),
        ),
        ("record".to_owned(), AttributeValue::B(bytes)),
        ("rev".to_owned(), AttributeValue::B(rev.0.to_vec())),
        (
            "ttl_secs".to_owned(),
            AttributeValue::N(record.expires.to_string()),
        ),
    ]))
}

pub(super) fn fence_put_action(
    tid: TableId,
    scope_key: &str,
    path: &str,
    next_epoch: u64,
    prev_rev: Option<ChunkId>,
    ttl_secs: u64,
) -> TransactWriteAction {
    let bytes = next_epoch.to_be_bytes();
    let new_rev = ChunkId::from_bytes(&bytes);
    let item = BTreeMap::from([
        (
            "scope_key".to_owned(),
            AttributeValue::S(scope_key.to_owned()),
        ),
        ("path_token".to_owned(), AttributeValue::S(fence_sk(path))),
        (
            "epoch".to_owned(),
            AttributeValue::N(next_epoch.to_string()),
        ),
        ("rev".to_owned(), AttributeValue::B(new_rev.0.to_vec())),
        (
            "ttl_secs".to_owned(),
            AttributeValue::N(ttl_secs.to_string()),
        ),
    ]);
    TransactWriteAction::Put {
        table_id: tid,
        item,
        condition: Some(match prev_rev {
            Some(rev) => rev_condition(rev),
            None => missing_condition(),
        }),
    }
}

pub(super) fn fence_check_action(
    tid: TableId,
    scope_key: &str,
    path: &str,
    prev_rev: Option<ChunkId>,
) -> TransactWriteAction {
    TransactWriteAction::ConditionCheck {
        table_id: tid,
        key: path_key(scope_key, &fence_sk(path)),
        condition: match prev_rev {
            Some(rev) => rev_condition(rev),
            None => missing_condition(),
        },
    }
}

pub(super) fn load_fences(
    tables: &PlatformTableClient,
    tid: TableId,
    scope_key: &str,
    paths: &[String],
) -> Result<BTreeMap<String, (u64, ChunkId)>> {
    if paths.is_empty() {
        return Ok(BTreeMap::new());
    }
    let keys: Vec<TableKey> = paths
        .iter()
        .map(|p| path_key(scope_key, &fence_sk(p)))
        .collect();
    let resp = tables.tables().batch_get(&BatchGetReq {
        page_bytes: None,
        tables: vec![BatchGetTableKeys {
            table_id: tid,
            keys,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
            consistent_read: true,
        }],
    })?;
    let mut out = BTreeMap::new();
    for entry in resp.tables {
        for item in entry.items {
            let Some(AttributeValue::S(sk)) = item.get("path_token") else {
                continue;
            };
            let Some(path) = sk.strip_prefix(FENCE_SK_PREFIX) else {
                continue;
            };
            let epoch = match item.get("epoch") {
                Some(AttributeValue::N(n)) => n.parse::<u64>().unwrap_or(0),
                _ => 0,
            };
            if let Some(rev) = item_rev(&item) {
                out.insert(path.to_owned(), (epoch, rev));
            }
        }
    }
    Ok(out)
}

#[derive(Default)]
pub(super) struct LockSlice {
    pub(super) active: Vec<(String, Record, ChunkId)>,
    pub(super) expired: Vec<(String, ChunkId)>,
}

fn query_lock_prefix(
    tables: &PlatformTableClient,
    tid: TableId,
    scope_key: &str,
    prefix: &str,
    cutoff: u64,
) -> Result<LockSlice> {
    let mut out = LockSlice::default();
    let mut cursor = None;
    loop {
        let resp = tables.tables().query(&QueryReq {
            table_id: tid,
            index_name: None,
            key_condition: KeyCondition {
                expression: "scope_key = :sk AND begins_with(path_token, :p)".to_owned(),
                expr_attr_names: BTreeMap::new(),
                expr_attr_values: BTreeMap::from([
                    (":sk".to_owned(), AttributeValue::S(scope_key.to_owned())),
                    (":p".to_owned(), AttributeValue::S(prefix.to_owned())),
                ]),
            },
            filter: None,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
            consistent_read: true,
            scan_index_forward: true,
            limit: MAX_QUERY_LIMIT,
            exclusive_start_key: cursor,
        })?;
        for item in &resp.items {
            let Some(AttributeValue::S(sort_key)) = item.get("path_token") else {
                continue;
            };
            if !sort_key.starts_with(LOCK_SK_PREFIX) {
                continue;
            }
            let (record, rev) = decode_item(item)?;
            if record.expires > cutoff {
                out.active.push((sort_key.clone(), record, rev));
                if out.active.len() > MAX_LOCKS as usize {
                    return Err(Error::Corruption("DAV lock count exceeds bounds".into()));
                }
            } else if out.expired.len() < MAX_PRUNE_PER_SCAN {
                out.expired.push((sort_key.clone(), rev));
            }
        }
        if resp.last_evaluated_key.is_none() {
            break;
        }
        cursor = resp.last_evaluated_key;
    }
    Ok(out)
}

/// Read disjoint prefixes in bounded parallel batches, using one expiry cutoff.
/// Merge in prefix order so conflict selection and the global prune budget do not
/// depend on which backend request finishes first.
fn query_lock_prefixes(
    tables: &PlatformTableClient,
    tid: TableId,
    scope_key: &str,
    prefixes: Vec<String>,
) -> Result<LockSlice> {
    let mut out = LockSlice::default();
    let cutoff = now();
    let mut prefixes = prefixes.into_iter();
    loop {
        let batch: Vec<_> = prefixes.by_ref().take(MAX_PREFIX_FANOUT).collect();
        if batch.is_empty() {
            return Ok(out);
        }
        let tables = tables.clone();
        let scope_key = scope_key.to_owned();
        let results = global_fanout_pool().map(batch, move |prefix| {
            query_lock_prefix(&tables, tid, &scope_key, &prefix, cutoff)
        })?;
        for result in results {
            let slice = result?;
            if out.active.len() + slice.active.len() > MAX_LOCKS as usize {
                return Err(Error::Corruption("DAV lock count exceeds bounds".into()));
            }
            out.active.extend(slice.active);
            let remaining = MAX_PRUNE_PER_SCAN - out.expired.len();
            out.expired
                .extend(slice.expired.into_iter().take(remaining));
        }
    }
}

/// Query locks along the ancestor chain `["" ..= path]` and optionally all strict descendants.
pub(super) fn query_path_chain(
    tables: &PlatformTableClient,
    tid: TableId,
    scope_key: &str,
    ancestors: &[String],
    include_descendants: bool,
) -> Result<LockSlice> {
    let target = ancestors.last().map(String::as_str).unwrap_or("");
    if include_descendants && target.is_empty() {
        return query_scope_locks(tables, tid, scope_key);
    }
    let mut prefixes: Vec<_> = ancestors.iter().map(|path| lock_sk(path, "")).collect();
    if include_descendants {
        prefixes.push(format!("{LOCK_SK_PREFIX}{target}/"));
    }
    query_lock_prefixes(tables, tid, scope_key, prefixes)
}

/// Query locks on `path` and all strict descendants of `path`.
pub(super) fn query_subtree(
    tables: &PlatformTableClient,
    tid: TableId,
    scope_key: &str,
    path: &str,
) -> Result<LockSlice> {
    if path.is_empty() {
        return query_scope_locks(tables, tid, scope_key);
    }
    query_lock_prefixes(
        tables,
        tid,
        scope_key,
        vec![lock_sk(path, ""), format!("{LOCK_SK_PREFIX}{path}/")],
    )
}

/// Query all lock rows in `scope_key` (excluding per-path fences).
pub(super) fn query_scope_locks(
    tables: &PlatformTableClient,
    tid: TableId,
    scope_key: &str,
) -> Result<LockSlice> {
    query_lock_prefixes(tables, tid, scope_key, vec![LOCK_SK_PREFIX.to_owned()])
}

fn item_rev(item: &Item) -> Option<ChunkId> {
    let Some(AttributeValue::B(b)) = item.get("rev") else {
        return None;
    };
    let arr: [u8; 32] = b.as_slice().try_into().ok()?;
    Some(ChunkId(arr))
}

fn decode_item(item: &Item) -> Result<(Record, ChunkId)> {
    let Some(AttributeValue::B(raw)) = item.get("record") else {
        return Err(Error::Corruption("DAV lock item missing record".into()));
    };
    let rec: Record = decode(raw)?;
    let rev = item_rev(item).unwrap_or_else(|| ChunkId::from_bytes(raw));
    Ok((rec, rev))
}

pub(super) fn encode(v: &impl Serialize) -> Result<Vec<u8>> {
    let b = serde_json::to_vec(v).map_err(Error::backend)?;
    if b.len() > 48 * 1024 {
        return Err(Error::InvalidArgument(
            "DAV lock record exceeds bound".into(),
        ));
    }
    Ok(b)
}

pub(super) fn decode<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    if bytes.len() > 48 * 1024 {
        return Err(Error::Corruption("oversized DAV lock".into()));
    }
    serde_json::from_slice(bytes).map_err(|_| Error::Corruption("invalid DAV lock record".into()))
}

pub(super) fn load_with_rev(
    tables: &PlatformTableClient,
    scope_key: &str,
    path: &str,
    token_id: &str,
) -> Result<Option<(Record, ChunkId)>> {
    let tid = table_id(tables)?;
    let resp = tables.tables().get_item(&GetItemReq {
        table_id: tid,
        key: lock_key(scope_key, path, token_id),
        consistent_read: true,
        projection_expr: None,
        expr_attr_names: BTreeMap::new(),
    })?;
    resp.item.as_ref().map(decode_item).transpose()
}

#[cfg(test)]
pub(super) fn load_by_token(
    tables: &PlatformTableClient,
    scope_key: &str,
    token_id: &str,
) -> Result<Option<(String, Record, ChunkId)>> {
    let tid = table_id(tables)?;
    let resp = tables.tables().query(&QueryReq {
        table_id: tid,
        index_name: Some("by_token".to_owned()),
        key_condition: KeyCondition {
            expression: "token_id = :t".to_owned(),
            expr_attr_names: BTreeMap::new(),
            expr_attr_values: BTreeMap::from([(
                ":t".to_owned(),
                AttributeValue::S(token_id.to_owned()),
            )]),
        },
        filter: None,
        projection_expr: None,
        expr_attr_names: BTreeMap::new(),
        consistent_read: false,
        scan_index_forward: true,
        limit: 4,
        exclusive_start_key: None,
    })?;
    for item in &resp.items {
        if item.get("scope_key") != Some(&AttributeValue::S(scope_key.to_owned())) {
            continue;
        }
        let Some(AttributeValue::S(sk)) = item.get("path_token") else {
            continue;
        };
        let (rec, rev) = decode_item(item)?;
        return Ok(Some((sk.clone(), rec, rev)));
    }
    Ok(None)
}

pub(super) fn prune_expired(
    tables: &PlatformTableClient,
    tid: TableId,
    scope_key: &str,
    expired: &[(String, ChunkId)],
) -> Result<()> {
    if expired.is_empty() {
        return Ok(());
    }
    let items: Vec<TransactWriteAction> = expired
        .iter()
        .take(MAX_PRUNE_PER_SCAN.min(MAX_TRANSACT_WRITE_ITEMS))
        .map(|(sk, rev)| TransactWriteAction::Delete {
            table_id: tid,
            key: path_key(scope_key, sk),
            condition: Some(rev_condition(*rev)),
        })
        .collect();
    match tables.tables().transact_write(&TransactWriteReq {
        client_request_token: None,
        items,
    }) {
        Ok(_) | Err(Error::Conflict(_)) => Ok(()),
        Err(err) => Err(err),
    }
}

impl Locks {
    pub(super) fn token_id(&self, token: &str) -> Result<String> {
        let id = token
            .strip_prefix("urn:uuid:")
            .ok_or(Error::InvalidArgument("invalid DAV lock token".into()))?;
        if id.len() != 36 || !id.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-') {
            return Err(Error::InvalidArgument("invalid DAV lock token".into()));
        }
        Ok(id.to_owned())
    }

    #[cfg(test)]
    pub(super) fn key(&self, token: &str) -> Result<String> {
        let id = self.token_id(token)?;
        Ok(format!("{}{id}", self.prefix()))
    }

    #[cfg(test)]
    pub(super) async fn scan(&self) -> Result<Vec<Record>> {
        let state = self.scope.state().clone();
        let scope_key = self.scope_key.to_string();
        self.scope
            .state()
            .work(move || {
                let tid = table_id(&state.tables)?;
                let scanned = query_scope_locks(&state.tables, tid, &scope_key)?;
                if !scanned.expired.is_empty() {
                    let _ = prune_expired(&state.tables, tid, &scope_key, &scanned.expired);
                }
                Ok(scanned.active.into_iter().map(|(_, rec, _)| rec).collect())
            })
            .await
    }
}
