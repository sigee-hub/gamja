//! Platform-table persistence adapter for `_gamja.auth.{policies, resource_policies, sessions}`.

mod counters;

pub(crate) use counters::{CounterStripeState, CounterStripeUpdate, INITIAL_POLICY_GENERATION};

use contracts::table::{
    AttributeValue, BatchGetReq, BatchGetTableKeys, ConditionExpr, EnsurePlatformTableSpec,
    FilterExpr, GetItemReq, Item, KeyCondition, KeyScalar, MAX_BATCH_GET_ITEMS, MAX_QUERY_LIMIT,
    PlatformTableClient, QueryReq, TableId, TableKey,
    platform_specs::{auth_policies_spec, auth_resource_policies_spec, auth_sessions_spec},
};
#[cfg(test)]
use contracts::table::{PutItemReq, ReturnValues, TransactWriteReq};
use model::{ChunkId, Error, Result};
use std::collections::{BTreeMap, BTreeSet};

const MAX_BATCH_GET_RETRIES: usize = 4;

pub(crate) type RecordLoader<'a> = &'a dyn Fn(&str) -> Result<Option<Vec<u8>>>;
pub(crate) type RecordVisitor<'a> = dyn FnMut(RecordLoader<'_>) -> Result<()> + 'a;

/// Optimistic concurrency precondition for an [`AuthRecordMutation`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum RecordCondition {
    Missing,
    Revision(ChunkId),
}

/// Conditional write/delete mutation against an [`AuthTable`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AuthRecordMutation {
    pub key: String,
    pub condition: RecordCondition,
    pub value: Option<Vec<u8>>,
    pub ttl_secs: Option<u64>,
    pub epoch: Option<u64>,
}

impl AuthRecordMutation {
    pub(crate) fn put(key: impl Into<String>, condition: RecordCondition, value: Vec<u8>) -> Self {
        Self {
            key: key.into(),
            condition,
            value: Some(value),
            ttl_secs: None,
            epoch: None,
        }
    }

    pub(crate) fn delete(key: impl Into<String>, condition: RecordCondition) -> Self {
        Self {
            key: key.into(),
            condition,
            value: None,
            ttl_secs: None,
            epoch: None,
        }
    }

    pub(crate) fn with_epoch(mut self, epoch: u64) -> Self {
        self.epoch = Some(epoch);
        self
    }
}

/// Cursor-paginated key page returned by [`AuthTable::list`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct AuthKeyPage {
    pub keys: Vec<String>,
    pub next_cursor: Option<String>,
}

/// Epoch-indexed metadata entry returned by GSI `by_epoch` incremental sync queries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct EpochRecord {
    pub key: String,
    pub epoch: u64,
}

#[derive(Clone, Copy)]
pub(crate) enum AuthTableKind {
    Policies,
    ResourcePolicies,
    Sessions,
}

impl AuthTableKind {
    pub(crate) fn spec(self) -> EnsurePlatformTableSpec {
        match self {
            Self::Policies => auth_policies_spec(),
            Self::ResourcePolicies => auth_resource_policies_spec(),
            Self::Sessions => auth_sessions_spec(),
        }
    }

    fn split_key(self, key: &str) -> (String, String) {
        match self {
            Self::Policies => {
                if let Some(tail) = key.strip_prefix("authz/v1/ns/") {
                    if let Some((ns, rest)) = tail.split_once('/') {
                        return (format!("ns:{ns}"), rest.to_owned());
                    }
                    return ("namespaces".to_owned(), tail.to_owned());
                }
                if key == "authz/v1/epoch" {
                    return ("meta".to_owned(), "epoch".to_owned());
                }
                if key == "authz/v1/meta/ns_count" {
                    return ("meta".to_owned(), "ns_count".to_owned());
                }
                ("other".to_owned(), key.to_owned())
            }
            Self::ResourcePolicies => {
                if let Some(bucket) = key.strip_prefix("authz-resource/v1/s3/") {
                    return ("s3".to_owned(), bucket.to_owned());
                }
                if key == "authz-resource/v1/epoch" {
                    return ("meta".to_owned(), "epoch".to_owned());
                }
                ("other".to_owned(), key.to_owned())
            }
            Self::Sessions => {
                if let Some(rest) = key.strip_prefix("auth/v1/") {
                    if let Some((seg, tail)) = rest.split_once('/') {
                        return (seg.to_owned(), tail.to_owned());
                    }
                    return ("meta".to_owned(), format!("v1/{rest}"));
                }
                if let Some(leaf) = key.strip_prefix("auth/")
                    && !leaf.contains('/')
                {
                    return ("meta".to_owned(), leaf.to_owned());
                }
                ("other".to_owned(), key.to_owned())
            }
        }
    }

    fn split_prefix(self, prefix: &str) -> (Option<String>, String) {
        match self {
            Self::Policies => {
                if prefix == "authz/v1/ns/" {
                    return (Some("namespaces".to_owned()), String::new());
                }
                if let Some(tail) = prefix.strip_prefix("authz/v1/ns/")
                    && let Some((ns, sub_prefix)) = tail.split_once('/')
                {
                    return (Some(format!("ns:{ns}")), sub_prefix.to_owned());
                }
                if prefix.starts_with("auth/") {
                    return (Some("other".to_owned()), prefix.to_owned());
                }
                (None, prefix.to_owned())
            }
            Self::ResourcePolicies => {
                if let Some(rest) = prefix.strip_prefix("authz-resource/v1/s3/") {
                    return (Some("s3".to_owned()), rest.to_owned());
                }
                (None, prefix.to_owned())
            }
            Self::Sessions => {
                if let Some(rest) = prefix.strip_prefix("auth/v1/")
                    && let Some((seg, tail_prefix)) = rest.split_once('/')
                {
                    return (Some(seg.to_owned()), tail_prefix.to_owned());
                }
                (None, prefix.to_owned())
            }
        }
    }
}

/// Platform-table KV + CAS + TTL + `by_epoch` GSI wrapper for `crates/auth`.
#[derive(Clone)]
pub(crate) struct AuthTable {
    client: PlatformTableClient,
    kind: AuthTableKind,
    spec: EnsurePlatformTableSpec,
    #[cfg(test)]
    inline_calls: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

impl AuthTable {
    pub(crate) fn new(client: PlatformTableClient, kind: AuthTableKind) -> Self {
        Self {
            client,
            kind,
            spec: kind.spec(),
            #[cfg(test)]
            inline_calls: std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        }
    }

    #[cfg(test)]
    pub(crate) fn inline_calls(&self) -> usize {
        self.inline_calls.load(std::sync::atomic::Ordering::Acquire)
    }

    fn resolve_ro(&self) -> Result<Option<TableId>> {
        self.client.ensure_or_resolve(&self.spec)
    }

    fn ensure_rw(&self) -> Result<TableId> {
        self.client.ensure_table(&self.spec)
    }

    fn table_key(&self, key: &str) -> TableKey {
        let (pk, sk) = self.kind.split_key(key);
        TableKey {
            pk: KeyScalar::String(pk),
            sk: Some(KeyScalar::String(sk)),
        }
    }

    fn build_item(
        &self,
        key: &str,
        bytes: &[u8],
        ttl_secs: Option<u64>,
        epoch: Option<u64>,
    ) -> Item {
        let (pk, sk) = self.kind.split_key(key);
        let rev = ChunkId::from_bytes(bytes).0.to_vec();
        let mut item = BTreeMap::from([
            ("pk".to_owned(), AttributeValue::S(pk)),
            ("sk".to_owned(), AttributeValue::S(sk)),
            ("key_bucket".to_owned(), AttributeValue::S("all".to_owned())),
            ("full_key".to_owned(), AttributeValue::S(key.to_owned())),
            ("val".to_owned(), AttributeValue::B(bytes.to_vec())),
            ("rev".to_owned(), AttributeValue::B(rev)),
        ]);
        if let Some(ttl) = ttl_secs.or_else(|| infer_ttl_secs(self.kind, key, bytes)) {
            item.insert("ttl_secs".to_owned(), AttributeValue::N(ttl.to_string()));
        }
        if let Some(ep) = epoch {
            item.insert(
                "epoch_bucket".to_owned(),
                AttributeValue::S("all".to_owned()),
            );
            item.insert("epoch".to_owned(), AttributeValue::N(ep.to_string()));
        }
        item
    }

    fn build_condition(&self, cond: &RecordCondition) -> Option<ConditionExpr> {
        match cond {
            RecordCondition::Missing => Some(ConditionExpr {
                expression: "attribute_not_exists(pk)".to_owned(),
                expr_attr_names: BTreeMap::new(),
                expr_attr_values: BTreeMap::new(),
            }),
            RecordCondition::Revision(rev) => Some(ConditionExpr {
                expression: "rev = :rev".to_owned(),
                expr_attr_names: BTreeMap::new(),
                expr_attr_values: BTreeMap::from([(
                    ":rev".to_owned(),
                    AttributeValue::B(rev.0.to_vec()),
                )]),
            }),
        }
    }

    pub(crate) fn load(&self, key: &str) -> Result<Option<Vec<u8>>> {
        let Some(table_id) = self.resolve_ro()? else {
            return Ok(None);
        };
        let resp = self.client.tables().get_item(&GetItemReq {
            table_id,
            key: self.table_key(key),
            consistent_read: true,
            projection_expr: Some("val".to_owned()),
            expr_attr_names: BTreeMap::new(),
        })?;
        resp.item.map(Self::take_value).transpose()
    }

    /// Fetch deduplicated keys via bounded, strongly consistent `BatchGet` chunks.
    ///
    /// Retries `unprocessed_keys` up to [`MAX_BATCH_GET_RETRIES`] times and fails closed if any
    /// remain unprocessed or if any returned item is missing `full_key` or binary `val`.
    pub(crate) fn load_batch(&self, keys: &[String]) -> Result<BTreeMap<String, Vec<u8>>> {
        if keys.is_empty() {
            return Ok(BTreeMap::new());
        }
        let Some(table_id) = self.resolve_ro()? else {
            return Ok(BTreeMap::new());
        };

        let mut seen = BTreeSet::new();
        let mut unique_keys = Vec::with_capacity(keys.len());
        for key in keys {
            if seen.insert(key.as_str()) {
                unique_keys.push(self.table_key(key));
            }
        }

        let mut out = BTreeMap::new();
        for chunk in unique_keys.chunks(MAX_BATCH_GET_ITEMS) {
            let mut pending = chunk.to_vec();
            for _attempt in 0..=MAX_BATCH_GET_RETRIES {
                let resp = self.client.tables().batch_get(&BatchGetReq {
                    page_bytes: None,
                    tables: vec![BatchGetTableKeys {
                        table_id,
                        keys: pending,
                        consistent_read: true,
                        projection_expr: Some("full_key, val".to_owned()),
                        expr_attr_names: BTreeMap::new(),
                    }],
                })?;
                let mut next_pending = Vec::new();
                for table in resp.tables {
                    if table.table_id != table_id {
                        return Err(Error::Corruption(
                            "auth table batch_get returned unexpected table_id".into(),
                        ));
                    }
                    for item in table.items {
                        let (full_key, val) = Self::take_key_and_value(item)?;
                        out.insert(full_key, val);
                    }
                    next_pending.extend(table.unprocessed_keys);
                }
                if next_pending.is_empty() {
                    pending = Vec::new();
                    break;
                }
                pending = next_pending;
            }
            if !pending.is_empty() {
                return Err(Error::backend_message(
                    "auth table batch_get left unprocessed keys",
                ));
            }
        }
        Ok(out)
    }

    fn take_key_and_value(mut item: Item) -> Result<(String, Vec<u8>)> {
        let key = match item.remove("full_key") {
            Some(AttributeValue::S(key)) => key,
            _ => {
                return Err(Error::Corruption(
                    "auth table item missing string 'full_key'".into(),
                ));
            }
        };
        let val = Self::take_value(item)?;
        Ok((key, val))
    }

    fn take_value(mut item: Item) -> Result<Vec<u8>> {
        match item.remove("val") {
            Some(AttributeValue::B(bytes)) => Ok(bytes),
            _ => Err(Error::Corruption(
                "auth table item missing binary 'val'".into(),
            )),
        }
    }

    #[cfg(test)]
    pub(crate) fn save(&self, key: &str, bytes: &[u8]) -> Result<()> {
        let table_id = self.ensure_rw()?;
        let item = self.build_item(key, bytes, None, None);
        self.client.tables().put_item(&PutItemReq {
            table_id,
            item,
            condition: None,
            return_values: ReturnValues::None,
        })?;
        Ok(())
    }

    pub(crate) fn read_inline(&self, visit: &mut RecordVisitor<'_>) -> Result<()> {
        #[cfg(test)]
        self.inline_calls
            .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        visit(&|key| self.load(key))
    }

    pub(crate) fn apply(&self, changes: &[AuthRecordMutation]) -> Result<()> {
        self.apply_with_counters(&[], changes)
    }

    pub(crate) fn list(
        &self,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<AuthKeyPage> {
        let (keys, next_cursor) =
            self.query_page(prefix, after, limit, "full_key", |key, _, _| Ok(Some(key)))?;
        Ok(AuthKeyPage { keys, next_cursor })
    }

    pub(crate) fn list_records<T>(
        &self,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
        decode: impl Fn(&[u8]) -> Result<T>,
    ) -> Result<(Vec<T>, Option<String>)> {
        self.query_page(
            prefix,
            after,
            limit,
            "full_key, val",
            |key, item, primary| {
                if primary {
                    decode(&Self::take_value(item)?).map(Some)
                } else {
                    self.load(&key)?.as_deref().map(&decode).transpose()
                }
            },
        )
    }

    fn query_page<T>(
        &self,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
        primary_projection: &str,
        map: impl Fn(String, Item, bool) -> Result<Option<T>>,
    ) -> Result<(Vec<T>, Option<String>)> {
        if limit == 0 {
            return Ok((Vec::new(), None));
        }
        let Some(table_id) = self.resolve_ro()? else {
            return Ok((Vec::new(), None));
        };
        let (pk_opt, sk_prefix) = self.kind.split_prefix(prefix);
        let primary = pk_opt.is_some();
        let (index_name, partition_attr, partition_value, sort_attr, exclusive_start_key) =
            if let Some(pk) = pk_opt {
                (None, "pk", pk, "sk", after.map(|key| self.table_key(key)))
            } else {
                let start = after.map(|key| TableKey {
                    pk: KeyScalar::String("all".to_owned()),
                    sk: Some(KeyScalar::String(key.to_owned())),
                });
                (
                    Some("by_key".to_owned()),
                    "key_bucket",
                    "all".to_owned(),
                    "full_key",
                    start,
                )
            };
        let mut expression = format!("{partition_attr} = :pk");
        let mut expr_attr_values =
            BTreeMap::from([(":pk".to_owned(), AttributeValue::S(partition_value))]);
        if !sk_prefix.is_empty() {
            expression.push_str(&format!(" AND begins_with({sort_attr}, :sk)"));
            expr_attr_values.insert(":sk".to_owned(), AttributeValue::S(sk_prefix));
        }
        let projection = if primary {
            primary_projection
        } else {
            "full_key"
        };
        let resp = self.client.tables().query(&QueryReq {
            table_id,
            index_name,
            key_condition: KeyCondition {
                expression,
                expr_attr_names: BTreeMap::new(),
                expr_attr_values,
            },
            filter: None,
            projection_expr: Some(projection.to_owned()),
            expr_attr_names: BTreeMap::new(),
            consistent_read: primary,
            scan_index_forward: true,
            limit: limit.min(MAX_QUERY_LIMIT),
            exclusive_start_key,
        })?;
        let mut records = Vec::with_capacity(resp.items.len());
        let mut next_cursor = None;
        let mut rows = resp
            .items
            .into_iter()
            .filter_map(|mut item| match item.remove("full_key") {
                Some(AttributeValue::S(key)) => Some((key, item)),
                _ => None,
            })
            .peekable();
        while let Some((key, item)) = rows.next() {
            if resp.last_evaluated_key.is_some() && rows.peek().is_none() {
                next_cursor = Some(key.clone());
            }
            if let Some(value) = map(key, item, primary)? {
                records.push(value);
            }
        }
        Ok((records, next_cursor))
    }

    /// Incremental sync via GSI `by_epoch` (`epoch_bucket = "all" AND epoch > after_epoch`).
    pub(crate) fn list_since_epoch(
        &self,
        after_epoch: u64,
        limit: usize,
    ) -> Result<Vec<EpochRecord>> {
        let Some(table_id) = self.resolve_ro()? else {
            return Ok(Vec::new());
        };
        let resp = self.client.tables().query(&QueryReq {
            table_id,
            index_name: Some("by_epoch".to_owned()),
            key_condition: KeyCondition {
                expression: "epoch_bucket = :b AND epoch > :ep".to_owned(),
                expr_attr_names: BTreeMap::new(),
                expr_attr_values: BTreeMap::from([
                    (":b".to_owned(), AttributeValue::S("all".to_owned())),
                    (":ep".to_owned(), AttributeValue::N(after_epoch.to_string())),
                ]),
            },
            // Preserve binary-payload eligibility before projecting metadata. Query's
            // limit counts evaluated rows, including those rejected by this filter.
            filter: Some(FilterExpr {
                expression: "attribute_type(val, :binary_type)".to_owned(),
                expr_attr_names: BTreeMap::new(),
                expr_attr_values: BTreeMap::from([(
                    ":binary_type".to_owned(),
                    AttributeValue::S("B".to_owned()),
                )]),
            }),
            projection_expr: Some("full_key, epoch".to_owned()),
            expr_attr_names: BTreeMap::new(),
            consistent_read: false,
            scan_index_forward: true,
            limit: limit.clamp(1, MAX_QUERY_LIMIT),
            exclusive_start_key: None,
        })?;
        let mut out = Vec::with_capacity(resp.items.len());
        for mut item in resp.items {
            if let Some(AttributeValue::N(ep)) = item.get("epoch")
                && let Ok(epoch) = ep.parse::<u64>()
                && let Some(AttributeValue::S(key)) = item.remove("full_key")
            {
                out.push(EpochRecord { key, epoch });
            }
        }
        Ok(out)
    }
}

fn infer_ttl_secs(kind: AuthTableKind, key: &str, bytes: &[u8]) -> Option<u64> {
    if !matches!(kind, AuthTableKind::Sessions) {
        return None;
    }
    if !(key.starts_with("auth/v1/session/")
        || key.starts_with("auth/v1/flow/")
        || key.starts_with("auth/v1/credential/"))
    {
        return None;
    }
    let val: serde_json::Value = serde_json::from_slice(bytes).ok()?;
    val.get("expires")
        .or_else(|| val.get("expires_at"))
        .and_then(|v| v.as_u64())
}

#[cfg(test)]
mod tests;
