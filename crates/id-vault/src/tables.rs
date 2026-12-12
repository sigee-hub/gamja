//! Declarative `_gamja.{idp,vault}.*` platform-managed table schemas and `TablePort` helpers.
//!
//! Zero `StateStore` dependencies and zero `if standalone / else cluster` storage dual-branching:
//! both standalone `TableEngine` and cluster `PooledTableClient::for_platform` implement
//! `contracts::table::{TablePort, PlatformTableEnsurePort, PartitionDirectoryPort}`.

use crate::crypto::{KeyHierarchy, open_aead, seal_aead};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use contracts::table::{
    AttributeValue, ConditionExpr, DeleteItemReq, EnsurePlatformTablesRequest, GetItemReq, Item,
    KeyCondition, KeyScalar, MAX_PLATFORM_ITEM_BYTES, MAX_QUERY_LIMIT, MAX_SORT_KEY_BYTES,
    PartitionDirectoryPort, PlatformTableEnsurePort, PutItemReq, QueryReq, ReturnValues, TableId,
    TableKey, TableName, TablePort,
    platform_specs::{
        IDP_DIRECTORY_TABLE, IDP_OIDC_TABLE, IDP_TOKENS_TABLE, VAULT_KMS_AUDIT_TABLE,
        VAULT_SECRETS_TABLE, idp_directory_spec, idp_oidc_spec, idp_tokens_spec,
        vault_kms_audit_spec, vault_secrets_spec,
    },
};
use model::{Error, Result};
use serde::{Serialize, de::DeserializeOwned};
use serde_json::Value;
use std::{collections::BTreeMap, sync::Arc};

pub const TTL_ATTR: &str = "expires_at_sec";
/// Canonical internal system tenant identifier for IdP/PKI/SSH/JWKS/mail envelope DEKs.
pub(crate) const SYSTEM_TENANT: &str = "__system__";

/// Resolved `TableId` handles for all 5 `gamja-id` platform-managed tables.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VaultTables {
    pub idp_directory: TableId,
    pub idp_oidc: TableId,
    pub idp_tokens: TableId,
    pub vault_secrets: TableId,
    pub vault_kms_audit: TableId,
}

/// Canonical declarative [`EnsurePlatformTablesRequest`] for all 5 `gamja-id` tables.
pub fn platform_table_specs() -> EnsurePlatformTablesRequest {
    EnsurePlatformTablesRequest {
        tables: vec![
            idp_directory_spec(),
            idp_oidc_spec(),
            idp_tokens_spec(),
            vault_secrets_spec(),
            vault_kms_audit_spec(),
        ],
    }
}

/// Idempotently ensure the 5 `_gamja.{idp,vault}.*` tables and verify partition readiness.
pub fn ensure_vault_tables(
    ensure: &dyn PlatformTableEnsurePort,
    dir: &dyn PartitionDirectoryPort,
) -> Result<VaultTables> {
    let req = platform_table_specs();
    let reply = ensure.ensure_platform_tables(&req)?;
    let mut idp_directory = None;
    let mut idp_oidc = None;
    let mut idp_tokens = None;
    let mut vault_secrets = None;
    let mut vault_kms_audit = None;

    for ensured in reply.tables {
        let tn = TableName::parse(&ensured.name)?;
        let schema = dir.get_table_schema_by_name(&tn)?;
        let _ = dir.get_directory(schema.id)?;
        match ensured.name.as_str() {
            IDP_DIRECTORY_TABLE => idp_directory = Some(schema.id),
            IDP_OIDC_TABLE => idp_oidc = Some(schema.id),
            IDP_TOKENS_TABLE => idp_tokens = Some(schema.id),
            VAULT_SECRETS_TABLE => vault_secrets = Some(schema.id),
            VAULT_KMS_AUDIT_TABLE => vault_kms_audit = Some(schema.id),
            _ => {}
        }
    }
    Ok(VaultTables {
        idp_directory: idp_directory
            .ok_or_else(|| Error::backend_message("missing _gamja.idp.directory"))?,
        idp_oidc: idp_oidc.ok_or_else(|| Error::backend_message("missing _gamja.idp.oidc"))?,
        idp_tokens: idp_tokens
            .ok_or_else(|| Error::backend_message("missing _gamja.idp.tokens"))?,
        vault_secrets: vault_secrets
            .ok_or_else(|| Error::backend_message("missing _gamja.vault.secrets"))?,
        vault_kms_audit: vault_kms_audit
            .ok_or_else(|| Error::backend_message("missing _gamja.vault.kms_audit"))?,
    })
}

/// Thin typed CRUD/query helper wrapping an `Arc<dyn TablePort>` and [`VaultTables`].
#[derive(Clone)]
pub struct VaultStore {
    pub table: Arc<dyn TablePort>,
    pub ids: VaultTables,
}

impl VaultStore {
    pub fn new(table: Arc<dyn TablePort>, ids: VaultTables) -> Self {
        Self { table, ids }
    }

    pub fn put_json<T: Serialize>(
        &self,
        table_id: TableId,
        pk: &str,
        sk: &str,
        value: &T,
        extra: impl FnOnce(&mut Item),
    ) -> Result<()> {
        self.put_json_with_condition(table_id, pk, sk, value, None, extra)
    }

    pub fn put_json_if_absent<T: Serialize>(
        &self,
        table_id: TableId,
        pk: &str,
        sk: &str,
        value: &T,
        extra: impl FnOnce(&mut Item),
    ) -> Result<()> {
        let condition = ConditionExpr {
            expression: "attribute_not_exists(pk)".to_owned(),
            expr_attr_names: BTreeMap::new(),
            expr_attr_values: BTreeMap::new(),
        };
        self.put_json_with_condition(table_id, pk, sk, value, Some(condition), extra)
    }

    pub fn put_json_if<T: Serialize>(
        &self,
        table_id: TableId,
        pk: &str,
        sk: &str,
        value: &T,
        condition: ConditionExpr,
        extra: impl FnOnce(&mut Item),
    ) -> Result<()> {
        self.put_json_with_condition(table_id, pk, sk, value, Some(condition), extra)
    }

    fn put_json_with_condition<T: Serialize>(
        &self,
        table_id: TableId,
        pk: &str,
        sk: &str,
        value: &T,
        condition: Option<ConditionExpr>,
        extra: impl FnOnce(&mut Item),
    ) -> Result<()> {
        let req = PutItemReq {
            table_id,
            item: encode_json_item(pk, sk, value, extra)?,
            condition,
            return_values: ReturnValues::None,
        };
        req.validate_with_limit(MAX_PLATFORM_ITEM_BYTES)?;
        self.table.put_item(&req)?;
        Ok(())
    }

    pub fn delete_item_if_returning_old<T: DeserializeOwned>(
        &self,
        table_id: TableId,
        pk: &str,
        sk: &str,
        condition: ConditionExpr,
    ) -> Result<Option<T>> {
        let resp = self.table.delete_item(&DeleteItemReq {
            table_id,
            key: TableKey {
                pk: KeyScalar::String(pk.to_owned()),
                sk: Some(KeyScalar::String(sk.to_owned())),
            },
            condition: Some(condition),
            return_values: ReturnValues::AllOld,
        })?;
        resp.attributes.as_ref().map(decode_payload).transpose()
    }

    pub fn get_item(&self, table_id: TableId, pk: &str, sk: &str) -> Result<Option<Item>> {
        let resp = self.table.get_item(&GetItemReq {
            table_id,
            key: TableKey {
                pk: KeyScalar::String(pk.to_owned()),
                sk: Some(KeyScalar::String(sk.to_owned())),
            },
            consistent_read: true,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
        })?;
        Ok(resp.item)
    }

    pub fn get_json<T: DeserializeOwned>(
        &self,
        table_id: TableId,
        pk: &str,
        sk: &str,
    ) -> Result<Option<T>> {
        let Some(item) = self.get_item(table_id, pk, sk)? else {
            return Ok(None);
        };
        decode_payload(&item).map(Some)
    }

    pub fn get_json_with_raw<T: DeserializeOwned>(
        &self,
        table_id: TableId,
        pk: &str,
        sk: &str,
    ) -> Result<Option<(T, String)>> {
        self.get_item(table_id, pk, sk)?
            .map(decode_payload_with_raw)
            .transpose()
    }

    pub fn delete_item(&self, table_id: TableId, pk: &str, sk: &str) -> Result<()> {
        self.table.delete_item(&DeleteItemReq {
            table_id,
            key: TableKey {
                pk: KeyScalar::String(pk.to_owned()),
                sk: Some(KeyScalar::String(sk.to_owned())),
            },
            condition: None,
            return_values: ReturnValues::None,
        })?;
        Ok(())
    }

    pub fn query_pk(
        &self,
        table_id: TableId,
        pk: &str,
        sk_prefix: Option<&str>,
        forward: bool,
        limit: usize,
    ) -> Result<Vec<Item>> {
        let req = Self::pk_query(table_id, pk, sk_prefix, forward, limit);
        Ok(self.table.query(&req)?.items)
    }

    fn pk_query(
        table_id: TableId,
        pk: &str,
        sk_prefix: Option<&str>,
        forward: bool,
        limit: usize,
    ) -> QueryReq {
        let mut expr_attr_values = BTreeMap::new();
        expr_attr_values.insert(":pk".to_owned(), AttributeValue::S(pk.to_owned()));
        let expression = if let Some(prefix) = sk_prefix {
            expr_attr_values.insert(":skp".to_owned(), AttributeValue::S(prefix.to_owned()));
            "pk = :pk AND begins_with(sk, :skp)".to_owned()
        } else {
            "pk = :pk".to_owned()
        };
        QueryReq {
            table_id,
            index_name: None,
            key_condition: KeyCondition {
                expression,
                expr_attr_names: BTreeMap::new(),
                expr_attr_values,
            },
            filter: None,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
            consistent_read: true,
            scan_index_forward: forward,
            limit: limit.clamp(1, MAX_QUERY_LIMIT),
            exclusive_start_key: None,
        }
    }

    /// Visit a forward range one consistent page at a time. The initial bound
    /// need not exist. Only a storage continuation advances subsequent pages.
    pub(crate) fn visit_pk_after(
        &self,
        table_id: TableId,
        pk: &str,
        after: Option<&str>,
        remaining: Option<usize>,
        visit: impl FnMut(&Item) -> Result<()>,
    ) -> Result<()> {
        let mut req = Self::pk_query(table_id, pk, None, true, MAX_QUERY_LIMIT);
        if let Some(sk) = after {
            req.key_condition.expression.push_str(" AND sk > :after");
            req.key_condition
                .expr_attr_values
                .insert(":after".into(), AttributeValue::S(sk.into()));
        }
        self.visit_pages(req, pk, after, remaining, visit)
    }

    pub(crate) fn visit_pk_prefix(
        &self,
        table_id: TableId,
        pk: &str,
        prefix: &str,
        visit: impl FnMut(&Item) -> Result<()>,
    ) -> Result<()> {
        let req = Self::pk_query(table_id, pk, Some(prefix), true, MAX_QUERY_LIMIT);
        self.visit_pages(req, pk, None, None, visit)
    }

    fn visit_pages(
        &self,
        mut req: QueryReq,
        pk: &str,
        after: Option<&str>,
        mut remaining: Option<usize>,
        mut visit: impl FnMut(&Item) -> Result<()>,
    ) -> Result<()> {
        while remaining != Some(0) {
            req.limit = remaining.unwrap_or(MAX_QUERY_LIMIT).min(MAX_QUERY_LIMIT);
            let page = self.table.query(&req)?;
            if page.items.len() > req.limit {
                return Err(Error::corruption("oversized vault query page"));
            }
            for item in &page.items {
                visit(item)?;
            }
            remaining = remaining.map(|n| n - page.items.len());
            let Some(next) = page.last_evaluated_key else {
                break;
            };
            let Some(KeyScalar::String(sk)) = &next.sk else {
                return Err(Error::corruption("invalid vault query continuation"));
            };
            if !matches!(&next.pk, KeyScalar::String(value) if value == pk) {
                return Err(Error::corruption(
                    "vault query continuation changed partition",
                ));
            }
            let previous = match &req.exclusive_start_key {
                Some(TableKey {
                    sk: Some(KeyScalar::String(old)),
                    ..
                }) => Some(old.as_str()),
                _ => after,
            };
            if previous.is_some_and(|old| old >= sk.as_str()) {
                return Err(Error::corruption(
                    "vault query continuation did not advance",
                ));
            }
            req.exclusive_start_key = Some(next);
        }
        Ok(())
    }

    pub fn query_gsi(
        &self,
        table_id: TableId,
        index_name: &str,
        pk_attr: &str,
        pk_val: &str,
        limit: usize,
    ) -> Result<Vec<Item>> {
        let resp = self.table.query(&QueryReq {
            table_id,
            index_name: Some(index_name.to_owned()),
            key_condition: KeyCondition {
                expression: "#gpk = :v".to_owned(),
                expr_attr_names: BTreeMap::from([("#gpk".to_owned(), pk_attr.to_owned())]),
                expr_attr_values: BTreeMap::from([(
                    ":v".to_owned(),
                    AttributeValue::S(pk_val.to_owned()),
                )]),
            },
            filter: None,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
            consistent_read: false,
            scan_index_forward: true,
            limit: limit.clamp(1, 1024),
            exclusive_start_key: None,
        })?;
        Ok(resp.items)
    }

    pub(crate) fn tenant_group(&self, gsi_pk: &str, sk_prefix: Option<&str>) -> QueryReq {
        let mut names = BTreeMap::from([("#gpk".to_owned(), "gsi_tenant_group_pk".to_owned())]);
        let mut values = BTreeMap::from([(":v".to_owned(), AttributeValue::S(gsi_pk.to_owned()))]);
        let expression = if let Some(prefix) = sk_prefix {
            names.insert("#gsk".to_owned(), "gsi_tenant_group_sk".to_owned());
            values.insert(":p".to_owned(), AttributeValue::S(prefix.to_owned()));
            "#gpk = :v AND begins_with(#gsk, :p)".to_owned()
        } else {
            "#gpk = :v".to_owned()
        };
        QueryReq {
            table_id: self.ids.vault_secrets,
            index_name: Some("gsi_tenant_group".to_owned()),
            key_condition: KeyCondition {
                expression,
                expr_attr_names: names,
                expr_attr_values: values,
            },
            filter: None,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
            consistent_read: false,
            scan_index_forward: true,
            limit: MAX_QUERY_LIMIT,
            exclusive_start_key: None,
        }
    }

    pub(crate) fn versions(&self, pk: &str, prefix: &str) -> QueryReq {
        Self::pk_query(
            self.ids.vault_secrets,
            pk,
            Some(prefix),
            true,
            MAX_QUERY_LIMIT,
        )
    }

    /// Never fetch more rows than can still fit. Even if every row is filtered
    /// out, stop at the scan or RPC budget and preserve the storage cursor.
    pub(crate) fn list_page<T>(
        &self,
        mut query: QueryReq,
        page: ListRequest<'_>,
        mut project: impl FnMut(Item) -> Result<Option<T>>,
    ) -> Result<(Vec<T>, Option<String>)> {
        let mut rows = Vec::new();
        let mut budget = MAX_QUERY_LIMIT;
        query.exclusive_start_key = page.start;
        const MAX_QUERIES: usize = 8;
        let mut remaining = MAX_QUERIES;
        loop {
            remaining -= 1;
            query.limit = (page.limit - rows.len()).min(budget);
            let resp = self.table.query(&query)?;
            if resp.scanned_count > query.limit || resp.items.len() > resp.scanned_count {
                return Err(Error::corruption("invalid vault list page size"));
            }
            budget -= resp.scanned_count;
            for item in resp.items {
                if let Some(row) = project(item)? {
                    rows.push(row);
                }
            }
            let Some(next) = resp.last_evaluated_key else {
                return Ok((rows, None));
            };
            let TableKey {
                pk: KeyScalar::String(pk),
                sk: Some(KeyScalar::String(sk)),
            } = &next
            else {
                return Err(Error::corruption("invalid vault list cursor"));
            };
            if pk != page.partition
                || sk.is_empty()
                || query.exclusive_start_key.as_ref().is_some_and(
                    |old| !matches!(&old.sk, Some(KeyScalar::String(previous)) if previous < sk),
                )
            {
                return Err(Error::corruption("invalid vault list progress"));
            }
            if rows.len() == page.limit || budget == 0 || remaining == 0 {
                // Only the sort key varies within this authorized partition.
                let sealed = seal_aead(
                    &*page.keys.tenant_dek(page.tenant)?,
                    &page.aad,
                    sk.as_bytes(),
                    1,
                )?;
                return Ok((rows, Some(URL_SAFE_NO_PAD.encode(sealed))));
            }
            query.exclusive_start_key = Some(next);
        }
    }
}

pub(crate) struct ListRequest<'a> {
    keys: &'a KeyHierarchy,
    tenant: &'a str,
    partition: &'a str,
    aad: Vec<u8>,
    limit: usize,
    start: Option<TableKey>,
}

impl<'a> ListRequest<'a> {
    pub(crate) fn new(
        keys: &'a KeyHierarchy,
        tenant: &'a str,
        action: &str,
        partition: &'a str,
        branch: Option<&str>,
        body: &Value,
        fields: (&str, &str, usize),
    ) -> Result<Self> {
        let (size, token, max) = fields;
        let limit = match body.get(size) {
            None => 100,
            Some(value) => value
                .as_u64()
                .filter(|n| (1..=max as u64).contains(n))
                .ok_or_else(|| Error::InvalidArgument(format!("invalid {size}").into()))?
                as usize,
        };
        // Bind the exact request scope, allowing only page size to change.
        let filters: BTreeMap<_, _> = body
            .as_object()
            .ok_or_else(|| Error::InvalidArgument("expected list parameters".into()))?
            .iter()
            .filter(|(k, _)| k.as_str() != size && k.as_str() != token)
            .collect();
        let aad =
            serde_json::to_vec(&("vault-list-v1", tenant, action, partition, branch, filters))
                .map_err(Error::backend)?;
        let invalid = || Error::InvalidArgument(format!("invalid {token}").into());
        let start = if let Some(value) = body.get(token) {
            // Bound allocation before base64 decoding, including envelope overhead.
            const MAX_TOKEN_BYTES: usize = 2 * MAX_SORT_KEY_BYTES;
            let encoded = value
                .as_str()
                .filter(|s| !s.is_empty() && s.len() <= MAX_TOKEN_BYTES)
                .ok_or_else(invalid)?;
            let sealed = URL_SAFE_NO_PAD.decode(encoded).map_err(|_| invalid())?;
            let raw =
                open_aead(&*keys.tenant_dek(tenant)?, &aad, &sealed).map_err(|_| invalid())?;
            let sk = std::str::from_utf8(&raw).map_err(|_| invalid())?;
            Some(TableKey {
                pk: KeyScalar::String(partition.to_owned()),
                sk: Some(KeyScalar::String(sk.to_owned())),
            })
        } else {
            None
        };
        Ok(Self {
            keys,
            tenant,
            partition,
            aad,
            limit,
            start,
        })
    }
}

/// Encode a `(pk, sk, payload)` platform table [`Item`] with optional extra attributes.
pub(crate) fn encode_json_item<T: Serialize>(
    pk: &str,
    sk: &str,
    value: &T,
    extra: impl FnOnce(&mut Item),
) -> Result<Item> {
    let json = serde_json::to_string(value).map_err(Error::backend)?;
    let mut item = BTreeMap::new();
    item.insert("pk".to_owned(), AttributeValue::S(pk.to_owned()));
    item.insert("sk".to_owned(), AttributeValue::S(sk.to_owned()));
    item.insert("payload".to_owned(), AttributeValue::S(json));
    extra(&mut item);
    Ok(item)
}

/// Extract and deserialize the JSON `payload` string attribute from a table [`Item`].
pub fn decode_payload<T: DeserializeOwned>(item: &Item) -> Result<T> {
    let Some(AttributeValue::S(raw)) = item.get("payload") else {
        return Err(Error::corruption("missing string payload in vault item"));
    };
    serde_json::from_str(raw).map_err(|_| Error::corruption("corrupt JSON payload in vault item"))
}

/// CAS conditions need the exact stored JSON, including whitespace and escapes.
fn decode_payload_with_raw<T: DeserializeOwned>(mut item: Item) -> Result<(T, String)> {
    let Some(AttributeValue::S(raw)) = item.remove("payload") else {
        return Err(Error::corruption("missing JSON payload attribute"));
    };
    let decoded = serde_json::from_str(&raw)
        .map_err(|e| Error::corruption(format!("corrupt JSON payload: {e}")))?;
    Ok((decoded, raw))
}

/// Set `expires_at_sec` TTL attribute on an [`Item`] when `expires_at_sec` is `Some`.
pub fn set_ttl(item: &mut Item, expires_at_sec: Option<u64>) {
    if let Some(exp) = expires_at_sec {
        item.insert(TTL_ATTR.to_owned(), AttributeValue::N(exp.to_string()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use contracts::{table::MAX_ITEM_BYTES, test_support::MemTable};

    #[test]
    fn raw_payload_preserves_exact_bytes_and_allocation() -> Result<()> {
        let expected = r#"  { "z" : "\u0061", "a": "한글" }  "#;
        let payload = expected.to_owned();
        let original = payload.as_ptr();
        let item = Item::from([
            ("payload".into(), AttributeValue::S(payload)),
            ("used".into(), AttributeValue::Bool(false)),
        ]);

        let (decoded, raw) = decode_payload_with_raw::<BTreeMap<String, String>>(item)?;
        assert_eq!(decoded["z"], "a");
        assert_eq!(decoded["a"], "한글");
        assert_eq!(raw.as_bytes(), expected.as_bytes());
        assert_eq!(raw.as_ptr(), original);
        Ok(())
    }

    #[test]
    fn raw_payload_rejects_missing_wrong_type_and_invalid_json() {
        for item in [
            Item::new(),
            Item::from([("payload".into(), AttributeValue::Bool(false))]),
            Item::from([("payload".into(), AttributeValue::S("{".into()))]),
        ] {
            assert!(matches!(
                decode_payload_with_raw::<serde_json::Value>(item),
                Err(Error::Corruption(_))
            ));
        }
    }

    fn token_store() -> Result<VaultStore> {
        let table = Arc::new(MemTable::new());
        let ids = VaultTables {
            idp_directory: TableId(1),
            idp_oidc: TableId(2),
            idp_tokens: TableId(3),
            vault_secrets: TableId(4),
            vault_kms_audit: TableId(5),
        };
        table.create_table(&idp_tokens_spec().to_table_schema(ids.idp_tokens, 1)?)?;
        Ok(VaultStore::new(table, ids))
    }

    #[test]
    fn json_puts_preserve_conditions_and_extra_attributes() -> Result<()> {
        let store = token_store()?;
        let id = store.ids.idp_tokens;
        store.put_json_if_absent(id, "p", "s", &1, |_| {})?;
        assert!(matches!(
            store.put_json_if_absent(id, "p", "s", &2, |_| {}),
            Err(Error::Conflict(_))
        ));
        assert_eq!(store.get_json::<u32>(id, "p", "s")?, Some(1));

        store.put_json(id, "p", "s", &2, |item| set_ttl(item, Some(42)))?;
        let condition = ConditionExpr {
            expression: "#ttl = :expected".into(),
            expr_attr_names: BTreeMap::from([("#ttl".into(), TTL_ATTR.into())]),
            expr_attr_values: BTreeMap::from([(
                ":expected".into(),
                AttributeValue::N("42".into()),
            )]),
        };
        store.put_json_if(id, "p", "s", &3, condition.clone(), |item| {
            set_ttl(item, Some(43))
        })?;
        assert!(matches!(
            store.put_json_if(id, "p", "s", &4, condition, |_| {}),
            Err(Error::Conflict(_))
        ));
        let item = store.get_item(id, "p", "s")?.unwrap();
        assert_eq!(decode_payload::<u32>(&item)?, 3);
        assert_eq!(item[TTL_ATTR], AttributeValue::N("43".into()));
        Ok(())
    }

    #[test]
    fn json_put_validates_complete_platform_item_before_submission() -> Result<()> {
        let store = token_store()?;
        let id = store.ids.idp_tokens;
        store.put_json(id, "p", "s", &1, |item| {
            item.insert("blob".into(), AttributeValue::B(vec![0; MAX_ITEM_BYTES]));
        })?;
        assert_eq!(store.get_json::<u32>(id, "p", "s")?, Some(1));

        // An unregistered table would return NotFound if the request reached the port.
        let missing = store.ids.vault_secrets;
        assert!(matches!(
            store.put_json(missing, "p", "s", &1, |_| {}),
            Err(Error::NotFound)
        ));
        assert!(matches!(
            store.put_json_if_absent(missing, "p", "s", &1, |item| {
                item.insert(
                    "blob".into(),
                    AttributeValue::B(vec![0; MAX_PLATFORM_ITEM_BYTES]),
                );
            }),
            Err(Error::InvalidArgument(_))
        ));
        Ok(())
    }
}
