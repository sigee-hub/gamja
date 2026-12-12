use std::collections::BTreeMap;

use contracts::table::{
    AttributeValue, BatchGetReq, BatchGetTableKeys, ConditionExpr, DeleteItemReq, GetItemReq, Item,
    KeyCondition, KeyScalar, MAX_QUERY_LIMIT, PlatformTableClient, QueryReq, ReturnValues, TableId,
    TableKey, TransactWriteAction, TransactWriteReq,
    platform_specs::{s3_multipart_spec, s3_parts_spec, s3_uploads_spec},
};
use model::ChunkId;
use s3s::S3Result;
use serde::{Serialize, de::DeserializeOwned};

use super::*;

pub(crate) const QUOTA_STRIPES: usize = 64;
pub(crate) const QUOTA_SK: &str = "counters";
pub(crate) const MP_PK_INTENT: &str = "intent";
pub(crate) const MP_PK_CHARGE: &str = "charge";
pub(crate) const MP_PK_GC: &str = "gc";
pub(crate) const MP_PK_WEB: &str = "web";
pub(crate) const MP_PK_TTL: &str = "ttl";
const MAX_RECORD_BYTES: usize = 60 * 1024;

#[inline]
pub(crate) fn quota_stripe_pk(stripe: usize) -> String {
    debug_assert!(stripe < QUOTA_STRIPES);
    format!("quota#{stripe:02}")
}

#[derive(Clone)]
pub(crate) struct S3Tables {
    pub(crate) client: PlatformTableClient,
    pub(crate) multipart: TableId,
    pub(crate) uploads: TableId,
    pub(crate) parts: TableId,
}

impl S3Tables {
    pub(crate) fn ensure(client: &PlatformTableClient) -> model::Result<Self> {
        let ids =
            client.ensure_tables(&[s3_multipart_spec(), s3_uploads_spec(), s3_parts_spec()])?;
        if ids.len() != 3 {
            return Err(model::Error::backend_message(
                "incomplete S3 platform tables bootstrap",
            ));
        }
        Ok(Self {
            client: client.clone(),
            multipart: ids[0],
            uploads: ids[1],
            parts: ids[2],
        })
    }
}

pub(crate) fn initialize(persistent: &crate::PersistentState) -> model::Result<(S3Tables, u64)> {
    let tables = S3Tables::ensure(&persistent.tables)?;
    let (_, bytes) = read_quota(&tables)?;
    Ok((tables, bytes))
}

fn parse_stripe_index(pk: &str) -> Option<usize> {
    let raw = pk.strip_prefix("quota#")?;
    let idx = raw.parse::<usize>().ok()?;
    (idx < QUOTA_STRIPES).then_some(idx)
}

fn read_u64_attr(item: &Item, attr: &str) -> model::Result<u64> {
    match item.get(attr) {
        None => Ok(0),
        Some(AttributeValue::N(raw)) => raw
            .parse::<u64>()
            .map_err(|_| model::Error::Corruption(format!("invalid S3 quota {attr}").into())),
        Some(_) => Err(model::Error::Corruption(
            format!("corrupt S3 quota {attr}").into(),
        )),
    }
}

pub(super) fn read_quota_stripes(tables: &S3Tables) -> model::Result<[(u64, u64); QUOTA_STRIPES]> {
    let keys: Vec<TableKey> = (0..QUOTA_STRIPES)
        .map(|s| multipart_key(&quota_stripe_pk(s), QUOTA_SK))
        .collect();
    let resp = tables.client.tables().batch_get(&BatchGetReq {
        page_bytes: None,
        tables: vec![BatchGetTableKeys {
            table_id: tables.multipart,
            keys,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
            consistent_read: true,
        }],
    })?;
    let mut stripes = [(0u64, 0u64); QUOTA_STRIPES];
    for entry in resp.tables {
        for item in entry.items {
            let Some(AttributeValue::S(pk)) = item.get("pk") else {
                continue;
            };
            let Some(idx) = parse_stripe_index(pk) else {
                continue;
            };
            stripes[idx] = (
                read_u64_attr(&item, "slots")?,
                read_u64_attr(&item, "bytes")?,
            );
        }
    }
    Ok(stripes)
}

pub(super) fn read_quota(tables: &S3Tables) -> model::Result<(u64, u64)> {
    let stripes = read_quota_stripes(tables)?;
    let mut slots = 0u64;
    let mut bytes = 0u64;
    for (s, b) in stripes {
        slots = slots.saturating_add(s);
        bytes = bytes.saturating_add(b);
    }
    Ok((slots, bytes))
}

pub(super) fn encode(value: &impl Serialize) -> S3Result<Vec<u8>> {
    let bytes = serde_json::to_vec(value).map_err(crate::server::internal)?;
    if bytes.len() > 48 * 1024 {
        return Err(s3s::s3_error!(
            InvalidRequest,
            "Native multipart record exceeds bound"
        ));
    }
    Ok(bytes)
}

pub(super) fn multipart_key(pk: &str, sk: &str) -> TableKey {
    TableKey {
        pk: KeyScalar::String(pk.to_owned()),
        sk: Some(KeyScalar::String(sk.to_owned())),
    }
}

pub(super) fn upload_table_key(id: &str) -> TableKey {
    TableKey {
        pk: KeyScalar::String(id.to_owned()),
        sk: None,
    }
}

pub(super) fn part_table_key(id: &str, number: i32) -> TableKey {
    TableKey {
        pk: KeyScalar::String(id.to_owned()),
        sk: Some(KeyScalar::Number(number.to_string())),
    }
}

pub(super) fn intent_sk(upload_id: &str, intent_id: &str) -> String {
    format!("{upload_id}/{intent_id}")
}

pub(super) fn rev_cond(rev: ChunkId) -> ConditionExpr {
    ConditionExpr {
        expression: "rev = :rev".to_owned(),
        expr_attr_names: BTreeMap::new(),
        expr_attr_values: BTreeMap::from([(":rev".to_owned(), AttributeValue::B(rev.0.to_vec()))]),
    }
}

pub(super) fn missing_cond(attr: &str) -> ConditionExpr {
    ConditionExpr {
        expression: format!("attribute_not_exists({attr})"),
        expr_attr_names: BTreeMap::new(),
        expr_attr_values: BTreeMap::new(),
    }
}

pub(super) fn upload_ttl_secs(upload: &Upload, state: &crate::server::State) -> u64 {
    upload
        .session
        .touched
        .saturating_add(state.config.multipart.multipart_ttl.as_secs())
}

pub(super) fn build_upload_item(upload: &Upload, ttl_secs: u64) -> S3Result<(Item, ChunkId)> {
    let bytes = encode(upload)?;
    let rev = ChunkId::from_bytes(&bytes);
    let mut item = BTreeMap::from([
        ("upload_id".to_owned(), AttributeValue::S(upload.id.clone())),
        ("val".to_owned(), AttributeValue::B(bytes)),
        ("rev".to_owned(), AttributeValue::B(rev.0.to_vec())),
        (
            "ttl_secs".to_owned(),
            AttributeValue::N(ttl_secs.to_string()),
        ),
    ]);
    if matches!(upload.phase, Phase::Open | Phase::Completing { .. }) {
        item.insert(
            "dataset_key".to_owned(),
            AttributeValue::S(dataset_key_val(upload.dataset)),
        );
        item.insert(
            "object_sort".to_owned(),
            AttributeValue::S(object_sort_key(upload)),
        );
    }
    Ok((item, rev))
}

pub(super) fn build_part_item(
    upload_id: &str,
    record: &PartRecord,
    ttl_secs: u64,
) -> S3Result<(Item, ChunkId)> {
    let bytes = encode(record)?;
    let rev = ChunkId::from_bytes(&bytes);
    let item = BTreeMap::from([
        (
            "upload_id".to_owned(),
            AttributeValue::S(upload_id.to_owned()),
        ),
        (
            "part_number".to_owned(),
            AttributeValue::N(record.part.number.to_string()),
        ),
        ("val".to_owned(), AttributeValue::B(bytes)),
        ("rev".to_owned(), AttributeValue::B(rev.0.to_vec())),
        (
            "ttl_secs".to_owned(),
            AttributeValue::N(ttl_secs.to_string()),
        ),
    ]);
    Ok((item, rev))
}

pub(super) fn build_multipart_item(
    pk: &str,
    sk: &str,
    bytes: &[u8],
    ttl_secs: Option<u64>,
) -> S3Result<(Item, ChunkId)> {
    if bytes.len() > MAX_RECORD_BYTES {
        return Err(s3s::s3_error!(
            InvalidRequest,
            "Native multipart record exceeds bound"
        ));
    }
    let rev = ChunkId::from_bytes(bytes);
    let mut item = BTreeMap::from([
        ("pk".to_owned(), AttributeValue::S(pk.to_owned())),
        ("sk".to_owned(), AttributeValue::S(sk.to_owned())),
        ("val".to_owned(), AttributeValue::B(bytes.to_vec())),
        ("rev".to_owned(), AttributeValue::B(rev.0.to_vec())),
    ]);
    if let Some(ttl) = ttl_secs {
        item.insert("ttl_secs".to_owned(), AttributeValue::N(ttl.to_string()));
    }
    Ok((item, rev))
}

pub(super) fn decode_item<T: DeserializeOwned>(item: &Item) -> S3Result<Loaded<T>> {
    let bytes = match item.get("val") {
        Some(AttributeValue::B(b)) => b,
        _ => {
            return Err(s3s::s3_error!(
                InternalError,
                "Missing native multipart record value"
            ));
        }
    };
    if bytes.len() > MAX_RECORD_BYTES {
        return Err(s3s::s3_error!(
            InternalError,
            "Oversized native multipart record"
        ));
    }
    let rev = match item.get("rev") {
        Some(AttributeValue::B(b)) if b.len() == 32 => {
            let mut raw = [0u8; 32];
            raw.copy_from_slice(b);
            ChunkId(raw)
        }
        _ => ChunkId::from_bytes(bytes),
    };
    let value = serde_json::from_slice(bytes).map_err(crate::server::internal)?;
    Ok(Loaded { value, rev })
}

pub(super) fn load_upload_raw(
    state: &crate::server::State,
    id: &str,
) -> S3Result<Option<Loaded<Upload>>> {
    let resp = state
        .s3_tables
        .client
        .tables()
        .get_item(&GetItemReq {
            table_id: state.s3_tables.uploads,
            key: upload_table_key(id),
            consistent_read: true,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
        })
        .map_err(error)?;
    resp.item.as_ref().map(decode_item::<Upload>).transpose()
}

pub(super) fn load_intent(
    state: &crate::server::State,
    record_key: &str,
) -> S3Result<Option<Loaded<Intent>>> {
    let resp = state
        .s3_tables
        .client
        .tables()
        .get_item(&GetItemReq {
            table_id: state.s3_tables.multipart,
            key: multipart_key(MP_PK_INTENT, record_key),
            consistent_read: true,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
        })
        .map_err(error)?;
    resp.item.as_ref().map(decode_item::<Intent>).transpose()
}

pub(super) fn load_charge_reservation(
    state: &crate::server::State,
    id: &str,
) -> S3Result<Option<Loaded<ChargeReservation>>> {
    let resp = state
        .s3_tables
        .client
        .tables()
        .get_item(&GetItemReq {
            table_id: state.s3_tables.multipart,
            key: multipart_key(MP_PK_CHARGE, id),
            consistent_read: true,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
        })
        .map_err(error)?;
    resp.item
        .as_ref()
        .map(decode_item::<ChargeReservation>)
        .transpose()
}

pub(super) fn query_multipart_keys(
    state: &crate::server::State,
    pk: &str,
    sk_prefix: Option<&str>,
    after: Option<&str>,
    limit: usize,
) -> S3Result<(Vec<String>, Option<String>)> {
    let mut vals = BTreeMap::from([(":pk".to_owned(), AttributeValue::S(pk.to_owned()))]);
    let expr = if let Some(a) = after {
        vals.insert(":a".to_owned(), AttributeValue::S(a.to_owned()));
        "pk = :pk AND sk > :a".to_owned()
    } else if let Some(p) = sk_prefix {
        vals.insert(":p".to_owned(), AttributeValue::S(p.to_owned()));
        "pk = :pk AND begins_with(sk, :p)".to_owned()
    } else {
        "pk = :pk".to_owned()
    };
    let req_limit = limit.clamp(1, MAX_QUERY_LIMIT);
    let resp = state
        .s3_tables
        .client
        .tables()
        .query(&QueryReq {
            table_id: state.s3_tables.multipart,
            index_name: None,
            key_condition: KeyCondition {
                expression: expr,
                expr_attr_names: BTreeMap::new(),
                expr_attr_values: vals,
            },
            filter: None,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
            scan_index_forward: true,
            consistent_read: true,
            limit: req_limit,
            exclusive_start_key: None,
        })
        .map_err(error)?;
    let mut keys = Vec::with_capacity(resp.items.len());
    for item in resp.items {
        let Some(AttributeValue::S(sk)) = item.get("sk") else {
            return Err(s3s::s3_error!(InternalError));
        };
        if let Some(p) = sk_prefix
            && !sk.starts_with(p)
        {
            break;
        }
        keys.push(sk.clone());
    }
    let next_cursor = (resp.last_evaluated_key.is_some() && keys.len() == req_limit)
        .then(|| keys.last().cloned())
        .flatten();
    Ok((keys, next_cursor))
}

pub(super) fn delete_multipart_item(
    state: &crate::server::State,
    pk: &str,
    sk: &str,
) -> S3Result<()> {
    state
        .s3_tables
        .client
        .tables()
        .delete_item(&DeleteItemReq {
            table_id: state.s3_tables.multipart,
            key: multipart_key(pk, sk),
            condition: None,
            return_values: ReturnValues::None,
        })
        .map_err(error)?;
    Ok(())
}

pub(super) fn transact(
    state: &crate::server::State,
    items: Vec<TransactWriteAction>,
) -> model::Result<()> {
    if items.is_empty() {
        return Ok(());
    }
    state
        .s3_tables
        .client
        .tables()
        .transact_write(&TransactWriteReq {
            client_request_token: None,
            items,
        })?;
    Ok(())
}

pub(super) fn error(error: model::Error) -> s3s::S3Error {
    match error {
        model::Error::Conflict(_) => s3s::s3_error!(OperationAborted),
        other => crate::object::storage_error(other),
    }
}

pub(super) fn request_branch_scope() -> S3Result<Option<contracts::branch::BranchSelector>> {
    let Some(sel) = crate::server::current_request_scope::<contracts::branch::BranchSelector>()
    else {
        return Ok(None);
    };
    sel.validate().map_err(error)?;
    if sel.as_of_ms.is_some() {
        return Err(s3s::s3_error!(
            InvalidArgument,
            "cannot mutate historical x-gamja-as-of branch view"
        ));
    }
    if sel.is_main_latest() {
        Ok(None)
    } else {
        Ok(Some((*sel).clone()))
    }
}

pub(super) fn with_upload_branch<R>(
    branch: Option<&contracts::branch::BranchSelector>,
    f: impl FnOnce() -> R,
) -> R {
    let scope =
        branch.map(|branch| std::sync::Arc::new(branch.clone()) as crate::server::RequestScope);
    crate::server::with_request_scope_sync(scope, f)
}

pub(super) fn load_upload(
    state: &crate::server::State,
    id: &str,
    bucket: &str,
    key: &str,
    owner: &str,
) -> S3Result<Loaded<Upload>> {
    crate::server::safe_id(id)?;
    let req_branch = request_branch_scope()?;
    let upload = load_upload_raw(state, id)?.ok_or_else(|| s3s::s3_error!(NoSuchUpload))?;
    if upload.value.id != id
        || upload.value.session.version != 1
        || upload.value.session.bucket != bucket
        || upload.value.session.key != key
        || upload.value.session.owner != owner
        || (req_branch.is_some() && req_branch != upload.value.session.branch)
        || (!(state.internal && upload.value.web.is_some())
            && crate::authentication::resolve_bucket(state, bucket)
                .ok()
                .map(|dataset| dataset.0)
                != Some(upload.value.dataset))
    {
        return Err(s3s::s3_error!(NoSuchUpload));
    }
    Ok(upload)
}

pub(super) fn touch_actions(
    state: &crate::server::State,
    upload: &Upload,
    old_ttl_sk: &str,
    actions: &mut Vec<TransactWriteAction>,
) -> S3Result<()> {
    let ttl = ttl_sk(upload);
    if ttl != old_ttl_sk {
        actions.push(TransactWriteAction::Delete {
            table_id: state.s3_tables.multipart,
            key: multipart_key(MP_PK_TTL, old_ttl_sk),
            condition: None,
        });
        let (item, _) = build_multipart_item(
            MP_PK_TTL,
            &ttl,
            upload.id.as_bytes(),
            Some(upload_ttl_secs(upload, state)),
        )?;
        actions.push(TransactWriteAction::Put {
            table_id: state.s3_tables.multipart,
            item,
            condition: None,
        });
    }
    Ok(())
}

pub(super) fn save_upload(
    state: &crate::server::State,
    upload: &mut Loaded<Upload>,
    old_ttl_sk: &str,
    extra: Vec<TransactWriteAction>,
) -> S3Result<()> {
    upload.value.sequence = upload
        .value
        .sequence
        .checked_add(1)
        .ok_or_else(|| s3s::s3_error!(InternalError))?;
    let ttl = upload_ttl_secs(&upload.value, state);
    let (item, new_rev) = build_upload_item(&upload.value, ttl)?;
    let mut actions = Vec::with_capacity(extra.len() + 3);
    actions.push(TransactWriteAction::Put {
        table_id: state.s3_tables.uploads,
        item,
        condition: Some(rev_cond(upload.rev)),
    });
    touch_actions(state, &upload.value, old_ttl_sk, &mut actions)?;
    actions.extend(extra);
    transact(state, actions).map_err(error)?;
    upload.rev = new_rev;
    Ok(())
}

pub(super) fn load_part_by_number(
    state: &crate::server::State,
    upload_id: &str,
    number: i32,
) -> S3Result<Option<Loaded<PartRecord>>> {
    let resp = state
        .s3_tables
        .client
        .tables()
        .get_item(&GetItemReq {
            table_id: state.s3_tables.parts,
            key: part_table_key(upload_id, number),
            consistent_read: true,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
        })
        .map_err(error)?;
    resp.item
        .as_ref()
        .map(decode_item::<PartRecord>)
        .transpose()
}

pub(super) fn load_part(
    state: &crate::server::State,
    upload: &Upload,
    number: i32,
) -> S3Result<Option<Loaded<PartRecord>>> {
    let Some(part) = load_part_by_number(state, &upload.id, number)? else {
        return Ok(None);
    };
    validate_part_record(state, upload, number, &part.value)?;
    Ok(Some(part))
}

pub(super) fn validate_part_record(
    state: &crate::server::State,
    upload: &Upload,
    expected_number: i32,
    record: &PartRecord,
) -> S3Result<()> {
    if record.dataset != upload.dataset
        || record.part.version != 1
        || record.part.number != expected_number
        || record.part.bytes > state.config.limits.max_object_bytes
        || record.part.etag.len() != 32
        || !record
            .part
            .etag
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit())
        || record.part.checksums.len() > 5
    {
        return Err(s3s::s3_error!(InternalError));
    }
    crate::server::safe_id(&record.part.data)?;
    Ok(())
}
