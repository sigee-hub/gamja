#![forbid(unsafe_code)]
//! Primary-key `Query` and segmented base-table `Scan` execution over a volume snapshot.

use super::{PageCollector, PreparedQuery, PreparedScan, pk_segment, primary_sk_bounds};
use crate::{
    engine::{
        codec::{decode_row_from_snapshot_with_limit, parse_pk_ord_from_row_key, row_is_expired},
        projection::validate_key_against_schema,
        store_io::scan_snapshot_range,
    },
    expr::{CompiledProjection, PathSegment},
    keys,
};
use contracts::table::{
    AttributeType, Item, KeyScalar, KeySchema, QueryReq, QueryResp, ScanReq, ScanResp, TableId,
    TableKey,
};
use model::{Error, Result};
use volume::Snapshot;

#[cfg(test)]
mod tests;

/// Physical number keys preserve order but lose the original decimal spelling.
#[derive(Default)]
struct KeyProjection<'a> {
    partition: Option<&'a str>,
    sort: Option<&'a str>,
}

impl<'a> KeyProjection<'a> {
    fn plan(schema: &'a KeySchema, projection: &CompiledProjection) -> Option<Self> {
        let mut plan = Self::default();
        let pk = &schema.partition_key;
        for path in projection.paths() {
            let [PathSegment::Attr(name)] = path.0.as_slice() else {
                return None;
            };
            if *name == pk.name && pk.kind != AttributeType::Number {
                plan.partition = Some(&pk.name);
            } else if let Some(sk) = &schema.sort_key
                && *name == sk.name
                && sk.kind != AttributeType::Number
            {
                plan.sort = Some(&sk.name);
            } else {
                return None;
            }
        }
        Some(plan)
    }

    fn apply(&self, item: &mut Item) {
        // Keep the decoded values in place, avoiding a second map and key copies.
        item.retain(|name, _| {
            self.partition == Some(name.as_str()) || self.sort == Some(name.as_str())
        });
    }
}

pub(crate) fn primary_query_start_after(
    table_id: TableId,
    key_schema: &KeySchema,
    pk: &KeyScalar,
    exclusive_start_key: Option<&TableKey>,
) -> Result<Option<Vec<u8>>> {
    let Some(k) = exclusive_start_key else {
        return Ok(None);
    };
    validate_key_against_schema(k, key_schema)?;
    if !k.pk.eq_canonical(pk)? {
        return Err(Error::InvalidArgument(
            "exclusive_start_key partition key mismatches KeyCondition".into(),
        ));
    }
    Ok(Some(keys::row_key(table_id, k)?))
}

pub(super) fn execute_primary_query(
    snap: &Snapshot,
    slab: &dyn contracts::slab::SlabPort,
    req: &QueryReq,
    prepared: &PreparedQuery<'_>,
) -> Result<QueryResp> {
    let prefix = keys::row_pk_prefix(req.table_id, &prepared.parsed.pk)?;
    let (range_start, range_end) = primary_sk_bounds(&prefix, prepared.parsed.sk.as_ref())?;
    let start_after = primary_query_start_after(
        req.table_id,
        &prepared.schema.key_schema,
        &prepared.parsed.pk,
        req.exclusive_start_key.as_ref(),
    )?;
    let max_item_bytes = prepared.schema.max_item_bytes();
    let projection = prepared.proj.as_ref();
    let keys = projection
        .filter(|_| prepared.filter.is_none())
        .and_then(|p| KeyProjection::plan(&prepared.schema.key_schema, p));
    let mut page = PageCollector::new(
        req.limit,
        prepared.filter.as_ref(),
        projection.filter(|_| keys.is_none()),
    );

    scan_snapshot_range(
        snap,
        &range_start,
        range_end.as_deref(),
        start_after.as_deref(),
        req.scan_index_forward,
        |k, v| {
            if !page.has_budget() {
                return Ok(false);
            }
            if row_is_expired(v) {
                return Ok(true);
            }
            let key = keys::decode_row_key(req.table_id, k)?;
            // Neither an inline header nor a pointer proves the payload is readable.
            let mut item = decode_row_from_snapshot_with_limit(snap, slab, v, max_item_bytes)?;
            #[cfg(test)]
            tests::record_decode(v);
            if let Some(plan) = &keys {
                plan.apply(&mut item);
            }
            page.accept(key, item)?;
            Ok(true)
        },
    )?;

    Ok(page.into_query_resp())
}

pub(super) fn execute_base_scan(
    snap: &Snapshot,
    slab: &dyn contracts::slab::SlabPort,
    req: &ScanReq,
    prepared: &PreparedScan<'_>,
) -> Result<ScanResp> {
    let row_pfx = keys::row_prefix(req.table_id)?;
    let row_end = keys::prefix_end(&row_pfx);
    let max_item_bytes = prepared.schema.max_item_bytes();
    let mut page = PageCollector::new(req.limit, prepared.filter.as_ref(), prepared.proj.as_ref());

    scan_snapshot_range(
        snap,
        &row_pfx,
        row_end.as_deref(),
        prepared.start_after.as_deref(),
        true,
        |k, v| {
            if row_is_expired(v) {
                return Ok(true);
            }
            if req.total_segments > 1 {
                let pk_ord = parse_pk_ord_from_row_key(req.table_id, k)?;
                if pk_segment(pk_ord, req.total_segments) != req.segment {
                    return Ok(true);
                }
            }
            let key = keys::decode_row_key(req.table_id, k)?;
            let item = decode_row_from_snapshot_with_limit(snap, slab, v, max_item_bytes)?;
            #[cfg(test)]
            tests::record_decode(v);
            page.accept(key, item)?;
            Ok(!page.is_full())
        },
    )?;

    Ok(page.into_scan_resp())
}
