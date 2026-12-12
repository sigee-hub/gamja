//! Binary wire encoder for `TableRpcRequest`.

use super::{FrameKind, MAX_SCHEMA_FENCES, TableRpcRequest, Writer, encode_framed};
use crate::table::{
    dto::{
        BatchGetReq, BatchWriteOp, BatchWriteReq, BatchWriteTableOps, CompactVectorsReq,
        PollCdcReq, PrepareTransactReq, TransactId, TransactWriteAction, TransactWriteReq,
        VectorQueryReq,
    },
    dto_gsi::{ApplyGsiBatchReq, GsiMutation},
    expr::{
        ConditionExpr, DeleteItemReq, FilterExpr, GetItemReq, PutItemReq, QueryReq, ReturnValues,
        ScanReq, UpdateItemReq,
    },
    item::AttributeValue,
    partition::PartitionId,
    schema::{MAX_BOUNDARY_BYTES, TableId},
};
use model::{Error, Result};
use std::collections::BTreeMap;

/// Negotiated wire protocol version for `:7000` Table RPC frames.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum TableWireVersion {
    /// Legacy pre-incarnation response format (`TableSchema` resp tag 13,
    /// `TableList` resp tag 20). Cannot carry `Fenced` (tag 27) requests.
    V1,
    /// Incarnation-aware wire format (id-less `CreateTable` tag 29, `Fenced` tag 27,
    /// `TableSchemaV2` resp tag 21, `TableListV2` resp tag 22).
    V2,
    /// Stream metadata and schema revision aware.
    #[default]
    V3,
    /// V3 request format with generation-aware PollCdc responses.
    V4,
}

impl TableWireVersion {
    /// Whether schema revisions and stream specifications can be carried on the wire.
    pub const fn supports_stream_schema(self) -> bool {
        matches!(self, Self::V3 | Self::V4)
    }

    pub const fn as_header_value(self) -> &'static str {
        match self {
            Self::V1 => "1",
            Self::V2 => "2",
            Self::V3 => "3",
            Self::V4 => "4",
        }
    }

    /// Negotiates the wire version from an optional `x-gamja-table-wire-version` header.
    /// An absent header selects V1. Versions above V4 select V4.
    /// Zero and malformed values fail closed with `InvalidArgument`.
    pub fn from_header_value(raw: Option<&str>) -> Result<Self> {
        let Some(raw) = raw else {
            return Ok(Self::V1);
        };
        let parsed = raw.trim().parse::<u8>().map_err(|_| {
            Error::InvalidArgument("invalid x-gamja-table-wire-version header".into())
        })?;
        match parsed {
            1 => Ok(Self::V1),
            2 => Ok(Self::V2),
            3 => Ok(Self::V3),
            4.. => Ok(Self::V4),
            0 => Err(Error::InvalidArgument(
                "invalid x-gamja-table-wire-version header".into(),
            )),
        }
    }
}

/// Encodes a `TableRpcRequest` using an explicit negotiated [`TableWireVersion`].
pub fn encode_rpc_request_versioned(
    req: &TableRpcRequest,
    version: TableWireVersion,
) -> Result<Vec<u8>> {
    encode_framed(FrameKind::RpcRequest, |w| {
        w.write_rpc_req_versioned(req, version)
    })
}

impl<B: super::batch::WireSink> Writer<'_, B> {
    fn write_names_map(&mut self, map: &BTreeMap<String, String>) -> Result<()> {
        self.len_u32(map.len(), "expression attribute names")?;
        for (k, v) in map {
            self.str(k)?;
            self.str(v)?;
        }
        Ok(())
    }

    pub(super) fn write_batch_entry(
        &mut self,
        entry: &crate::table::BatchGetTableKeys,
        keys: &[crate::table::TableKey],
    ) -> Result<()> {
        self.u64(entry.table_id.0);
        self.vec(keys, Self::write_key)?;
        self.bool(entry.consistent_read);
        self.opt(entry.projection_expr.as_deref(), |w, s| w.str(s))?;
        self.write_names_map(&entry.expr_attr_names)
    }
}

impl Writer<'_> {
    fn write_expr_parts(
        &mut self,
        expr: &str,
        names: &BTreeMap<String, String>,
        values: &BTreeMap<String, AttributeValue>,
    ) -> Result<()> {
        self.str(expr)?;
        self.write_names_map(names)?;
        self.len_u32(values.len(), "expression attribute values")?;
        for (k, v) in values {
            self.str(k)?;
            self.write_attr(v, 0)?;
        }
        Ok(())
    }

    fn write_opt_cond(&mut self, cond: Option<&ConditionExpr>) -> Result<()> {
        self.opt(cond, |w, c| {
            w.write_expr_parts(&c.expression, &c.expr_attr_names, &c.expr_attr_values)
        })
    }

    fn write_opt_filter(&mut self, filter: Option<&FilterExpr>) -> Result<()> {
        self.opt(filter, |w, f| {
            w.write_expr_parts(&f.expression, &f.expr_attr_names, &f.expr_attr_values)
        })
    }

    fn write_rv(&mut self, rv: ReturnValues) {
        self.u8(match rv {
            ReturnValues::None => 0,
            ReturnValues::AllOld => 1,
            ReturnValues::AllNew => 2,
            ReturnValues::UpdatedOld => 3,
            ReturnValues::UpdatedNew => 4,
        });
    }

    pub(crate) fn write_tx_action(&mut self, act: &TransactWriteAction) -> Result<()> {
        match act {
            TransactWriteAction::ConditionCheck {
                table_id,
                key,
                condition,
            } => {
                self.u8(0);
                self.u64(table_id.0);
                self.write_key(key)?;
                self.write_expr_parts(
                    &condition.expression,
                    &condition.expr_attr_names,
                    &condition.expr_attr_values,
                )?;
            }
            TransactWriteAction::Put {
                table_id,
                item,
                condition,
            } => {
                self.u8(1);
                self.u64(table_id.0);
                self.write_item(item)?;
                self.write_opt_cond(condition.as_ref())?;
            }
            TransactWriteAction::Update {
                table_id,
                key,
                update,
                condition,
            } => {
                self.u8(2);
                self.u64(table_id.0);
                self.write_key(key)?;
                self.write_expr_parts(
                    &update.expression,
                    &update.expr_attr_names,
                    &update.expr_attr_values,
                )?;
                self.write_opt_cond(condition.as_ref())?;
            }
            TransactWriteAction::Delete {
                table_id,
                key,
                condition,
            } => {
                self.u8(3);
                self.u64(table_id.0);
                self.write_key(key)?;
                self.write_opt_cond(condition.as_ref())?;
            }
        }
        Ok(())
    }

    pub(crate) fn write_batch_write_tables(&mut self, tables: &[BatchWriteTableOps]) -> Result<()> {
        self.vec(tables, |w, t| {
            w.u64(t.table_id.0);
            w.vec(&t.ops, |w, op| match op {
                BatchWriteOp::Put(item) => {
                    w.u8(0);
                    w.write_item(item)
                }
                BatchWriteOp::Delete(key) => {
                    w.u8(1);
                    w.write_key(key)
                }
            })
        })
    }

    pub(crate) fn write_rpc_req(&mut self, req: &TableRpcRequest) -> Result<()> {
        self.write_rpc_req_versioned(req, TableWireVersion::V3)
    }

    pub(crate) fn write_rpc_req_versioned(
        &mut self,
        req: &TableRpcRequest,
        version: TableWireVersion,
    ) -> Result<()> {
        match req {
            TableRpcRequest::PutItem(r) => self.write_put_item(r),
            TableRpcRequest::GetItem(r) => self.write_get_item(r),
            TableRpcRequest::UpdateItem(r) => self.write_update_item(r),
            TableRpcRequest::DeleteItem(r) => self.write_delete_item(r),
            TableRpcRequest::Query(r) => self.write_query(r),
            TableRpcRequest::Scan(r) => self.write_scan(r),
            TableRpcRequest::BatchGet(r) => self.write_batch_get(r),
            TableRpcRequest::BatchWrite(r) => self.write_batch_write(r),
            TableRpcRequest::TransactWrite(r) => self.write_transact_write(r),
            TableRpcRequest::PrepareTransact(r) => self.write_prepare_transact(r),
            TableRpcRequest::CommitTransact(r) => {
                self.write_transact_decision(10, r.table_id, r.tx_id, r.partition_id)
            }
            TableRpcRequest::AbortTransact(r) => {
                self.write_transact_decision(11, r.table_id, r.tx_id, r.partition_id)
            }
            TableRpcRequest::VectorQuery(r) => self.write_vector_query(r),
            TableRpcRequest::CompactVectors(r) => self.write_compact_vectors(r),
            TableRpcRequest::GetTableSchema(id) => self.write_table_id_req(14, *id),
            TableRpcRequest::GetTableSchemaByName(name) => {
                self.u8(15);
                self.str(name.as_str())
            }
            TableRpcRequest::GetDirectory(id) => self.write_table_id_req(16, *id),
            TableRpcRequest::RouteKey { table_id, pk_bytes } => {
                self.write_route_key(*table_id, pk_bytes)
            }
            TableRpcRequest::PollCdc(r) => self.write_poll_cdc(r),

            TableRpcRequest::GetMetrics(id) => self.write_table_id_req(20, *id),
            TableRpcRequest::HybridQuery(r) => {
                self.u8(21);
                self.write_hybrid_query_req(r)
            }
            TableRpcRequest::MultiVectorQuery(r) => {
                self.u8(22);
                self.write_multi_vector_query_req(r)
            }
            TableRpcRequest::CreateTable(spec) => {
                // Id-less spec (#889): the receiving table catalog assigns the `TableId`.
                spec.validate()?;
                if version.supports_stream_schema() {
                    self.u8(30);
                    self.write_table_spec_v3(spec)
                } else {
                    if spec.stream_specification.is_some() {
                        return Err(Error::Conflict(
                            "stream specification requires table wire version 3".into(),
                        ));
                    }
                    self.u8(29);
                    self.write_table_spec(spec)
                }
            }
            TableRpcRequest::UpdateTableSchema {
                table_id,
                expected_schema_version,
                update,
            } => {
                if !version.supports_stream_schema() {
                    return Err(Error::Conflict(
                        "schema updates require table wire version 3".into(),
                    ));
                }
                table_id.validate()?;
                self.u8(31);
                self.u64(table_id.0);
                self.u64(*expected_schema_version);
                self.write_table_schema_update(update)
            }
            TableRpcRequest::ListTables => {
                self.u8(24);
                Ok(())
            }
            TableRpcRequest::DeleteTable(id) => self.write_table_id_req(25, *id),
            TableRpcRequest::ApplyGsiBatch(r) => self.write_apply_gsi_batch(r),
            TableRpcRequest::Fenced { fences, inner } => {
                if version == TableWireVersion::V1 {
                    return Err(Error::Conflict(
                        "schema incarnation fencing requires table wire version 2".into(),
                    ));
                }
                self.write_fenced(fences, inner, version)
            }
        }
    }

    fn write_fenced(
        &mut self,
        fences: &[(TableId, u64)],
        inner: &TableRpcRequest,
        version: TableWireVersion,
    ) -> Result<()> {
        if fences.is_empty() || fences.len() > MAX_SCHEMA_FENCES {
            return Err(Error::InvalidArgument(
                format!(
                    "schema fence count {} out of bounds (1..={MAX_SCHEMA_FENCES})",
                    fences.len()
                )
                .into(),
            ));
        }
        if matches!(inner, TableRpcRequest::Fenced { .. }) {
            return Err(Error::InvalidArgument(
                "nested schema incarnation fences are not allowed".into(),
            ));
        }
        self.u8(27);
        self.len_u32(fences.len(), "schema fences")?;
        for (table_id, incarnation) in fences {
            table_id.validate()?;
            self.u64(table_id.0);
            self.u64(*incarnation);
        }
        self.write_rpc_req_versioned(inner, version)
    }

    fn write_put_item(&mut self, r: &PutItemReq) -> Result<()> {
        r.validate_with_limit(self.max_item_bytes)?;
        self.u8(0);
        self.u64(r.table_id.0);
        self.write_item(&r.item)?;
        self.write_opt_cond(r.condition.as_ref())?;
        self.write_rv(r.return_values);
        Ok(())
    }

    fn write_get_item(&mut self, r: &GetItemReq) -> Result<()> {
        r.validate()?;
        self.u8(1);
        self.u64(r.table_id.0);
        self.write_key(&r.key)?;
        self.bool(r.consistent_read);
        self.opt(r.projection_expr.as_deref(), |w, p| w.str(p))?;
        self.write_names_map(&r.expr_attr_names)
    }

    fn write_update_item(&mut self, r: &UpdateItemReq) -> Result<()> {
        r.validate_with_limit(self.max_item_bytes)?;
        self.u8(2);
        self.u64(r.table_id.0);
        self.write_key(&r.key)?;
        self.write_expr_parts(
            &r.update.expression,
            &r.update.expr_attr_names,
            &r.update.expr_attr_values,
        )?;
        self.write_opt_cond(r.condition.as_ref())?;
        self.write_rv(r.return_values);
        Ok(())
    }

    fn write_delete_item(&mut self, r: &DeleteItemReq) -> Result<()> {
        r.validate()?;
        self.u8(3);
        self.u64(r.table_id.0);
        self.write_key(&r.key)?;
        self.write_opt_cond(r.condition.as_ref())?;
        self.write_rv(r.return_values);
        Ok(())
    }

    fn write_query(&mut self, r: &QueryReq) -> Result<()> {
        r.validate()?;
        self.u8(4);
        self.u64(r.table_id.0);
        self.opt(r.index_name.as_deref(), |w, s| w.str(s))?;
        self.write_expr_parts(
            &r.key_condition.expression,
            &r.key_condition.expr_attr_names,
            &r.key_condition.expr_attr_values,
        )?;
        self.write_opt_filter(r.filter.as_ref())?;
        self.opt(r.projection_expr.as_deref(), |w, s| w.str(s))?;
        self.write_names_map(&r.expr_attr_names)?;
        self.bool(r.consistent_read);
        self.bool(r.scan_index_forward);
        self.u32(r.limit as u32);
        self.opt(r.exclusive_start_key.as_ref(), Self::write_key)
    }

    fn write_scan(&mut self, r: &ScanReq) -> Result<()> {
        r.validate()?;
        self.u8(5);
        self.u64(r.table_id.0);
        self.opt(r.index_name.as_deref(), |w, s| w.str(s))?;
        self.write_opt_filter(r.filter.as_ref())?;
        self.opt(r.projection_expr.as_deref(), |w, s| w.str(s))?;
        self.write_names_map(&r.expr_attr_names)?;
        self.bool(r.consistent_read);
        self.u32(r.segment);
        self.u32(r.total_segments);
        self.u32(r.limit as u32);
        self.opt(r.exclusive_start_key.as_ref(), Self::write_key)
    }

    fn write_batch_get(&mut self, r: &BatchGetReq) -> Result<()> {
        r.validate()?;
        self.u8(32);
        self.opt(r.page_bytes.as_ref(), |w, bytes| {
            w.u32(*bytes);
            Ok(())
        })?;
        self.vec(&r.tables, |w, t| w.write_batch_entry(t, &t.keys))
    }

    fn write_batch_write(&mut self, r: &BatchWriteReq) -> Result<()> {
        r.validate_with_limit(self.max_item_bytes)?;
        self.u8(7);
        self.write_batch_write_tables(&r.tables)
    }

    fn write_transact_write(&mut self, r: &TransactWriteReq) -> Result<()> {
        r.validate_with_limit(self.max_item_bytes)?;
        self.u8(8);
        self.opt(r.client_request_token.as_deref(), |w, s| w.str(s))?;
        self.vec(&r.items, Self::write_tx_action)
    }

    fn write_prepare_transact(&mut self, r: &PrepareTransactReq) -> Result<()> {
        r.validate_with_limit(self.max_item_bytes)?;
        self.u8(9);
        self.buf.extend_from_slice(&r.tx_id.0);
        self.u64(r.partition_id.0);
        self.write_tx_action(&r.action)
    }

    fn write_transact_decision(
        &mut self,
        tag: u8,
        table_id: TableId,
        tx_id: TransactId,
        partition_id: PartitionId,
    ) -> Result<()> {
        table_id.validate()?;
        tx_id.validate()?;
        partition_id.validate()?;
        self.u8(tag);
        self.u64(table_id.0);
        self.buf.extend_from_slice(&tx_id.0);
        self.u64(partition_id.0);
        Ok(())
    }

    fn write_vector_query(&mut self, r: &VectorQueryReq) -> Result<()> {
        r.validate()?;
        self.u8(12);
        self.u64(r.table_id.0);
        self.str(&r.index_name)?;
        self.opt(r.partition_key.as_ref(), |w, pk| w.write_attr(pk, 0))?;
        self.vec(&r.vector, |w, &f| w.f32(f))?;
        self.u32(r.top_k as u32);
        self.opt(r.nprobe.as_ref(), |w, &n| {
            w.u32(n as u32);
            Ok(())
        })?;
        self.opt(r.oversample.as_ref(), |w, &o| {
            w.u32(o as u32);
            Ok(())
        })?;
        self.write_opt_filter(r.filter.as_ref())?;
        self.bool(r.consistent_read);
        self.bool(r.include_vector);
        self.bool(r.include_item);
        Ok(())
    }

    fn write_compact_vectors(&mut self, r: &CompactVectorsReq) -> Result<()> {
        r.validate()?;
        self.u8(13);
        self.u64(r.table_id.0);
        self.str(&r.index_name)?;
        self.opt(r.partition_id.as_ref(), |w, pid| {
            w.u64(pid.0);
            Ok(())
        })
    }

    fn write_table_id_req(&mut self, tag: u8, id: TableId) -> Result<()> {
        id.validate()?;
        self.u8(tag);
        self.u64(id.0);
        Ok(())
    }

    fn write_route_key(&mut self, table_id: TableId, pk_bytes: &[u8]) -> Result<()> {
        table_id.validate()?;
        if pk_bytes.len() > MAX_BOUNDARY_BYTES {
            return Err(Error::InvalidArgument(
                "route key exceeds 2048 bytes".into(),
            ));
        }
        self.u8(17);
        self.u64(table_id.0);
        self.bytes(pk_bytes)
    }

    fn write_poll_cdc(&mut self, r: &PollCdcReq) -> Result<()> {
        r.validate()?;
        self.u8(18);
        self.u64(r.table_id.0);
        self.u64(r.partition_id.0);
        self.u64(r.after_sequence);
        self.u32(r.limit as u32);
        Ok(())
    }

    fn write_apply_gsi_batch(&mut self, r: &ApplyGsiBatchReq) -> Result<()> {
        r.validate_with_limit(self.max_item_bytes)?;
        self.u8(26);
        self.u64(r.table_id.0);
        self.u64(r.partition_id.0);
        self.vec(&r.mutations, |w, m| match m {
            GsiMutation::Put {
                index_name,
                gsi_pk,
                gsi_sk,
                base_key,
                projected_item,
            } => {
                w.u8(0);
                w.str(index_name)?;
                w.write_scalar(gsi_pk)?;
                w.opt(gsi_sk.as_ref(), Self::write_scalar)?;
                w.write_key(base_key)?;
                w.write_item(projected_item)
            }
            GsiMutation::Delete {
                index_name,
                gsi_pk,
                gsi_sk,
                base_key,
            } => {
                w.u8(1);
                w.str(index_name)?;
                w.write_scalar(gsi_pk)?;
                w.opt(gsi_sk.as_ref(), Self::write_scalar)?;
                w.write_key(base_key)
            }
        })
    }
}
