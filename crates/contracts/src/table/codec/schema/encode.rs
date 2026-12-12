//! Binary wire encoders for `AttributeValue`, `Item`, `TableKey`, `TableSchema`, and `PartitionDirectorySnapshot`.

use super::super::Writer;
use crate::table::{
    item::{
        AttributeValue, Item, KeyScalar, MAX_ATTRIBUTE_DEPTH, TableKey, validate_item_with_limit,
    },
    partition::{PartitionDirectorySnapshot, PartitionRange},
    schema::{
        AttributeType, DistanceMetric, KeyAttribute, KeySchema, PayloadFieldType, Projection,
        QuantizationKind, SparseMetric, SparseTokenizerMode, StreamSpecification, StreamViewType,
        TableOwnership, TableSchema, TableSchemaUpdate, TableSpec,
    },
};
use model::{Error, Result};
use std::collections::BTreeMap;

/// Writes every field shared by [`TableSchema`] and [`TableSpec`] (all but `id`/`incarnation`).
macro_rules! write_schema_fields {
    ($w:expr, $s:expr) => {{
        $w.str(&$s.name)?;
        match $s.ownership {
            TableOwnership::User => $w.u8(0),
            TableOwnership::PlatformManaged { service } => {
                $w.u8(1);
                $w.u8(service.to_tag());
            }
        }
        $w.write_key_schema(&$s.key_schema)?;
        $w.vec(&$s.lsis, |w, lsi| {
            w.str(&lsi.name)?;
            w.write_key_attr(&lsi.sort_key)?;
            w.write_projection(&lsi.projection)
        })?;
        $w.vec(&$s.gsis, |w, gsi| {
            w.str(&gsi.name)?;
            w.write_key_schema(&gsi.key_schema)?;
            w.write_projection(&gsi.projection)
        })?;
        $w.vec(&$s.vector_indexes, |w, vi| {
            w.str(&vi.name)?;
            w.str(&vi.vector_attr)?;
            w.u16(vi.dimension);
            w.write_distance_metric(vi.metric);
            w.write_quantization(vi.quantization);
            w.u16(vi.nlist);
            Ok(())
        })?;
        $w.vec(&$s.sparse_indexes, |w, si| {
            w.str(&si.name)?;
            w.str(&si.attribute)?;
            match si.metric {
                SparseMetric::Bm25 {
                    k1_millis,
                    b_millis,
                } => {
                    w.u8(0);
                    w.u16(k1_millis);
                    w.u16(b_millis);
                }
                SparseMetric::DotProduct => w.u8(1),
            }
            w.u8(match si.tokenizer {
                SparseTokenizerMode::UnicodeWordCjk2Gram => 0,
                SparseTokenizerMode::PreTokenizedSparse => 1,
            });
            Ok(())
        })?;
        $w.vec(&$s.payload_indexes, |w, pi| {
            w.str(&pi.name)?;
            w.str(&pi.attribute)?;
            w.u8(match pi.field_type {
                PayloadFieldType::Keyword => 0,
                PayloadFieldType::Numeric => 1,
                PayloadFieldType::Bool => 2,
                PayloadFieldType::TagSet => 3,
            });
            Ok(())
        })?;
        $w.vec(&$s.multi_vector_indexes, |w, mvi| {
            w.str(&mvi.name)?;
            w.str(&mvi.attribute)?;
            w.u16(mvi.dimensions);
            w.write_distance_metric(mvi.metric);
            w.write_quantization(mvi.compression);
            Ok(())
        })?;
        $w.opt($s.ttl.as_ref(), |w, ttl| {
            w.str(&ttl.attr_name)?;
            w.bool(ttl.enabled);
            Ok(())
        })?;
        $w.u64($s.throughput.read_capacity_units);
        $w.u64($s.throughput.write_capacity_units);
        $w.u64($s.created_at_ms);
    }};
}

impl<B: super::super::batch::WireSink> Writer<'_, B> {
    pub(crate) fn write_map_entries(
        &mut self,
        map: &BTreeMap<String, AttributeValue>,
        depth: usize,
    ) -> Result<()> {
        self.u32(u32::try_from(map.len()).map_err(|_| Error::InvalidArgument("map len".into()))?);
        for (k, v) in map {
            self.str(k)?;
            self.write_attr(v, depth + 1)?;
        }
        Ok(())
    }

    pub(crate) fn write_attr(&mut self, val: &AttributeValue, depth: usize) -> Result<()> {
        if depth >= MAX_ATTRIBUTE_DEPTH {
            return Err(Error::InvalidArgument(
                "attribute nesting exceeds 32".into(),
            ));
        }
        match val {
            AttributeValue::S(s) => {
                self.u8(0);
                self.str(s)?;
            }
            AttributeValue::N(n) => {
                self.u8(1);
                self.str(n)?;
            }
            AttributeValue::B(b) => {
                self.u8(2);
                self.bytes(b)?;
            }
            AttributeValue::Bool(b) => {
                self.u8(3);
                self.bool(*b);
            }
            AttributeValue::Null => self.u8(4),
            AttributeValue::L(items) => {
                self.u8(5);
                self.vec(items, |w, e| w.write_attr(e, depth + 1))?;
            }
            AttributeValue::M(map) => {
                self.u8(6);
                self.write_map_entries(map, depth)?;
            }
            AttributeValue::Ss(set) => {
                self.u8(7);
                self.vec(set, |w, s| w.str(s))?;
            }
            AttributeValue::Ns(set) => {
                self.u8(8);
                self.vec(set, |w, s| w.str(s))?;
            }
            AttributeValue::Bs(set) => {
                self.u8(9);
                self.vec(set, |w, b| w.bytes(b))?;
            }
            AttributeValue::V(vec) => {
                self.u8(10);
                self.vec(vec, |w, &f| w.f32(f))?;
            }
            AttributeValue::SparseVector(terms) => {
                self.u8(11);
                self.vec(terms, |w, &(id, weight)| {
                    w.u32(id);
                    w.f32(weight)
                })?;
            }
            AttributeValue::MultiVector(tokens) => {
                self.u8(12);
                self.vec(tokens, |w, tok| w.vec(tok, |w, &f| w.f32(f)))?;
            }
        }
        Ok(())
    }

    pub(crate) fn write_item(&mut self, item: &Item) -> Result<()> {
        validate_item_with_limit(item, self.max_item_bytes)?;
        self.len_u32(item.len(), "table item attributes")?;
        for (k, v) in item {
            self.str(k)?;
            self.write_attr(v, 0)?;
        }
        Ok(())
    }

    pub(crate) fn write_scalar(&mut self, s: &KeyScalar) -> Result<()> {
        match s {
            KeyScalar::String(v) => {
                self.u8(0);
                self.str(v)?;
            }
            KeyScalar::Number(v) => {
                self.u8(1);
                self.str(v)?;
            }
            KeyScalar::Binary(v) => {
                self.u8(2);
                self.bytes(v)?;
            }
        }
        Ok(())
    }

    pub(crate) fn write_key(&mut self, k: &TableKey) -> Result<()> {
        self.write_scalar(&k.pk)?;
        self.opt(k.sk.as_ref(), Self::write_scalar)
    }
}

impl Writer<'_> {
    pub(crate) fn write_key_attr(&mut self, k: &KeyAttribute) -> Result<()> {
        self.str(&k.name)?;
        self.u8(match k.kind {
            AttributeType::String => 0,
            AttributeType::Number => 1,
            AttributeType::Binary => 2,
        });
        Ok(())
    }

    pub(crate) fn write_key_schema(&mut self, ks: &KeySchema) -> Result<()> {
        self.write_key_attr(&ks.partition_key)?;
        self.opt(ks.sort_key.as_ref(), Self::write_key_attr)
    }

    pub(crate) fn write_projection(&mut self, p: &Projection) -> Result<()> {
        match p {
            Projection::All => self.u8(0),
            Projection::KeysOnly => self.u8(1),
            Projection::Include(attrs) => {
                self.u8(2);
                self.vec(attrs, |w, a| w.str(a))?;
            }
        }
        Ok(())
    }

    fn write_distance_metric(&mut self, metric: DistanceMetric) {
        self.u8(match metric {
            DistanceMetric::Cosine => 0,
            DistanceMetric::Dot => 1,
            DistanceMetric::L2 => 2,
        });
    }

    fn write_quantization(&mut self, q: QuantizationKind) {
        self.u8(match q {
            QuantizationKind::Float32 => 0,
            QuantizationKind::Float16 => 1,
            QuantizationKind::Int8Scalar => 2,
            QuantizationKind::RaBitQ4 => 3,
        });
    }

    fn write_schema_body(&mut self, s: &TableSchema) -> Result<()> {
        self.u64(s.id.0);
        write_schema_fields!(self, s);
        Ok(())
    }

    /// Encodes an id-less [`TableSpec`]: every schema field (including `incarnation`) but the id.
    pub(crate) fn write_table_spec(&mut self, s: &TableSpec) -> Result<()> {
        write_schema_fields!(self, s);
        self.u64(s.incarnation);
        Ok(())
    }

    /// Encodes a version 1 (pre-incarnation) `TableSchema` payload without the trailing `incarnation`.
    pub(crate) fn write_schema_v1(&mut self, s: &TableSchema) -> Result<()> {
        self.write_schema_body(s)
    }

    /// Encodes a version 2 `TableSchema` payload including the trailing `incarnation: u64`.
    pub(crate) fn write_schema_v2(&mut self, s: &TableSchema) -> Result<()> {
        self.write_schema_body(s)?;
        self.u64(s.incarnation);
        Ok(())
    }

    pub(crate) fn write_table_spec_v3(&mut self, spec: &TableSpec) -> Result<()> {
        self.write_table_spec(spec)?;
        self.write_stream_specification(spec.stream_specification.as_ref())
    }

    pub(crate) fn write_table_schema_update(&mut self, update: &TableSchemaUpdate) -> Result<()> {
        match update {
            TableSchemaUpdate::SetStreamSpecification(spec) => {
                spec.validate()?;
                self.u8(0);
                self.write_stream_specification(Some(spec))
            }
        }
    }

    fn write_stream_specification(&mut self, stream: Option<&StreamSpecification>) -> Result<()> {
        self.opt(stream, |w, stream| {
            w.bool(stream.enabled);
            w.opt(stream.view_type.as_ref(), |w, kind| {
                w.u8(match kind {
                    StreamViewType::KeysOnly => 0,
                    StreamViewType::NewImage => 1,
                    StreamViewType::OldImage => 2,
                    StreamViewType::NewAndOldImages => 3,
                });
                Ok(())
            })?;
            w.u64(stream.label_ms);
            Ok(())
        })
    }

    pub(crate) fn write_schema_v3(&mut self, schema: &TableSchema) -> Result<()> {
        self.write_schema_v2(schema)?;
        self.u64(schema.schema_version);
        self.write_stream_specification(schema.stream_specification.as_ref())?;
        Ok(())
    }

    pub(crate) fn write_partition(&mut self, p: &PartitionRange) -> Result<()> {
        self.u64(p.id.0);
        self.u64(p.table_id.0);
        self.bytes(&p.start_key)?;
        self.opt(p.end_key.as_deref(), |w, end| w.bytes(end))?;
        self.buf.extend_from_slice(&p.group_id.0);
        self.u64(p.epoch);
        Ok(())
    }

    pub(crate) fn write_directory(&mut self, d: &PartitionDirectorySnapshot) -> Result<()> {
        self.u64(d.table_id.0);
        self.u64(d.epoch);
        self.vec(&d.partitions, Self::write_partition)
    }
}
