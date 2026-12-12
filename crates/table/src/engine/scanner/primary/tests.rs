use super::*;
use crate::{
    engine::{
        TableEngine, WriteContext, WriteOpKind,
        codec::{mark_row_expired, stored_row_logical_bytes},
    },
    test_support::{put, scan_req, simple_schema, temp_engine},
};
use bytes::Bytes;
use contracts::{
    slab::{CompactReport, ExtentPtr, SlabPort},
    table::{AttributeValue as Value, FilterExpr, KeyCondition, TablePort, TableScanPort},
};
use model::cdc::Sketch;
use std::{
    cell::Cell,
    io::Read,
    sync::atomic::{AtomicUsize, Ordering},
};

const ID: TableId = TableId(1965);
const PART: &str = "hollow.delta";
const SORT: &str = "tide-line";

#[derive(Clone, Copy, Debug, Default, PartialEq)]
struct Decodes {
    inline: usize,
    total: usize,
    bytes: usize,
}

thread_local! {
    static DECODED: Cell<Decodes> = Cell::default();
}

pub(super) fn record_decode(raw: &[u8]) {
    let mut counts = DECODED.get();
    let bytes = stored_row_logical_bytes(raw).unwrap();
    counts.inline += usize::from(
        crate::engine::codec::decode_slab_row_ptrs(raw)
            .unwrap()
            .is_empty(),
    );
    counts.bytes += bytes;
    counts.total += 1;
    DECODED.set(counts);
}

struct Reads<'a> {
    inner: Option<&'a dyn SlabPort>,
    fetches: AtomicUsize,
    bytes: AtomicUsize,
}

impl SlabPort for Reads<'_> {
    fn get(&self, ptr: &ExtentPtr) -> Result<Bytes> {
        self.fetches.fetch_add(1, Ordering::Relaxed);
        let data = self.inner.ok_or(Error::NotFound)?.get(ptr)?;
        self.bytes.fetch_add(data.len(), Ordering::Relaxed);
        Ok(data)
    }
    fn get_batch(&self, ptrs: &[ExtentPtr]) -> Result<Vec<Bytes>> {
        self.fetches.fetch_add(ptrs.len(), Ordering::Relaxed);
        let data = self.inner.ok_or(Error::NotFound)?.get_batch(ptrs)?;
        self.bytes
            .fetch_add(data.iter().map(Bytes::len).sum(), Ordering::Relaxed);
        Ok(data)
    }
    fn put(&self, _: &[u8]) -> Result<ExtentPtr> {
        panic!("read only")
    }
    fn put_batch(&self, _: &[(&[u8], Sketch)]) -> Result<Vec<ExtentPtr>> {
        panic!("read only")
    }
    fn put_stream(&self, _: &mut dyn Read) -> Result<Vec<ExtentPtr>> {
        panic!("read only")
    }
    fn put_aligned(&self, _: &[u8], _: usize) -> Result<Vec<ExtentPtr>> {
        panic!("read only")
    }
    fn pin(&self, _: &ExtentPtr) -> Result<ExtentPtr> {
        panic!("read only")
    }
    fn release(&self, _: &ExtentPtr) -> Result<()> {
        panic!("read only")
    }
    fn compact(&self) -> Result<CompactReport> {
        panic!("read only")
    }
}

fn request() -> QueryReq {
    QueryReq {
        table_id: ID,
        index_name: None,
        key_condition: KeyCondition {
            expression: "#p = :p".into(),
            expr_attr_names: [("#p".into(), PART.into())].into(),
            expr_attr_values: [(":p".into(), Value::S("estuary".into()))].into(),
        },
        expr_attr_names: [("#s".into(), SORT.into())].into(),
        projection_expr: Some("#s".into()),
        filter: None,
        consistent_read: false,
        scan_index_forward: false,
        limit: 2,
        exclusive_start_key: None,
    }
}

fn create(engine: &TableEngine, kind: AttributeType) -> Result<()> {
    let mut schema = simple_schema(ID, "driftArchive", PART, true);
    let sk = schema.key_schema.sort_key.as_mut().unwrap();
    sk.name = SORT.into();
    sk.kind = kind;
    engine.create_table(&schema)
}

fn insert(engine: &TableEngine, sort: Value, size: usize) -> Result<()> {
    put(
        engine,
        ID,
        Item::from([
            (PART.into(), Value::S("estuary".into())),
            (SORT.into(), sort),
            ("cargo".into(), Value::S("x".repeat(size))),
        ]),
    )
}

#[test]
fn reverse_seek_checks_only_the_requested_page() -> Result<()> {
    let (_dir, store, engine) = temp_engine("reverse-seek")?;
    create(&engine, AttributeType::Binary)?;
    let mut inserted = 0;
    for count in [2u8, 16, 64] {
        for i in inserted..count {
            insert(
                &engine,
                Value::B(vec![0, i]),
                if i % 2 == 0 { 32 } else { 8192 },
            )?;
        }
        inserted = count;
        let snap = store.snapshot()?;
        let mut req = request();
        let prepared = engine.prepare_query(&req)?;
        let prefix = keys::row_pk_prefix(ID, &prepared.parsed.pk)?;
        // Measure the entire first snapshot page including read-ahead beyond the limit.
        let page =
            snap.scan_reverse(keys::prefix_end(&prefix).as_deref(), volume::tree::MAX_SCAN)?;
        let kv_bytes: usize = page.entries.iter().map(|(k, v)| k.len() + v.len()).sum();
        assert!(kv_bytes > 0);
        let slab = Reads {
            inner: Some(engine.slab_port().as_ref()),
            fetches: AtomicUsize::new(0),
            bytes: AtomicUsize::new(0),
        };
        DECODED.take();
        let got = execute_primary_query(&snap, &slab, &req, &prepared)?;
        let projected = DECODED.take();
        assert_eq!(slab.fetches.swap(0, Ordering::Relaxed), 1);
        let projected_bytes = slab.bytes.swap(0, Ordering::Relaxed);
        assert!(projected_bytes > 8192);
        req.projection_expr = None;
        let mut full = execute_primary_query(&snap, &slab, &req, &engine.prepare_query(&req)?)?;
        let decoded = DECODED.take();
        assert_eq!((decoded.total, decoded.inline), (2, 1));
        assert_eq!(slab.fetches.load(Ordering::Relaxed), 1);
        assert_eq!(decoded, projected);
        assert_eq!(slab.bytes.load(Ordering::Relaxed), projected_bytes);
        println!(
            "rows={count} snapshot_kv_bytes={kv_bytes} projected={projected:?} projected_slab_bytes={projected_bytes} full={decoded:?} slab_fetches=1 slab_bytes={}",
            slab.bytes.load(Ordering::Relaxed)
        );
        for item in &mut full.items {
            item.retain(|name, _| name == SORT);
        }
        assert_eq!(got, full);
    }
    Ok(())
}

#[test]
fn pages_match_full_rows_across_expiration_and_filters() -> Result<()> {
    let (_dir, store, engine) = temp_engine("primary-projection")?;
    create(&engine, AttributeType::String)?;
    assert!(engine.query(&request())?.items.is_empty());
    for i in 0..6 {
        insert(&engine, Value::S(format!("wave/{i}")), 20)?;
    }
    let row = keys::row_key(
        ID,
        &TableKey {
            pk: KeyScalar::String("estuary".into()),
            sk: Some(KeyScalar::String("wave/2".into())),
        },
    )?;
    let ctx = WriteContext {
        table_id: ID,
        kind: WriteOpKind::TtlReap,
    };
    engine.bridge.before_write(&ctx)?;
    engine.execute_write_tx(ID, &ctx, |tx| {
        let mut raw = tx.get(&row)?.unwrap();
        mark_row_expired(&mut raw)?;
        tx.put(&row, &raw)
    })?;
    engine.bridge.after_commit(&ctx, store.generation()?)?;

    for forward in [true, false] {
        for projection in ["#s", "#p", "#s, #p", "#s, cargo", "#s.child"] {
            let mut req = request();
            req.scan_index_forward = forward;
            req.projection_expr = Some(projection.into());
            let mut total = 0;
            loop {
                let mut full = engine.query(&QueryReq {
                    projection_expr: None,
                    ..req.clone()
                })?;
                let compiled = engine.prepare_query(&req)?.proj.unwrap();
                for item in &mut full.items {
                    *item = compiled.apply(item)?;
                }
                DECODED.take();
                let projected = engine.query(&req)?;
                assert_eq!(projected, full);
                assert_eq!(DECODED.take().total, full.scanned_count);
                total += projected.scanned_count;
                assert!(total <= 5);
                req.exclusive_start_key = projected.last_evaluated_key;
                if req.exclusive_start_key.is_none() {
                    break;
                }
            }
            assert_eq!(total, 5);
        }
    }
    let mut req = request();
    req.filter = Some(FilterExpr {
        expression: "cargo = :v".into(),
        expr_attr_names: Default::default(),
        expr_attr_values: [(":v".into(), Value::S("absent".into()))].into(),
    });
    let empty = engine.query(&req)?;
    assert!(empty.items.is_empty());
    assert_eq!(empty.scanned_count, 2);
    assert!(empty.last_evaluated_key.is_some());
    assert_eq!(DECODED.take().inline, 2);

    let mut scan = scan_req(ID, 2);
    DECODED.take();
    let mut full = engine.scan(&scan)?;
    let checked = DECODED.take();
    assert_eq!(checked.inline, 2);
    for item in &mut full.items {
        item.retain(|name, _| name == SORT);
    }
    scan.expr_attr_names = req.expr_attr_names;
    scan.projection_expr = req.projection_expr;
    DECODED.take();
    assert_eq!(engine.scan(&scan)?, full);
    assert_eq!(DECODED.take(), checked);
    Ok(())
}

#[test]
fn only_requested_keys_must_have_lossless_encodings() -> Result<()> {
    let (_dir, _store, engine) = temp_engine("numeric-key")?;
    create(&engine, AttributeType::Number)?;
    let number = Value::N("1.2300".into());
    insert(&engine, number.clone(), 20)?;
    let mut req = request();
    DECODED.take();
    assert_eq!(engine.query(&req)?.items[0][SORT], number);
    assert_eq!(DECODED.take().inline, 1);
    req.projection_expr = Some("#p".into());
    assert_eq!(
        engine.query(&req)?.items[0][PART],
        Value::S("estuary".into())
    );
    assert_eq!(DECODED.take().total, 1);
    req.projection_expr = Some("#p, #p".into());
    assert!(engine.query(&req).is_err());
    Ok(())
}

fn assert_checked_error(
    snap: &Snapshot,
    engine: &TableEngine,
    slab: &dyn SlabPort,
    raw: &[u8],
) -> Result<()> {
    let req = request();
    let prepared = engine.prepare_query(&req)?;
    let checked =
        decode_row_from_snapshot_with_limit(snap, slab, raw, prepared.schema.max_item_bytes())
            .unwrap_err();
    for projection_expr in [req.projection_expr.clone(), None] {
        let query = QueryReq {
            projection_expr,
            ..req.clone()
        };
        let error =
            execute_primary_query(snap, slab, &query, &engine.prepare_query(&query)?).unwrap_err();
        assert_eq!(format!("{error:?}"), format!("{checked:?}"));
    }
    Ok(())
}

fn row_key() -> Result<Vec<u8>> {
    keys::row_key(
        ID,
        &TableKey {
            pk: KeyScalar::String("estuary".into()),
            sk: Some(KeyScalar::String("wave".into())),
        },
    )
}

#[test]
fn truncated_inline_item_and_invalid_envelopes_preserve_checked_errors() -> Result<()> {
    use contracts::table::codec::TABLE_WIRE_MAGIC;
    let (_dir, store, engine) = temp_engine("truncated-inline")?;
    create(&engine, AttributeType::String)?;
    insert(&engine, Value::S("wave".into()), 20)?;
    let row = row_key()?;
    let mut truncated = store.snapshot()?.get(&row)?.unwrap().to_vec();
    assert!(truncated[1..].starts_with(TABLE_WIRE_MAGIC));
    truncated.truncate(1 + TABLE_WIRE_MAGIC.len() + 1);
    let mut invalid_magic = truncated.clone();
    invalid_magic[1] ^= 1;
    let cap = contracts::table::codec::frame_cap_for_item_limit(
        engine.prepare_query(&request())?.schema.max_item_bytes(),
    );
    let mut oversized = vec![crate::engine::codec::ROW_TAG_SLAB];
    ExtentPtr::zero((cap + 1) as u32).encode_into(&mut oversized)?;
    let mut scan = scan_req(ID, 2);
    scan.expr_attr_names = request().expr_attr_names;
    scan.projection_expr = request().projection_expr;
    for raw in [
        truncated,
        invalid_magic,
        oversized,
        vec![crate::engine::codec::ROW_TAG_SLAB],
        vec![255],
        vec![],
    ] {
        let ctx = WriteContext {
            table_id: ID,
            kind: WriteOpKind::TtlReap,
        };
        engine.bridge.before_write(&ctx)?;
        engine.execute_write_tx(ID, &ctx, |tx| tx.put(&row, &raw))?;
        engine.bridge.after_commit(&ctx, store.generation()?)?;
        let snap = store.snapshot()?;
        assert_checked_error(&snap, &engine, engine.slab_port().as_ref(), &raw)?;
        assert!(matches!(engine.scan(&scan), Err(Error::Corruption(_))));
    }
    Ok(())
}

#[test]
fn missing_extent_preserves_checked_error() -> Result<()> {
    let (_dir, store, engine) = temp_engine("missing-extent")?;
    create(&engine, AttributeType::String)?;
    insert(&engine, Value::S("wave".into()), 8192)?;
    let snap = store.snapshot()?;
    let raw = snap.get(&row_key()?)?.unwrap();
    let slab = Reads {
        inner: None,
        fetches: AtomicUsize::new(0),
        bytes: AtomicUsize::new(0),
    };
    assert_checked_error(&snap, &engine, &slab, &raw)?;
    assert_eq!(slab.fetches.load(Ordering::Relaxed), 3);
    Ok(())
}

#[test]
fn numeric_partition_does_not_prevent_sort_projection() -> Result<()> {
    let (_dir, _store, engine) = temp_engine("numeric-partition")?;
    let mut schema = simple_schema(ID, "driftArchive", PART, true);
    schema.key_schema.partition_key.kind = AttributeType::Number;
    let sk = schema.key_schema.sort_key.as_mut().unwrap();
    sk.name = SORT.into();
    sk.kind = AttributeType::String;
    engine.create_table(&schema)?;
    let sort = Value::S("fjord".into());
    put(
        &engine,
        ID,
        Item::from([
            (PART.into(), Value::N("1.0".into())),
            (SORT.into(), sort.clone()),
        ]),
    )?;
    let mut req = request();
    req.key_condition
        .expr_attr_values
        .insert(":p".into(), Value::N("1".into()));
    DECODED.take();
    assert_eq!(
        engine.query(&req)?.items,
        vec![Item::from([(SORT.into(), sort)])]
    );
    assert_eq!(DECODED.take().inline, 1);
    Ok(())
}
