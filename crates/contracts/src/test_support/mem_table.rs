//! In-memory `TablePort` + `PartitionDirectoryPort` + `PlatformTableEnsurePort` fake for tests.

use crate::table::{
    AbortTransactReq, AttributeValue, BatchGetReq, BatchGetResp, BatchGetTableItems, BatchWriteOp,
    BatchWriteReq, BatchWriteResp, CommitTransactReq, ConditionExpr, DeleteItemReq, DeleteItemResp,
    EnsurePlatformTablesReply, EnsurePlatformTablesRequest, EnsuredPlatformTable, GetItemReq,
    GetItemResp, Item, KeySchema, MAX_QUERY_LIMIT, PartitionDirectoryPort,
    PartitionDirectorySnapshot, PartitionId, PartitionRange, PlatformTableEnsurePort,
    PrepareTransactReq, PrepareTransactResp, PutItemReq, PutItemResp, QueryReq, QueryResp,
    ReplicaGroupId, ReturnValues, ScanReq, ScanResp, TableId, TableKey, TableMetricsSnapshot,
    TableName, TablePort, TableScanPort, TableSchema, TransactId, TransactWriteAction,
    TransactWriteReq, TransactWriteResp, UpdateExpr, UpdateItemReq, UpdateItemResp, cmp_number_str,
};
use model::{Error, Result, time::now_ms};
use parking_lot::Mutex;
use std::{cmp::Ordering, collections::BTreeMap};

enum PreparedMutation {
    ConditionOnly,
    Put(Item),
    Delete,
}

struct PreparedEntry {
    enc_key: Vec<u8>,
    mutation: PreparedMutation,
}

#[derive(Default)]
struct State {
    next_id: u64,
    schemas: BTreeMap<TableId, TableSchema>,
    names: BTreeMap<String, TableId>,
    rows: BTreeMap<TableId, BTreeMap<Vec<u8>, Item>>,
    row_writes: BTreeMap<TableId, u64>,
    prepared_2pc: BTreeMap<(TableId, PartitionId, TransactId), PreparedEntry>,
    locked_keys: BTreeMap<(TableId, Vec<u8>), TransactId>,
    decided_2pc: BTreeMap<(TableId, PartitionId, TransactId), bool>,
}

/// Thread-safe in-memory [`TablePort`] + [`PartitionDirectoryPort`] + [`PlatformTableEnsurePort`] fake.
#[derive(Default)]
pub struct MemTable {
    state: Mutex<State>,
}

impl MemTable {
    pub fn new() -> Self {
        Self::default()
    }

    /// Count row writes, including a write followed by a delete of the same row.
    pub fn row_write_count(&self, table_id: TableId) -> u64 {
        self.state
            .lock()
            .row_writes
            .get(&table_id)
            .copied()
            .unwrap_or(0)
    }

    pub fn create_table(&self, schema: &TableSchema) -> Result<()> {
        schema.validate()?;
        let mut st = self.state.lock();
        if st.schemas.contains_key(&schema.id) || st.names.contains_key(&schema.name) {
            return Err(Error::Conflict("table already exists".into()));
        }
        st.next_id = st.next_id.max(schema.id.get());
        st.names.insert(schema.name.clone(), schema.id);
        st.schemas.insert(schema.id, schema.clone());
        st.rows.insert(schema.id, BTreeMap::new());
        Ok(())
    }
}

fn encode_item_key(schema: &TableSchema, item: &Item) -> Result<Vec<u8>> {
    let key = TableKey::from_item(item, &schema.key_schema)?;
    key.encode_composite_key()
}

fn encode_table_key(schema: &TableSchema, key: &TableKey) -> Result<Vec<u8>> {
    key.validate()?;
    let _ = key
        .pk
        .to_attribute_value()
        .as_key_scalar(schema.key_schema.partition_key.kind)?;
    match (&schema.key_schema.sort_key, &key.sk) {
        (Some(sk_attr), Some(sk)) => {
            let _ = sk.to_attribute_value().as_key_scalar(sk_attr.kind)?;
        }
        (None, None) => {}
        _ => return Err(Error::InvalidArgument("table key sort key mismatch".into())),
    }
    key.encode_composite_key()
}

fn from_item_with_key_schema(item: &Item, ks: &KeySchema) -> Result<TableKey> {
    TableKey::from_item(item, ks)
}

fn extract_attr<'a>(
    item: &'a Item,
    raw_name: &str,
    names: &BTreeMap<String, String>,
) -> Option<&'a AttributeValue> {
    let name = names.get(raw_name).map(String::as_str).unwrap_or(raw_name);
    item.get(name)
}

fn resolve_name<'a>(raw: &'a str, names: &'a BTreeMap<String, String>) -> &'a str {
    names.get(raw).map(String::as_str).unwrap_or(raw)
}

fn cmp_attr(a: &AttributeValue, b: &AttributeValue) -> Option<Ordering> {
    match (a, b) {
        (AttributeValue::S(x), AttributeValue::S(y)) => Some(x.cmp(y)),
        (AttributeValue::B(x), AttributeValue::B(y)) => Some(x.cmp(y)),
        (AttributeValue::N(x), AttributeValue::N(y)) => cmp_number_str(x, y).ok(),
        (AttributeValue::Bool(x), AttributeValue::Bool(y)) => Some(x.cmp(y)),
        (AttributeValue::Null, AttributeValue::Null) => Some(Ordering::Equal),
        _ => None,
    }
}

fn eval_expr_text(
    expr: &str,
    item: Option<&Item>,
    names: &BTreeMap<String, String>,
    values: &BTreeMap<String, AttributeValue>,
) -> Result<bool> {
    let tokens = tokenize(expr);
    let mut pos = 0usize;
    let empty = Item::new();
    let row = item.unwrap_or(&empty);
    let out = parse_or(&tokens, &mut pos, row, names, values)?;
    if pos != tokens.len() {
        return Err(Error::InvalidArgument(
            format!("unexpected token '{}' in MemTable expr", tokens[pos]).into(),
        ));
    }
    Ok(out)
}

fn tokenize(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if matches!(b, b'(' | b')' | b',' | b'=' | b'+' | b'-') {
            out.push((b as char).to_string());
            i += 1;
            continue;
        }
        if b == b'<' || b == b'>' {
            if i + 1 < bytes.len() && (bytes[i + 1] == b'=' || (b == b'<' && bytes[i + 1] == b'>'))
            {
                out.push(s[i..i + 2].to_owned());
                i += 2;
            } else {
                out.push((b as char).to_string());
                i += 1;
            }
            continue;
        }
        let start = i;
        while i < bytes.len()
            && !bytes[i].is_ascii_whitespace()
            && !matches!(
                bytes[i],
                b'(' | b')' | b',' | b'=' | b'<' | b'>' | b'+' | b'-'
            )
        {
            i += 1;
        }
        out.push(s[start..i].to_owned());
    }
    out
}

fn parse_or(
    toks: &[String],
    pos: &mut usize,
    item: &Item,
    names: &BTreeMap<String, String>,
    values: &BTreeMap<String, AttributeValue>,
) -> Result<bool> {
    let mut lhs = parse_and(toks, pos, item, names, values)?;
    while *pos < toks.len() && toks[*pos].eq_ignore_ascii_case("OR") {
        *pos += 1;
        let rhs = parse_and(toks, pos, item, names, values)?;
        lhs = lhs || rhs;
    }
    Ok(lhs)
}

fn parse_and(
    toks: &[String],
    pos: &mut usize,
    item: &Item,
    names: &BTreeMap<String, String>,
    values: &BTreeMap<String, AttributeValue>,
) -> Result<bool> {
    let mut lhs = parse_not(toks, pos, item, names, values)?;
    while *pos < toks.len() && toks[*pos].eq_ignore_ascii_case("AND") {
        *pos += 1;
        let rhs = parse_not(toks, pos, item, names, values)?;
        lhs = lhs && rhs;
    }
    Ok(lhs)
}

fn parse_not(
    toks: &[String],
    pos: &mut usize,
    item: &Item,
    names: &BTreeMap<String, String>,
    values: &BTreeMap<String, AttributeValue>,
) -> Result<bool> {
    if *pos < toks.len() && toks[*pos].eq_ignore_ascii_case("NOT") {
        *pos += 1;
        return Ok(!parse_not(toks, pos, item, names, values)?);
    }
    parse_primary(toks, pos, item, names, values)
}

fn expect_tok(toks: &[String], pos: &mut usize, expected: &str) -> Result<()> {
    if *pos < toks.len() && toks[*pos] == expected {
        *pos += 1;
        Ok(())
    } else {
        Err(Error::InvalidArgument(
            format!("expected '{expected}' in MemTable expr").into(),
        ))
    }
}

fn resolve_val<'a>(
    tok: &str,
    values: &'a BTreeMap<String, AttributeValue>,
) -> Result<&'a AttributeValue> {
    values
        .get(tok)
        .ok_or_else(|| Error::InvalidArgument(format!("missing expr value '{tok}'").into()))
}

fn parse_primary(
    toks: &[String],
    pos: &mut usize,
    item: &Item,
    names: &BTreeMap<String, String>,
    values: &BTreeMap<String, AttributeValue>,
) -> Result<bool> {
    if *pos >= toks.len() {
        return Err(Error::InvalidArgument(
            "unexpected end of MemTable expr".into(),
        ));
    }
    let tok = &toks[*pos];
    if tok == "(" {
        *pos += 1;
        let v = parse_or(toks, pos, item, names, values)?;
        expect_tok(toks, pos, ")")?;
        return Ok(v);
    }
    if tok.eq_ignore_ascii_case("attribute_exists") {
        *pos += 1;
        expect_tok(toks, pos, "(")?;
        let attr = &toks[*pos];
        *pos += 1;
        expect_tok(toks, pos, ")")?;
        return Ok(extract_attr(item, attr, names).is_some());
    }
    if tok.eq_ignore_ascii_case("attribute_not_exists") {
        *pos += 1;
        expect_tok(toks, pos, "(")?;
        let attr = &toks[*pos];
        *pos += 1;
        expect_tok(toks, pos, ")")?;
        return Ok(extract_attr(item, attr, names).is_none());
    }
    if tok.eq_ignore_ascii_case("attribute_type") {
        *pos += 1;
        expect_tok(toks, pos, "(")?;
        let attr = &toks[*pos];
        *pos += 1;
        expect_tok(toks, pos, ",")?;
        let kind_tok = &toks[*pos];
        *pos += 1;
        expect_tok(toks, pos, ")")?;
        let Some(val) = extract_attr(item, attr, names) else {
            return Ok(false);
        };
        let AttributeValue::S(code) = resolve_val(kind_tok, values)? else {
            return Err(Error::InvalidArgument(
                "attribute_type second argument must be a string type code".into(),
            ));
        };
        return Ok(matches!(
            (val, code.as_str()),
            (AttributeValue::S(_), "S")
                | (AttributeValue::N(_), "N")
                | (AttributeValue::B(_), "B")
                | (AttributeValue::Bool(_), "BOOL")
                | (AttributeValue::Null, "NULL")
                | (AttributeValue::L(_), "L")
                | (AttributeValue::M(_), "M")
                | (AttributeValue::Ss(_), "SS")
                | (AttributeValue::Ns(_), "NS")
                | (AttributeValue::Bs(_), "BS")
                | (AttributeValue::V(_), "V")
                | (AttributeValue::SparseVector(_), "SV")
                | (AttributeValue::MultiVector(_), "MV")
        ));
    }
    if tok.eq_ignore_ascii_case("begins_with") {
        *pos += 1;
        expect_tok(toks, pos, "(")?;
        let attr = &toks[*pos];
        *pos += 1;
        expect_tok(toks, pos, ",")?;
        let val_tok = &toks[*pos];
        *pos += 1;
        expect_tok(toks, pos, ")")?;
        let val = resolve_val(val_tok, values)?;
        return Ok(match (extract_attr(item, attr, names), val) {
            (Some(AttributeValue::S(a)), AttributeValue::S(p)) => a.starts_with(p),
            (Some(AttributeValue::B(a)), AttributeValue::B(p)) => a.starts_with(p),
            _ => false,
        });
    }
    let attr = &toks[*pos];
    *pos += 1;
    if *pos >= toks.len() {
        return Err(Error::InvalidArgument(
            "incomplete predicate in MemTable expr".into(),
        ));
    }
    let op = &toks[*pos];
    if op.eq_ignore_ascii_case("BETWEEN") {
        *pos += 1;
        let lo = resolve_val(&toks[*pos], values)?;
        *pos += 1;
        if !toks
            .get(*pos)
            .is_some_and(|t| t.eq_ignore_ascii_case("AND"))
        {
            return Err(Error::InvalidArgument("expected AND in BETWEEN".into()));
        }
        *pos += 1;
        let hi = resolve_val(&toks[*pos], values)?;
        *pos += 1;
        let Some(lhs) = extract_attr(item, attr, names) else {
            return Ok(false);
        };
        return Ok(matches!(
            (cmp_attr(lhs, lo), cmp_attr(lhs, hi)),
            (
                Some(Ordering::Greater | Ordering::Equal),
                Some(Ordering::Less | Ordering::Equal)
            )
        ));
    }
    *pos += 1;
    let rhs = resolve_val(&toks[*pos], values)?;
    *pos += 1;
    let Some(lhs) = extract_attr(item, attr, names) else {
        return Ok(op == "<>");
    };
    let cmp = cmp_attr(lhs, rhs);
    Ok(match op.as_str() {
        "=" => cmp == Some(Ordering::Equal),
        "<>" => cmp != Some(Ordering::Equal),
        "<" => cmp == Some(Ordering::Less),
        "<=" => matches!(cmp, Some(Ordering::Less | Ordering::Equal)),
        ">" => cmp == Some(Ordering::Greater),
        ">=" => matches!(cmp, Some(Ordering::Greater | Ordering::Equal)),
        other => {
            return Err(Error::InvalidArgument(
                format!("unsupported comparator '{other}'").into(),
            ));
        }
    })
}

fn check_condition(cond: Option<&ConditionExpr>, item: Option<&Item>) -> Result<()> {
    let Some(c) = cond else {
        return Ok(());
    };
    if !eval_expr_text(&c.expression, item, &c.expr_attr_names, &c.expr_attr_values)? {
        return Err(Error::Conflict("conditional check failed".into()));
    }
    Ok(())
}

fn parse_i128(v: &AttributeValue) -> Result<i128> {
    match v {
        AttributeValue::N(s) => s
            .parse::<i128>()
            .map_err(|_| Error::InvalidArgument("MemTable ADD requires integer N".into())),
        _ => Err(Error::InvalidArgument(
            "MemTable arithmetic requires N".into(),
        )),
    }
}

fn apply_update_expr(
    schema: &TableSchema,
    key: &TableKey,
    existing: Option<&Item>,
    update: &UpdateExpr,
) -> Result<Item> {
    let mut item = existing.cloned().unwrap_or_else(|| {
        let mut base = Item::new();
        base.insert(
            schema.key_schema.partition_key.name.clone(),
            key.pk.to_attribute_value(),
        );
        if let (Some(sk_attr), Some(sk_val)) = (&schema.key_schema.sort_key, &key.sk) {
            base.insert(sk_attr.name.clone(), sk_val.to_attribute_value());
        }
        base
    });
    let toks = tokenize(&update.expression);
    let mut i = 0;
    let mut mode = "";
    while i < toks.len() {
        let t = toks[i].as_str();
        if t.eq_ignore_ascii_case("SET")
            || t.eq_ignore_ascii_case("REMOVE")
            || t.eq_ignore_ascii_case("ADD")
        {
            mode = match t.to_ascii_uppercase().as_str() {
                "SET" => "SET",
                "REMOVE" => "REMOVE",
                _ => "ADD",
            };
            i += 1;
            continue;
        }
        if t == "," {
            i += 1;
            continue;
        }
        match mode {
            "SET" => {
                let target = resolve_name(&toks[i], &update.expr_attr_names).to_owned();
                i += 1;
                expect_tok(&toks, &mut i, "=")?;
                let val = if toks
                    .get(i)
                    .is_some_and(|s| s.eq_ignore_ascii_case("if_not_exists"))
                {
                    i += 1;
                    expect_tok(&toks, &mut i, "(")?;
                    let src = resolve_name(&toks[i], &update.expr_attr_names);
                    i += 1;
                    expect_tok(&toks, &mut i, ",")?;
                    let fallback = resolve_val(&toks[i], &update.expr_attr_values)?.clone();
                    i += 1;
                    expect_tok(&toks, &mut i, ")")?;
                    let base = item.get(src).cloned().unwrap_or(fallback);
                    if i < toks.len() && (toks[i] == "+" || toks[i] == "-") {
                        let sign = if toks[i] == "+" { 1i128 } else { -1 };
                        i += 1;
                        let delta = parse_i128(resolve_val(&toks[i], &update.expr_attr_values)?)?;
                        i += 1;
                        AttributeValue::N((parse_i128(&base)? + sign * delta).to_string())
                    } else {
                        base
                    }
                } else {
                    let base = if toks[i].starts_with(':') {
                        resolve_val(&toks[i], &update.expr_attr_values)?.clone()
                    } else {
                        let src = resolve_name(&toks[i], &update.expr_attr_names);
                        item.get(src).cloned().ok_or_else(|| {
                            Error::InvalidArgument("missing SET operand attribute".into())
                        })?
                    };
                    i += 1;
                    if i < toks.len() && (toks[i] == "+" || toks[i] == "-") {
                        let sign = if toks[i] == "+" { 1i128 } else { -1 };
                        i += 1;
                        let delta = parse_i128(resolve_val(&toks[i], &update.expr_attr_values)?)?;
                        i += 1;
                        AttributeValue::N((parse_i128(&base)? + sign * delta).to_string())
                    } else {
                        base
                    }
                };
                item.insert(target, val);
            }
            "ADD" => {
                let target = resolve_name(&toks[i], &update.expr_attr_names).to_owned();
                i += 1;
                let delta = parse_i128(resolve_val(&toks[i], &update.expr_attr_values)?)?;
                i += 1;
                let cur = match item.get(&target) {
                    Some(v) => parse_i128(v)?,
                    None => 0,
                };
                item.insert(target, AttributeValue::N((cur + delta).to_string()));
            }
            "REMOVE" => {
                let target = resolve_name(&toks[i], &update.expr_attr_names).to_owned();
                i += 1;
                item.remove(&target);
            }
            _ => {
                return Err(Error::InvalidArgument(
                    "unsupported update clause in MemTable".into(),
                ));
            }
        }
    }
    Ok(item)
}

fn project_item(item: Item, projection: Option<&str>, names: &BTreeMap<String, String>) -> Item {
    let Some(expr) = projection else {
        return item;
    };
    let mut out = Item::new();
    for raw in expr.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let name = resolve_name(raw, names);
        if let Some(val) = item.get(name) {
            out.insert(name.to_owned(), val.clone());
        }
    }
    out
}

fn return_val_item(mode: ReturnValues, old: Option<&Item>, new: Option<&Item>) -> Option<Item> {
    match mode {
        ReturnValues::None => None,
        ReturnValues::AllOld | ReturnValues::UpdatedOld => old.cloned(),
        ReturnValues::AllNew | ReturnValues::UpdatedNew => new.cloned(),
    }
}

fn query_rows(
    schema: &TableSchema,
    rows: &BTreeMap<Vec<u8>, Item>,
    req: &QueryReq,
) -> Result<QueryResp> {
    let key_schema = match &req.index_name {
        None => &schema.key_schema,
        Some(idx) => schema
            .gsis
            .iter()
            .find(|g| &g.name == idx)
            .map(|g| &g.key_schema)
            .or_else(|| {
                schema.lsis.iter().find(|l| &l.name == idx).map(|l| {
                    let _ = l;
                    &schema.key_schema
                })
            })
            .ok_or_else(|| Error::InvalidArgument("unknown index name".into()))?,
    };
    let mut keyed: Vec<(Vec<u8>, TableKey, TableKey, &Item)> = Vec::new();
    for item in rows.values() {
        let Ok(idx_key) = from_item_with_key_schema(item, key_schema) else {
            continue;
        };
        if !eval_expr_text(
            &req.key_condition.expression,
            Some(item),
            &req.key_condition.expr_attr_names,
            &req.key_condition.expr_attr_values,
        )? {
            continue;
        }
        let encoded = idx_key.encode_composite_key()?;
        let base_key = from_item_with_key_schema(item, &schema.key_schema)?;
        let mut sort_key = encoded;
        sort_key.extend_from_slice(&base_key.encode_composite_key()?);
        keyed.push((sort_key, idx_key, base_key, item));
    }
    keyed.sort_by(|a, b| a.0.cmp(&b.0));
    if !req.scan_index_forward {
        keyed.reverse();
    }
    let start_after = match &req.exclusive_start_key {
        Some(k) => Some(k.encode_composite_key()?),
        None => None,
    };
    let mut started = start_after.is_none();
    let mut items = Vec::new();
    let mut last_evaluated_key = None;
    let mut scanned_count = 0;
    let limit = req.limit.min(MAX_QUERY_LIMIT);
    let is_secondary = req.index_name.is_some();
    for (_, idx_key, base_key, item) in keyed {
        if !started {
            let base_enc = base_key.encode_composite_key()?;
            let matched = start_after.as_deref() == Some(base_enc.as_slice())
                || (is_secondary
                    && start_after.as_deref() == Some(idx_key.encode_composite_key()?.as_slice()));
            if matched {
                started = true;
            }
            continue;
        }
        if scanned_count >= limit {
            break;
        }
        scanned_count += 1;
        last_evaluated_key = Some(if is_secondary { idx_key } else { base_key });
        if let Some(filter) = &req.filter
            && !eval_expr_text(
                &filter.expression,
                Some(item),
                &filter.expr_attr_names,
                &filter.expr_attr_values,
            )?
        {
            continue;
        }
        items.push(project_item(
            item.clone(),
            req.projection_expr.as_deref(),
            &req.expr_attr_names,
        ));
    }
    if scanned_count < limit {
        last_evaluated_key = None;
    }
    Ok(QueryResp {
        items,
        last_evaluated_key,
        scanned_count,
    })
}

impl TablePort for MemTable {
    fn put_item(&self, req: &PutItemReq) -> Result<PutItemResp> {
        let mut st = self.state.lock();
        let schema = st
            .schemas
            .get(&req.table_id)
            .cloned()
            .ok_or(Error::NotFound)?;
        req.validate_with_limit(schema.max_item_bytes())?;
        let enc_key = encode_item_key(&schema, &req.item)?;
        let rows = st.rows.get_mut(&req.table_id).ok_or(Error::NotFound)?;
        let old = rows.get(&enc_key).cloned();
        check_condition(req.condition.as_ref(), old.as_ref())?;
        rows.insert(enc_key, req.item.clone());
        *st.row_writes.entry(req.table_id).or_default() += 1;
        Ok(PutItemResp {
            attributes: return_val_item(req.return_values, old.as_ref(), Some(&req.item)),
        })
    }

    fn get_item(&self, req: &GetItemReq) -> Result<GetItemResp> {
        req.validate()?;
        let st = self.state.lock();
        let schema = st.schemas.get(&req.table_id).ok_or(Error::NotFound)?;
        let enc_key = encode_table_key(schema, &req.key)?;
        let item = st
            .rows
            .get(&req.table_id)
            .and_then(|r| r.get(&enc_key))
            .cloned()
            .map(|it| project_item(it, req.projection_expr.as_deref(), &req.expr_attr_names));
        Ok(GetItemResp { item })
    }

    fn update_item(&self, req: &UpdateItemReq) -> Result<UpdateItemResp> {
        let mut st = self.state.lock();
        let schema = st
            .schemas
            .get(&req.table_id)
            .cloned()
            .ok_or(Error::NotFound)?;
        req.validate_with_limit(schema.max_item_bytes())?;
        let enc_key = encode_table_key(&schema, &req.key)?;
        let rows = st.rows.get_mut(&req.table_id).ok_or(Error::NotFound)?;
        let old = rows.get(&enc_key).cloned();
        check_condition(req.condition.as_ref(), old.as_ref())?;
        let next = apply_update_expr(&schema, &req.key, old.as_ref(), &req.update)?;
        rows.insert(enc_key, next.clone());
        *st.row_writes.entry(req.table_id).or_default() += 1;
        Ok(UpdateItemResp {
            attributes: return_val_item(req.return_values, old.as_ref(), Some(&next)),
        })
    }

    fn delete_item(&self, req: &DeleteItemReq) -> Result<DeleteItemResp> {
        req.validate()?;
        let mut st = self.state.lock();
        let schema = st
            .schemas
            .get(&req.table_id)
            .cloned()
            .ok_or(Error::NotFound)?;
        let enc_key = encode_table_key(&schema, &req.key)?;
        let rows = st.rows.get_mut(&req.table_id).ok_or(Error::NotFound)?;
        let old = rows.get(&enc_key).cloned();
        check_condition(req.condition.as_ref(), old.as_ref())?;
        rows.remove(&enc_key);
        *st.row_writes.entry(req.table_id).or_default() += 1;
        Ok(DeleteItemResp {
            attributes: return_val_item(req.return_values, old.as_ref(), None),
        })
    }

    fn query(&self, req: &QueryReq) -> Result<QueryResp> {
        req.validate()?;
        let st = self.state.lock();
        let schema = st.schemas.get(&req.table_id).ok_or(Error::NotFound)?;
        let rows = st.rows.get(&req.table_id).ok_or(Error::NotFound)?;
        query_rows(schema, rows, req)
    }

    fn batch_get(&self, req: &BatchGetReq) -> Result<BatchGetResp> {
        req.validate()?;
        let st = self.state.lock();
        let mut tables = Vec::with_capacity(req.tables.len());
        for entry in &req.tables {
            let schema = st.schemas.get(&entry.table_id).ok_or(Error::NotFound)?;
            let rows = st.rows.get(&entry.table_id).ok_or(Error::NotFound)?;
            let mut items = Vec::new();
            for key in &entry.keys {
                let enc = encode_table_key(schema, key)?;
                if let Some(item) = rows.get(&enc) {
                    items.push(project_item(
                        item.clone(),
                        entry.projection_expr.as_deref(),
                        &entry.expr_attr_names,
                    ));
                }
            }
            tables.push(BatchGetTableItems {
                table_id: entry.table_id,
                items,
                unprocessed_keys: Vec::new(),
            });
        }
        Ok(BatchGetResp { tables })
    }

    fn batch_write(&self, req: &BatchWriteReq) -> Result<BatchWriteResp> {
        let mut st = self.state.lock();
        for entry in &req.tables {
            let schema = st
                .schemas
                .get(&entry.table_id)
                .cloned()
                .ok_or(Error::NotFound)?;
            for op in &entry.ops {
                match op {
                    BatchWriteOp::Put(item) => {
                        let enc = encode_item_key(&schema, item)?;
                        st.rows
                            .get_mut(&entry.table_id)
                            .ok_or(Error::NotFound)?
                            .insert(enc, item.clone());
                    }
                    BatchWriteOp::Delete(key) => {
                        let enc = encode_table_key(&schema, key)?;
                        st.rows
                            .get_mut(&entry.table_id)
                            .ok_or(Error::NotFound)?
                            .remove(&enc);
                    }
                }
                *st.row_writes.entry(entry.table_id).or_default() += 1;
            }
        }
        Ok(BatchWriteResp {
            unprocessed: Vec::new(),
        })
    }

    fn transact_write(&self, req: &TransactWriteReq) -> Result<TransactWriteResp> {
        let mut st = self.state.lock();
        let snapshot = st.rows.clone();
        for action in &req.items {
            match action {
                TransactWriteAction::ConditionCheck {
                    table_id,
                    key,
                    condition,
                } => {
                    let schema = st.schemas.get(table_id).ok_or(Error::NotFound)?;
                    let enc = encode_table_key(schema, key)?;
                    let existing = st.rows.get(table_id).and_then(|r| r.get(&enc));
                    if let Err(err) = check_condition(Some(condition), existing) {
                        st.rows = snapshot;
                        return Err(err);
                    }
                }
                TransactWriteAction::Put {
                    table_id,
                    item,
                    condition,
                } => {
                    let schema = st.schemas.get(table_id).cloned().ok_or(Error::NotFound)?;
                    let enc = encode_item_key(&schema, item)?;
                    let rows = st.rows.get_mut(table_id).ok_or(Error::NotFound)?;
                    if let Err(err) = check_condition(condition.as_ref(), rows.get(&enc)) {
                        st.rows = snapshot;
                        return Err(err);
                    }
                    rows.insert(enc, item.clone());
                    *st.row_writes.entry(*table_id).or_default() += 1;
                }
                TransactWriteAction::Update {
                    table_id,
                    key,
                    update,
                    condition,
                } => {
                    let schema = st.schemas.get(table_id).cloned().ok_or(Error::NotFound)?;
                    let enc = encode_table_key(&schema, key)?;
                    let rows = st.rows.get_mut(table_id).ok_or(Error::NotFound)?;
                    let old = rows.get(&enc).cloned();
                    if let Err(err) = check_condition(condition.as_ref(), old.as_ref()) {
                        st.rows = snapshot;
                        return Err(err);
                    }
                    let next = apply_update_expr(&schema, key, old.as_ref(), update)?;
                    rows.insert(enc, next);
                    *st.row_writes.entry(*table_id).or_default() += 1;
                }
                TransactWriteAction::Delete {
                    table_id,
                    key,
                    condition,
                } => {
                    let schema = st.schemas.get(table_id).cloned().ok_or(Error::NotFound)?;
                    let enc = encode_table_key(&schema, key)?;
                    let rows = st.rows.get_mut(table_id).ok_or(Error::NotFound)?;
                    if let Err(err) = check_condition(condition.as_ref(), rows.get(&enc)) {
                        st.rows = snapshot;
                        return Err(err);
                    }
                    rows.remove(&enc);
                    *st.row_writes.entry(*table_id).or_default() += 1;
                }
            }
        }
        Ok(TransactWriteResp {
            committed_at_ms: now_ms(),
        })
    }

    fn prepare_transact_item(&self, req: &PrepareTransactReq) -> Result<PrepareTransactResp> {
        let table_id = req.action.table_id();
        let tx_key = (table_id, req.partition_id, req.tx_id);
        let mut st = self.state.lock();
        if let Some(&committed) = st.decided_2pc.get(&tx_key) {
            return if committed {
                Ok(PrepareTransactResp { prepared: true })
            } else {
                Err(Error::Conflict(
                    "transaction conflict: transaction already aborted".into(),
                ))
            };
        }
        if st.prepared_2pc.contains_key(&tx_key) {
            return Ok(PrepareTransactResp { prepared: true });
        }
        let schema = st.schemas.get(&table_id).cloned().ok_or(Error::NotFound)?;
        let (enc_key, mutation) = match &req.action {
            TransactWriteAction::ConditionCheck { key, condition, .. } => {
                let enc = encode_table_key(&schema, key)?;
                let existing = st.rows.get(&table_id).and_then(|r| r.get(&enc));
                check_condition(Some(condition), existing)?;
                (enc, PreparedMutation::ConditionOnly)
            }
            TransactWriteAction::Put {
                item, condition, ..
            } => {
                let enc = encode_item_key(&schema, item)?;
                let existing = st.rows.get(&table_id).and_then(|r| r.get(&enc));
                check_condition(condition.as_ref(), existing)?;
                (enc, PreparedMutation::Put(item.clone()))
            }
            TransactWriteAction::Update {
                key,
                update,
                condition,
                ..
            } => {
                let enc = encode_table_key(&schema, key)?;
                let existing = st.rows.get(&table_id).and_then(|r| r.get(&enc)).cloned();
                check_condition(condition.as_ref(), existing.as_ref())?;
                let next = apply_update_expr(&schema, key, existing.as_ref(), update)?;
                (enc, PreparedMutation::Put(next))
            }
            TransactWriteAction::Delete { key, condition, .. } => {
                let enc = encode_table_key(&schema, key)?;
                let existing = st.rows.get(&table_id).and_then(|r| r.get(&enc));
                check_condition(condition.as_ref(), existing)?;
                (enc, PreparedMutation::Delete)
            }
        };
        if let Some(&holder) = st.locked_keys.get(&(table_id, enc_key.clone()))
            && holder != req.tx_id
        {
            return Err(Error::Conflict(
                "transaction conflict: item locked by another 2PC transaction".into(),
            ));
        }
        st.locked_keys
            .insert((table_id, enc_key.clone()), req.tx_id);
        st.prepared_2pc
            .insert(tx_key, PreparedEntry { enc_key, mutation });
        Ok(PrepareTransactResp { prepared: true })
    }

    fn commit_transact(&self, req: &CommitTransactReq) -> Result<()> {
        let tx_key = (req.table_id, req.partition_id, req.tx_id);
        let mut st = self.state.lock();
        if let Some(&committed) = st.decided_2pc.get(&tx_key) {
            return if committed {
                Ok(())
            } else {
                Err(Error::Conflict(
                    "transaction conflict: transaction already aborted".into(),
                ))
            };
        }
        if let Some(entry) = st.prepared_2pc.remove(&tx_key) {
            let rows = st.rows.get_mut(&req.table_id).ok_or(Error::NotFound)?;
            match entry.mutation {
                PreparedMutation::ConditionOnly => {}
                PreparedMutation::Put(item) => {
                    rows.insert(entry.enc_key.clone(), item);
                    *st.row_writes.entry(req.table_id).or_default() += 1;
                }
                PreparedMutation::Delete => {
                    rows.remove(&entry.enc_key);
                    *st.row_writes.entry(req.table_id).or_default() += 1;
                }
            }
            st.locked_keys.remove(&(req.table_id, entry.enc_key));
            st.decided_2pc.insert(tx_key, true);
        }
        Ok(())
    }

    fn abort_transact(&self, req: &AbortTransactReq) -> Result<()> {
        let tx_key = (req.table_id, req.partition_id, req.tx_id);
        let mut st = self.state.lock();
        if let Some(&committed) = st.decided_2pc.get(&tx_key) {
            return if committed {
                Err(Error::Conflict(
                    "transaction conflict: transaction already committed".into(),
                ))
            } else {
                Ok(())
            };
        }
        if let Some(entry) = st.prepared_2pc.remove(&tx_key) {
            st.locked_keys.remove(&(req.table_id, entry.enc_key));
        }
        st.decided_2pc.insert(tx_key, false);
        Ok(())
    }

    fn table_metrics(&self, table_id: TableId) -> Result<TableMetricsSnapshot> {
        let st = self.state.lock();
        let rows = st.rows.get(&table_id).ok_or(Error::NotFound)?;
        Ok(TableMetricsSnapshot {
            table_id,
            item_count: rows.len() as u64,
            ..TableMetricsSnapshot::default()
        })
    }
}

impl TableScanPort for MemTable {
    fn scan(&self, req: &ScanReq) -> Result<ScanResp> {
        req.validate()?;
        let st = self.state.lock();
        let schema = st.schemas.get(&req.table_id).ok_or(Error::NotFound)?;
        let rows = st.rows.get(&req.table_id).ok_or(Error::NotFound)?;
        let start_after = match &req.exclusive_start_key {
            Some(k) => Some(k.encode_composite_key()?),
            None => None,
        };
        let mut started = start_after.is_none();
        let mut items = Vec::new();
        let mut last_evaluated_key = None;
        let limit = req.limit.min(MAX_QUERY_LIMIT);
        for (enc, item) in rows {
            if !started {
                if start_after.as_deref() == Some(enc.as_slice()) {
                    started = true;
                }
                continue;
            }
            if let Some(filter) = &req.filter
                && !eval_expr_text(
                    &filter.expression,
                    Some(item),
                    &filter.expr_attr_names,
                    &filter.expr_attr_values,
                )?
            {
                continue;
            }
            last_evaluated_key = Some(TableKey::from_item(item, &schema.key_schema)?);
            items.push(project_item(
                item.clone(),
                req.projection_expr.as_deref(),
                &req.expr_attr_names,
            ));
            if items.len() >= limit {
                break;
            }
        }
        if items.len() < limit {
            last_evaluated_key = None;
        }
        let count = items.len();
        Ok(ScanResp {
            items,
            last_evaluated_key,
            scanned_count: count,
        })
    }
}

impl PartitionDirectoryPort for MemTable {
    fn get_table_schema(&self, table_id: TableId) -> Result<TableSchema> {
        self.state
            .lock()
            .schemas
            .get(&table_id)
            .cloned()
            .ok_or(Error::NotFound)
    }

    fn get_table_schema_by_name(&self, name: &TableName) -> Result<TableSchema> {
        let st = self.state.lock();
        let id = st.names.get(name.as_str()).ok_or(Error::NotFound)?;
        st.schemas.get(id).cloned().ok_or(Error::NotFound)
    }

    fn get_directory(&self, table_id: TableId) -> Result<PartitionDirectorySnapshot> {
        Ok(PartitionDirectorySnapshot {
            table_id,
            epoch: 1,
            partitions: vec![PartitionRange {
                id: PartitionId(1),
                table_id,
                start_key: Vec::new(),
                end_key: None,
                group_id: ReplicaGroupId([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
                epoch: 1,
            }],
        })
    }

    fn route_key(&self, table_id: TableId, _pk_bytes: &[u8]) -> Result<PartitionRange> {
        Ok(PartitionRange {
            id: PartitionId(1),
            table_id,
            start_key: Vec::new(),
            end_key: None,
            group_id: ReplicaGroupId([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
            epoch: 1,
        })
    }

    fn is_platform_managed_table(&self, table_id: TableId) -> Option<bool> {
        self.state
            .lock()
            .schemas
            .get(&table_id)
            .map(|s| s.is_platform_managed())
    }
}

impl PlatformTableEnsurePort for MemTable {
    fn ensure_platform_tables(
        &self,
        req: &EnsurePlatformTablesRequest,
    ) -> Result<EnsurePlatformTablesReply> {
        req.validate()?;
        let mut st = self.state.lock();
        let mut ensured = Vec::with_capacity(req.tables.len());
        for spec in &req.tables {
            if let Some(&id) = st.names.get(&spec.name) {
                let existing = st.schemas.get(&id).ok_or(Error::NotFound)?;
                if !spec.matches_existing(existing) {
                    return Err(Error::Conflict("conflicting platform table schema".into()));
                }
                ensured.push(EnsuredPlatformTable {
                    table_id: id,
                    name: existing.name.clone(),
                    service: spec.service,
                    created: false,
                });
            } else {
                st.next_id = st.next_id.saturating_add(1).max(1);
                let id = TableId(st.next_id);
                let schema = spec.to_table_schema(id, now_ms())?;
                st.names.insert(schema.name.clone(), id);
                st.schemas.insert(id, schema.clone());
                st.rows.insert(id, BTreeMap::new());
                ensured.push(EnsuredPlatformTable {
                    table_id: id,
                    name: schema.name,
                    service: spec.service,
                    created: true,
                });
            }
        }
        Ok(EnsurePlatformTablesReply { tables: ensured })
    }
}
