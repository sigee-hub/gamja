//! Request-wide admission and ordered reassembly over partition-scoped TablePorts.
//! A one-key table entry is the wire slot for an occurrence: even a miss returns
//! an empty slot. Never inspect projected attributes to infer a slot's identity.
use super::{
    BatchGetReq, BatchGetResp, BatchGetTableItems, BatchGetTableKeys, Item, TableId, TableKey,
    TablePort, codec::BatchGetBudget, is_partition_moved_error,
};
use model::Error;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

pub trait BatchRoute {
    type Target: Ord;
    type Failure;
    fn error(error: Error) -> Self::Failure;
    fn target(&self, table: TableId, key: &TableKey) -> Result<Self::Target, Self::Failure>;
    fn port(&self, target: Self::Target) -> Result<Arc<dyn TablePort>, Self::Failure>;
    fn refresh(&self, table: TableId) -> Result<(), Self::Failure>;
}

#[derive(Clone, Copy)]
struct Slot<'a> {
    table: usize,
    entry: &'a BatchGetTableKeys,
    key: &'a TableKey,
}

impl Slot<'_> {
    fn request(self) -> BatchGetTableKeys {
        BatchGetTableKeys {
            table_id: self.entry.table_id,
            keys: vec![self.key.clone()],
            consistent_read: self.entry.consistent_read,
            projection_expr: self.entry.projection_expr.clone(),
            expr_attr_names: self.entry.expr_attr_names.clone(),
        }
    }
}

enum Outcome {
    Ready(Option<Item>, usize),
    Deferred,
}

struct Page {
    indices: Vec<usize>,
    port: Arc<dyn TablePort>,
    request: BatchGetReq,
    grant: usize,
}

impl Page {
    fn fetch(self) -> (Self, model::Result<BatchGetResp>) {
        let result = self.port.batch_get(&self.request);
        (self, result)
    }

    fn unpack(&self, response: BatchGetResp, out: &mut [Outcome]) -> model::Result<usize> {
        if response.tables.len() != self.indices.len() {
            return Err(Error::backend_message("BatchGet slot count mismatch"));
        }
        let mut budget =
            BatchGetBudget::new(&self.request, super::MAX_PLATFORM_ITEM_BYTES, self.grant)?;
        for ((&index, expected), mut row) in self
            .indices
            .iter()
            .zip(&self.request.tables)
            .zip(response.tables)
        {
            if row.table_id != expected.table_id || row.items.len() > 1 {
                return Err(Error::backend_message("invalid BatchGet occurrence"));
            }
            if !row.unprocessed_keys.is_empty() {
                if row.unprocessed_keys != expected.keys || !row.items.is_empty() {
                    return Err(Error::backend_message("invalid BatchGet continuation"));
                }
                break;
            }
            let item = row.items.pop();
            let bytes = item_size(&item)?;
            if !budget.admit(bytes)? {
                return Err(Error::backend_message("BatchGet exceeded reserved page"));
            }
            out[index] = Outcome::Ready(item, bytes);
        }
        Ok(budget.encoded_len())
    }
}

fn item_size(item: &Option<Item>) -> model::Result<usize> {
    item.as_ref()
        .map(BatchGetBudget::item_bytes)
        .transpose()
        .map(Option::unwrap_or_default)
}

struct Wave<'a, R> {
    routes: &'a R,
    slots: &'a [Slot<'a>],
    max_item_bytes: usize,
}

impl<R: BatchRoute> Wave<'_, R> {
    // Build all grants before dispatch. When even the continuation would not
    // fit a share, leave those slots pending for the next (smaller) wave.
    fn fetch(
        &self,
        indices: &[usize],
        credits: usize,
        retry: bool,
        out: &mut [Outcome],
    ) -> Result<usize, R::Failure> {
        let mut groups: BTreeMap<R::Target, Vec<usize>> = BTreeMap::new();
        for &i in indices {
            let slot = self.slots[i];
            groups
                .entry(self.routes.target(slot.entry.table_id, slot.key)?)
                .or_default()
                .push(i);
        }
        let grant = credits / groups.len();
        let mut jobs = Vec::new();
        for (target, indices) in groups {
            let request = BatchGetReq {
                page_bytes: Some(grant as u32),
                tables: indices.iter().map(|&i| self.slots[i].request()).collect(),
            };
            if BatchGetBudget::new(&request, self.max_item_bytes, grant).is_err() {
                continue;
            }
            jobs.push(Page {
                indices,
                port: self.routes.port(target)?,
                request,
                grant,
            });
        }
        let results = if jobs.len() <= 1 {
            jobs.into_iter().map(Page::fetch).collect()
        } else {
            model::exec::global_fanout_pool()
                .map(jobs, Page::fetch)
                .map_err(R::error)?
        };
        let mut moved = Vec::new();
        let mut refresh = BTreeSet::new();
        let mut live = 0;
        let mut returned = 0;
        for (page, result) in results {
            match result {
                Ok(response) => live += page.unpack(response, out).map_err(R::error)?,
                Err(e) if retry && is_partition_moved_error(&e) => {
                    returned += page.grant;
                    for i in page.indices {
                        refresh.insert(self.slots[i].entry.table_id);
                        moved.push(i);
                    }
                }
                Err(e) => return Err(R::error(e)),
            }
        }
        if !moved.is_empty() {
            for table in refresh {
                self.routes.refresh(table)?;
            }
            live += self.fetch(&moved, returned, false, out)?;
        }
        Ok(live)
    }
}

#[derive(Debug)]
pub struct BatchProgress {
    /// Number of occurrences consumed, including misses.
    pub processed: usize,
    /// Encoded bytes of retained items plus concurrently outstanding reply
    /// frames, including their headers and continuation keys. Not allocator RSS.
    pub peak_live_bytes: usize,
}

/// Admit an ordered prefix. The sink may stop earlier for a protocol-specific
/// encoding ceiling. The return value counts processed keys, including misses.
pub fn visit<R: BatchRoute>(
    req: &BatchGetReq,
    max_item_bytes: usize,
    limit: usize,
    routes: &R,
    mut sink: impl FnMut(usize, Option<Item>) -> Result<bool, R::Failure>,
) -> Result<BatchProgress, R::Failure> {
    req.validate().map_err(R::error)?;
    let mut budget = BatchGetBudget::new(req, max_item_bytes, limit).map_err(R::error)?;
    let slots: Vec<_> = req
        .tables
        .iter()
        .enumerate()
        .flat_map(|(table, entry)| entry.keys.iter().map(move |key| Slot { table, entry, key }))
        .collect();
    // Splitting into ordinal slots repeats projection metadata. Bound the
    // encoded requests before copying names, leaving room for schema fences.
    let costs = slots
        .iter()
        .map(|slot| BatchGetBudget::slot_bytes(slot.entry, slot.key))
        .collect::<model::Result<Vec<_>>>()
        .map_err(R::error)?;
    let wave = Wave {
        routes,
        slots: &slots,
        max_item_bytes,
    };
    let mut peak = budget.encoded_len();
    let mut pos = 0;
    let mut single = false;
    while pos < slots.len() {
        let mut end = pos + 1;
        if !single {
            let mut available = super::codec::frame_cap_for_item_limit(max_item_bytes) / 2;
            available = available.saturating_sub(costs[pos]);
            while end < slots.len() && costs[end] <= available {
                available -= costs[end];
                end += 1;
            }
        }
        let indices: Vec<_> = (pos..end).collect();
        let mut results: Vec<_> = (0..end).map(|_| Outcome::Deferred).collect();
        let live = wave.fetch(
            &indices,
            budget.frame_bytes(indices.len()),
            true,
            &mut results,
        )?;
        peak = peak.max(budget.used_item_bytes() + live);
        let start = pos;
        for outcome in results.into_iter().skip(start) {
            let Outcome::Ready(item, bytes) = outcome else {
                break;
            };
            if !budget.admit(bytes).map_err(R::error)? || !sink(slots[pos].table, item)? {
                return Ok(BatchProgress {
                    processed: pos,
                    peak_live_bytes: peak.max(budget.encoded_len()),
                });
            }
            pos += 1;
        }
        // Release all speculative results before lending the whole remaining
        // balance to a blocked head. A successful wave always advances.
        if pos == start && (single || indices.len() == 1) {
            if pos == 0 && req.page_bytes.is_none() {
                return Err(R::error(Error::InvalidArgument(
                    "BatchGet item exceeds response size limit or made no progress".into(),
                )));
            }
            break;
        }
        single = pos < end;
    }
    Ok(BatchProgress {
        processed: pos,
        peak_live_bytes: peak.max(budget.encoded_len()),
    })
}

pub fn collect<R: BatchRoute>(
    req: &BatchGetReq,
    max_item_bytes: usize,
    routes: &R,
) -> Result<(BatchGetResp, BatchProgress), R::Failure> {
    let mut tables: Vec<_> = req
        .tables
        .iter()
        .map(|entry| BatchGetTableItems {
            table_id: entry.table_id,
            items: Vec::new(),
            unprocessed_keys: Vec::new(),
        })
        .collect();
    let progress = visit(req, max_item_bytes, usize::MAX, routes, |table, item| {
        if let Some(item) = item {
            tables[table].items.push(item);
        }
        Ok(true)
    })?;
    let mut processed = progress.processed;
    for (entry, table) in req.tables.iter().zip(&mut tables) {
        let n = processed.min(entry.keys.len());
        processed -= n;
        table.unprocessed_keys.extend_from_slice(&entry.keys[n..]);
    }
    Ok((BatchGetResp { tables }, progress))
}
