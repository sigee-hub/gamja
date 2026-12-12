//! Exact BatchGet response accounting using the wire encoder.
use super::{TableRpcResponse, Writer, encode_rpc_response, frame_cap_for_item_limit};
use crate::table::{BatchGetReq, BatchGetResp, BatchGetTableItems, Item, MAX_PLATFORM_ITEM_BYTES};
use model::{Error, Result};

/// Count and emit through the same primitive writes. In particular, sizing
/// a large binary attribute must never allocate a second copy of its payload.
pub(crate) trait WireSink {
    fn append_wire(&mut self, bytes: &[u8]);
}
impl WireSink for Vec<u8> {
    fn append_wire(&mut self, bytes: &[u8]) {
        self.extend_from_slice(bytes);
    }
}
impl WireSink for usize {
    fn append_wire(&mut self, bytes: &[u8]) {
        *self += bytes.len();
    }
}

/// Reserve all table headers and the unprocessed suffix before admitting any row.
pub struct BatchGetBudget {
    child: bool,
    overhead: usize,
    capacity: usize,
    remaining: usize,
    suffix: Vec<usize>,
    deferred_bytes: usize,
    stopped: bool,
}

impl BatchGetBudget {
    pub fn new(req: &BatchGetReq, max_item_bytes: usize, limit: usize) -> Result<Self> {
        let limit = limit
            .min(frame_cap_for_item_limit(max_item_bytes))
            .min(req.page_bytes.map_or(usize::MAX, |n| n as usize));
        let empty = BatchGetResp {
            tables: req
                .tables
                .iter()
                .map(|t| BatchGetTableItems {
                    table_id: t.table_id,
                    items: Vec::new(),
                    unprocessed_keys: Vec::new(),
                })
                .collect(),
        };
        let overhead = encode_rpc_response(&TableRpcResponse::BatchGet(empty))?.len();
        let mut buf = 0usize;
        let mut suffix = Vec::new();
        for key in req.tables.iter().flat_map(|t| &t.keys).rev() {
            suffix.push(buf);
            Writer {
                buf: &mut buf,
                max_item_bytes,
            }
            .write_key(key)?;
        }
        if overhead + buf > limit {
            return Err(Error::InvalidArgument(
                "BatchGet deferred keys exceed response size limit".into(),
            ));
        }
        Ok(Self {
            overhead,
            child: req.page_bytes.is_some(),
            capacity: limit - overhead,
            remaining: limit - overhead,
            suffix,
            deferred_bytes: buf,
            stopped: false,
        })
    }

    /// Measure once per distinct projected row, including nested value framing.
    pub fn item_bytes(item: &Item) -> Result<usize> {
        let mut buf = 0usize;
        Writer {
            buf: &mut buf,
            max_item_bytes: MAX_PLATFORM_ITEM_BYTES,
        }
        .write_item(item)?;
        Ok(buf)
    }

    /// Advance exactly one request position. Missing rows cost zero bytes.
    pub fn admit(&mut self, bytes: usize) -> Result<bool> {
        let deferred = self
            .suffix
            .pop()
            .ok_or_else(|| Error::InvalidArgument("unexpected BatchGet occurrence".into()))?;
        if bytes <= self.remaining - deferred && !self.stopped {
            self.deferred_bytes = deferred;
            self.remaining -= bytes;
            return Ok(true);
        }
        if !self.child && (self.used_item_bytes() == 0 || bytes > self.capacity) {
            return Err(Error::InvalidArgument(
                "BatchGet item exceeds response size limit".into(),
            ));
        }
        self.stopped = true;
        Ok(false)
    }

    pub(crate) fn slot_bytes(
        entry: &crate::table::BatchGetTableKeys,
        key: &crate::table::TableKey,
    ) -> Result<usize> {
        let mut bytes = 0usize;
        Writer {
            buf: &mut bytes,
            max_item_bytes: MAX_PLATFORM_ITEM_BYTES,
        }
        .write_batch_entry(entry, std::slice::from_ref(key))?;
        Ok(bytes)
    }

    pub(crate) fn frame_bytes(&self, slots: usize) -> usize {
        // Keys beyond this wave still need their continuation bytes.
        self.remaining + self.overhead - self.suffix[self.suffix.len() - slots]
    }

    pub(crate) fn encoded_len(&self) -> usize {
        self.overhead + self.used_item_bytes() + self.deferred_bytes
    }

    pub fn used_item_bytes(&self) -> usize {
        self.capacity - self.remaining
    }

    pub fn stopped(&self) -> bool {
        self.stopped
    }
}
