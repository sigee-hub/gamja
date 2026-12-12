//! `GJRPC01` 16-byte fixed binary frame header and stream head envelopes.

mod head;
#[cfg(test)]
mod tests;

pub use head::{RequestHead, ResponseHead};

use model::{Error, Result};

/// Fixed 16-byte binary header size for every `GJRPC01` wire frame.
pub const HEADER_BYTES: usize = 16;

/// 4-byte magic prefix (`GJR1` = Gamja RPC v1 wire frame).
pub const MAGIC: [u8; 4] = model::binary::Magic::RpcFrame.as_4();

/// Maximum body payload per single `GJRPC01` frame (16 MiB).
pub const MAX_FRAME_BODY: usize = 16 * 1024 * 1024;

/// Default chunk size when streaming large payloads across `GJRPC01` frames (64 KiB).
pub const STREAM_CHUNK_BYTES: usize = 64 * 1024;

/// Credit window unit size in bytes (4 KiB per credit permit).
pub const CREDIT_UNIT_BYTES: usize = 4096;

/// Default per-connection initial credit window (16 MiB = 4096 * 4 KiB units).
pub const DEFAULT_WINDOW_BYTES: usize = 16 * 1024 * 1024;

pub const QOS_MASK: u8 = 0b0000_0011;
pub const FLAG_RESPONSE: u8 = 1 << 2;
pub const FLAG_ERROR: u8 = 1 << 3;
pub const FLAG_FIN: u8 = 1 << 4;
pub const FLAG_CREDIT: u8 = 1 << 5;
const RESERVED_FLAGS_MASK: u8 = 0b1100_0000;

/// 3-tier deterministic QoS priority class encoded in `GJRPC01` header bits `0..2`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum QosTier {
    /// Quorum consensus, fencing, heartbeats, failover/promote, tree/liveness.
    P0 = 0,
    /// Foreground data/table/vector/filesystem/objects/block/blob/state/catalog/metadata.
    P1 = 1,
    /// Background replication shards, erasure scrub, GC, telemetry, compaction.
    P2 = 2,
}

impl TryFrom<u8> for QosTier {
    type Error = Error;

    fn try_from(value: u8) -> Result<Self> {
        match value & QOS_MASK {
            0 => Ok(Self::P0),
            1 => Ok(Self::P1),
            2 => Ok(Self::P2),
            _ => Err(Error::Corruption("invalid GJRPC01 QoS tier".into())),
        }
    }
}

/// Deterministic `:7000` `GJRPC01` opcodes (`[5]` in 16-byte frame header).
pub mod opcode {
    pub const CREDIT: u8 = 0x00;

    // P0: Consensus / fencing / liveness / admin-promote / tree / control
    pub const QUORUM_REPLICATE: u8 = 0x10;
    pub const QUORUM_FENCE: u8 = 0x11;
    pub const QUORUM_FETCH: u8 = 0x12;
    pub const AGENT_STATUS: u8 = 0x13;
    pub const AGENT_ADMIN: u8 = 0x14;
    pub const CONTROL: u8 = 0x15;
    pub const QUORUM_VOTE: u8 = 0x16;
    pub const PLATFORM_TABLE_OP: u8 = 0x17;
    pub const PLATFORM_TABLE_ENSURE: u8 = 0x18;
    pub const QUORUM_SUPERSEDE: u8 = 0x19;
    pub const QUORUM_STAMP: u8 = 0x1A;

    // P1: Foreground data & metadata planes
    pub const BLOCK: u8 = 0x20;
    pub const BLOCK_READ: u8 = 0x21;
    pub const BLOCK_ADMIN: u8 = 0x22;
    pub const OBJECTS: u8 = 0x23;
    pub const OBJECTS_READ: u8 = 0x24;
    pub const OBJECTS_WRITE: u8 = 0x25;
    pub const OBJECTS_ACTIVATION: u8 = 0x26;
    pub const OBJECTS_CLONE: u8 = 0x27;
    pub const FILES: u8 = 0x28;
    pub const FILES_READ: u8 = 0x29;
    pub const FILES_WRITE: u8 = 0x2A;
    pub const CATALOG: u8 = 0x2C;
    pub const TABLE_OP: u8 = 0x31;
    pub const TABLE_SPLIT: u8 = 0x32;

    // P2: Background scrub / GC / telemetry / vector compaction
    pub const AGENT_TELEMETRY: u8 = 0x45;
    pub const TABLE_ADMIN: u8 = 0x46;

    pub const CUSTOM_PATH: u8 = 0xFF;
}

/// Fixed 16-byte `GJRPC01` binary frame header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrameHeader {
    pub qos: QosTier,
    pub flags: u8,
    pub opcode: u8,
    pub stream_id: u32,
    pub payload_len: u32,
    pub credit_window: u16,
}

impl FrameHeader {
    pub fn new(
        qos: QosTier,
        flags: u8,
        opcode: u8,
        stream_id: u32,
        payload_len: u32,
        credit_window: u16,
    ) -> Result<Self> {
        if (flags & (QOS_MASK | RESERVED_FLAGS_MASK)) != 0 {
            return Err(Error::InvalidArgument("invalid GJRPC01 frame flags".into()));
        }
        if payload_len as usize > MAX_FRAME_BODY {
            return Err(Error::ResourceExhausted(
                "GJRPC01 frame payload exceeds MAX_FRAME_BODY".into(),
            ));
        }
        if (flags & FLAG_CREDIT) != 0 {
            if payload_len != 0 {
                return Err(Error::InvalidArgument(
                    "GJRPC01 credit frame must have empty payload".into(),
                ));
            }
        } else if stream_id == 0 {
            return Err(Error::InvalidArgument(
                "GJRPC01 data frame requires non-zero stream_id".into(),
            ));
        }
        Ok(Self {
            qos,
            flags,
            opcode,
            stream_id,
            payload_len,
            credit_window,
        })
    }

    pub fn credit(credit_window: u16) -> Self {
        Self {
            qos: QosTier::P0,
            flags: FLAG_CREDIT,
            opcode: opcode::CREDIT,
            stream_id: 0,
            payload_len: 0,
            credit_window,
        }
    }

    pub fn encode(&self) -> [u8; HEADER_BYTES] {
        let mut buf = [0u8; HEADER_BYTES];
        buf[0..4].copy_from_slice(&MAGIC);
        buf[4] = (self.qos as u8) | (self.flags & !(QOS_MASK | RESERVED_FLAGS_MASK));
        buf[5] = self.opcode;
        buf[6..10].copy_from_slice(&self.stream_id.to_be_bytes());
        buf[10..14].copy_from_slice(&self.payload_len.to_be_bytes());
        buf[14..16].copy_from_slice(&self.credit_window.to_be_bytes());
        buf
    }

    pub fn decode(raw: &[u8; HEADER_BYTES]) -> Result<Self> {
        if raw[0..4] != MAGIC {
            return Err(Error::Corruption("invalid GJRPC01 frame magic".into()));
        }
        let flags_qos = raw[4];
        if (flags_qos & RESERVED_FLAGS_MASK) != 0 {
            return Err(Error::Corruption(
                "non-zero reserved flags in GJRPC01 header".into(),
            ));
        }
        let qos = QosTier::try_from(flags_qos)?;
        let flags = flags_qos & !QOS_MASK;
        let opcode = raw[5];
        let stream_id = u32::from_be_bytes([raw[6], raw[7], raw[8], raw[9]]);
        let payload_len = u32::from_be_bytes([raw[10], raw[11], raw[12], raw[13]]);
        let credit_window = u16::from_be_bytes([raw[14], raw[15]]);

        if payload_len as usize > MAX_FRAME_BODY {
            return Err(Error::Corruption(
                "GJRPC01 frame payload exceeds MAX_FRAME_BODY".into(),
            ));
        }
        if (flags & FLAG_CREDIT) != 0 {
            if payload_len != 0 {
                return Err(Error::Corruption(
                    "GJRPC01 credit frame carried non-zero payload".into(),
                ));
            }
        } else if stream_id == 0 {
            return Err(Error::Corruption(
                "GJRPC01 RPC frame missing stream_id".into(),
            ));
        }

        Ok(Self {
            qos,
            flags,
            opcode,
            stream_id,
            payload_len,
            credit_window,
        })
    }

    pub fn is_response(&self) -> bool {
        (self.flags & FLAG_RESPONSE) != 0
    }

    pub fn is_error(&self) -> bool {
        (self.flags & FLAG_ERROR) != 0
    }

    pub fn is_fin(&self) -> bool {
        (self.flags & FLAG_FIN) != 0
    }

    pub fn is_credit(&self) -> bool {
        (self.flags & FLAG_CREDIT) != 0
    }
}
