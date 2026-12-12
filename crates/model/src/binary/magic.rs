//! Compile-time unique registry of all Gamja on-disk and wire binary magic headers.
#![forbid(unsafe_code)]

macro_rules! define_magics {
    (
        $(
            $(#[$meta:meta])*
            $variant:ident => $bytes:literal
        ),+ $(,)?
    ) => {
        /// Single source of truth for every Gamja on-disk and wire binary magic header.
        ///
        /// A `const` assertion proves at compile time that no two variants in [`Magic::ALL`]
        /// share identical bytes and that no variant is empty.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub enum Magic {
            $(
                $(#[$meta])*
                $variant,
            )+
        }

        impl Magic {
            /// Every registered Gamja binary magic header in declaration order.
            pub const ALL: &'static [Self] = &[$(Self::$variant),+];

            /// Exact on-disk or wire byte slice for this magic header.
            pub const fn as_bytes(self) -> &'static [u8] {
                match self {
                    $(Self::$variant => $bytes,)+
                }
            }
        }
    };
}

define_magics! {
    // --- Volume storage format & journal (crates/volume) ---
    /// Volume device superblock header (`crates/volume/src/format/mod.rs`).
    VolumeDevice => b"GAMJAV01",
    /// Volume root checkpoint page (`crates/volume/src/format/mod.rs`).
    VolumeRoot => b"GAMJAR01",
    /// Volume witness control page (`crates/volume/src/format/mod.rs`).
    VolumeWitness => b"GAMJAW01",
    /// Volume active-set control page (`crates/volume/src/format/mod.rs`).
    VolumeActive => b"GAMJAA01",
    /// Volume segment header (`crates/volume/src/format/mod.rs`).
    VolumeSegment => b"GAMJAS01",
    /// Volume device-replacement transition record (`crates/volume/src/format/transition.rs`).
    VolumeTransition => b"GAMJAM01",
    /// Volume space-allocator bitmap page (`crates/volume/src/space/mod.rs`).
    VolumeSpaceBitmap => b"GAMJAB01",
    /// Volume B+Tree page header (`crates/volume/src/tree/codec.rs`).
    VolumeTreePage => b"GAMJAT02",
    /// Volume overlay write-ahead log file header (`crates/volume/src/transaction/overlay_wal.rs`).
    VolumeOverlayWal => b"GAMJAWAL",
    /// Volume overlay write-ahead log frame header (`crates/volume/src/transaction/overlay_wal.rs`).
    VolumeOverlayWalFrame => b"OWAL",
    /// Volume packed journal log header (`crates/volume/src/journal/mod.rs`).
    VolumeJournalLog => b"GJPACK03",
    /// Volume journal segment header (`crates/volume/src/journal/segments.rs`).
    VolumeJournalSegment => b"GJSEG001",
    /// Volume journal record header (`crates/volume/src/journal/format.rs`).
    VolumeJournalRecord => b"GJREC002",
    /// Volume journal COW slot-override record (`crates/volume/src/journal/override_slot.rs`).
    VolumeJournalSlotOverride => b"GJSOV001",
    /// Volume local approval decision journal record (`crates/volume/src/journal/approval/replay/mod.rs`).
    VolumeApprovalDecision => b"GJA1",
    /// Volume replicated approval decision journal record (`crates/volume/src/journal/approval/replay/mod.rs`).
    VolumeApprovalReplicated => b"GJA2",
    /// Volume replicated approval leadership barrier mutation (`crates/volume/src/journal/approval/replay/mod.rs`).
    VolumeApprovalBarrier => b"GJB1",
    /// Volume self-contained 4-region block container superblock (`crates/volume/src/block_container/layout.rs`).
    VolumeBlockSuperblock => b"GJBKSB01",
    /// Volume self-contained embedded ring WAL header (`crates/volume/src/block_container/ring_wal.rs`).
    VolumeRingWalHeader => b"GJBRWL01",
    /// Volume self-contained embedded ring WAL frame (`crates/volume/src/block_container/ring_wal.rs`).
    VolumeRingWalFrame => b"GJBRWF01",
    /// Volume self-contained slab slot index (`crates/volume/src/block_container/slab_region.rs`).
    VolumeSlabIndex => b"GJBIDX01",

    // --- KV storage encoding (crates/kv) ---
    /// Native KV namespace prefix (`crates/kv/src/encoding/mod.rs`).
    KvNamespace => b"KV01",
    /// Native KV table registry record (`crates/kv/src/encoding/mod.rs`).
    KvTableRegistry => b"KVT1",

    // --- Shared domain contracts (crates/contracts) ---
    /// Auto-RAG policy sealed binary record (`crates/contracts/src/auto_rag/codec/policy.rs`).
    AutoRagPolicy => b"GJRAGP01",
    /// Auto-RAG stats sealed binary record (`crates/contracts/src/auto_rag/codec/stats.rs`).
    AutoRagStats => b"GJRAGS01",
    /// Auto-RAG chunk-index sealed binary record (`crates/contracts/src/auto_rag/codec/index.rs`).
    AutoRagIndex => b"GJRAGI01",
    /// Auto-RAG DLQ entry sealed binary record (`crates/contracts/src/auto_rag/codec/dlq.rs`).
    AutoRagDlqEntry => b"GJRAGD01",
    /// Auto-RAG DLQ full record sealed binary frame (`crates/contracts/src/auto_rag/codec/dlq.rs`).
    AutoRagDlqRecord => b"GJRAGR01",
    /// Auto-RAG bucket auto-index job state sealed binary record (`crates/contracts/src/auto_rag/codec/job.rs`).
    AutoRagJob => b"GJRAGJ01",
    /// Auto-RAG bucket table creation intent.
    AutoRagCreation => b"GJRAGC01",
    /// Auto-RAG key-ordered document metadata sealed binary record (`crates/contracts/src/auto_rag/codec/job.rs`).
    AutoRagDoc => b"GJRAGM01",
    /// Table catalog generation metadata sealed binary record (`crates/contracts/src/table/schema/table_def.rs`).
    TableGeneration => b"GJTG0001",
    /// Branch overlay receipt-tagged value prefix (`crates/contracts/src/branch.rs`).
    BranchReceipt => b"\x82BR_RCPT\0",
    /// S3 object binary metadata header (`crates/contracts/src/object_meta.rs`).
    S3Metadata => b"GAMJA_S3_META\0",
    /// Table binary wire framing header (`crates/contracts/src/table/codec/mod.rs`).
    TableWire => b"GJTB01",
    /// Table KV Tier 1 approval mutation tag (`crates/contracts/src/table/mod.rs`).
    TableKvMutation => b"TKV1",
    /// SlabFabric inline content-addressed extent pointer (`crates/contracts/src/slab.rs`).
    SlabExtentPtr => b"GSX1",

    // --- Branch & Objects (crates/branch, crates/objects) ---
    /// Branch reference sealed binary frame (`crates/branch/src/codec.rs`).
    BranchRef => b"GJBR01",
    /// Branch object record header (`crates/objects/src/branch_codec.rs`).
    BranchObjectRecord => b"\x82BROBJ1\0",
    /// Durable commit-time S3 object-event outbox record (`crates/contracts/src/s3_events/codec.rs`).
    S3ObjectEvent => b"GJS3EV01",

    // --- Vector indexes (crates/vector) ---
    /// Sparse BM25 block-max WAND posting block (`crates/vector/src/sparse/codec.rs`).
    VectorSparseBlock => b"GJSBLK01",
    /// Sparse BM25 posting list (`crates/vector/src/sparse/codec.rs`).
    VectorSparseList => b"GJSLST01",
    /// Sparse BM25 WAND index (`crates/vector/src/sparse/codec.rs`).
    VectorSparseIndex => b"GJSIDX01",
    /// SPFresh posting list frame (`crates/vector/src/spfresh/mod.rs`).
    VectorSpfreshPosting => b"GJSPFR01",
    /// SPFresh centroid directory frame (`crates/vector/src/spfresh/mod.rs`).
    VectorSpfreshDirectory => b"GJSPCD01",

    // --- Replication & Erasure (crates/replication) ---
    /// Replication catchup log frame (`crates/replication/src/catchup/mod.rs`).
    ReplicationCatchupFrame => b"GJCL0001",
    /// Replication metadata sealed frame (`crates/replication/src/state/mod.rs`).
    ReplicationMeta => b"RPM1",
    /// Replication pending shard-delete sealed frame (`crates/replication/src/state/mod.rs`).
    ReplicationPendingDelete => b"RPD1",
    /// SlabFabric 64 MiB shard slab segment file header (`crates/replication/src/slab/format.rs`).
    SlabSegmentHeader => b"GJSLAB01",
    /// SlabFabric 64 KiB stripe header (`crates/replication/src/slab/format.rs`).
    SlabStripeHeader => b"GJSTRP01",
    /// SlabFabric unified metadata WAL frame header (`crates/replication/src/slab/wal.rs`).
    SlabMetaWal => b"GJSMWAL1",

    // --- Table engine (crates/table) ---
    /// Table manifest record (`crates/table/src/engine/codec/meta.rs`).
    TableManifest => b"GJVM01",
    /// Table split state record (`crates/table/src/engine/codec/meta.rs`).
    TableSplit => b"GJSP01",
    /// Table counters record (`crates/table/src/engine/codec/meta.rs`).
    TableCounters => b"GJCT01",
    /// Table platform schema migration state record (`crates/table/src/engine/platform_migration/specs.rs`).
    TablePlatformMigration => b"GJPM01",
    /// Table 2PC lock record (`crates/table/src/engine/codec/tx_cdc.rs`).
    TableLockRecord => b"GJTL01",
    /// Table CDC record (`crates/table/src/engine/codec/tx_cdc.rs`).
    TableCdcRecord => b"GJCD01",
    /// Table stream generation metadata (`crates/table/src/engine/stream_gen.rs`).
    TableStreamGenerations => b"GJSG01",
    /// Table hybrid multi-vector document record (`crates/table/src/engine/hybrid/codec/multivec.rs`).
    TableMultivecDoc => b"GJMV01",
    /// Table hybrid payload document record (`crates/table/src/engine/hybrid/codec/payload.rs`).
    TablePayloadDoc => b"GJPD01",
    /// Table hybrid sparse index metadata record (`crates/table/src/engine/hybrid/codec/sparse.rs`).
    TableSparseMeta => b"GJSM01",
    /// Table hybrid sparse document record (`crates/table/src/engine/hybrid/codec/sparse.rs`).
    TableSparseDoc => b"GJSD01",
    /// Table hybrid sparse bucket record (`crates/table/src/engine/hybrid/codec/sparse.rs`).
    TableSparseBucket => b"GJSB01",
    /// Table cold sparse manifest sealed frame (`crates/table/src/engine/hybrid/codec/sparse.rs`).
    TableColdSparse => b"GJSCS2",
    /// Table split snapshot header (`crates/table/src/engine/split.rs`).
    TableSplitSnapshot => b"GJSPL1",
    /// Table 2PC request-hash domain header (`crates/table/src/engine/tx_2pc.rs`).
    TableTxReqHash => b"GJTXH1",
    /// Table cold vector tiering manifest sealed frame (`crates/table/src/engine/vector_tiering/codec.rs`).
    TableColdVectorManifest => b"GJSCV2",

    // --- Pool, backup, projection, telemetry (crates/pool) ---
    /// Pool backup bundle file header (`crates/pool/src/backup/mod.rs`).
    PoolBackupBundle => b"GJBK0001",
    /// Pool WORM lock sealed frame (`crates/pool/src/backup/worm/codec.rs`).
    PoolWormLock => b"WML1",
    /// Pool WORM snapshot header sealed frame (`crates/pool/src/backup/worm/codec.rs`).
    PoolWormSnapshot => b"WMS1",
    /// Pool WORM object entry sealed frame (`crates/pool/src/backup/worm/codec.rs`).
    PoolWormObject => b"WMO1",
    /// Pool object journal Tier 1 approval mutation tag (`crates/pool/src/objects/journal/mod.rs`).
    PoolObjectJournal => b"OBJ2",
    /// Pool S3 approval descriptor v2 format stamp (`crates/pool/src/objects/journal/migration.rs`).
    PoolS3DescriptorV2Stamp => b"GJSDV2ST",
    /// Pool block Tier 1 approval mutation tag (`crates/pool/src/block/approval/record.rs`).
    PoolBlockApproval => b"BLK1",
    /// Pool block Tier 1 approval sector reference header (`crates/pool/src/block/approval/record.rs`).
    PoolBlockApprovalRef => b"BAR1",
    /// Pool files Tier 1 approval mutation tag (`crates/pool/src/owner/files_approval/range.rs`).
    PoolFilesApproval => b"NFS2",
    /// Pool multi-shard Tier 1 approval routing envelope (`crates/contracts/src/replication/quorum.rs`).
    PoolShardRoute => b"GJS1",
    /// Pool native blob stage v2 shared-manifest record (`crates/pool/src/blob/format.rs`).
    PoolBlobStageV2 => b"NBS2",
    /// Pool GC mark bitmap page header (`crates/pool/src/gc/mark/mod.rs`).
    PoolGcMarkPage => b"GCMARK01",
    /// Pool projection reference sealed frame (`crates/pool/src/projection/keys.rs`).
    PoolProjectionRef => b"GJPREF01",
    /// Pool projection inode entry header (`crates/pool/src/projection/keys.rs`).
    PoolProjectionInode => b"PRJI1",
    /// Pool telemetry ring file header (`crates/pool/src/telemetry_ring.rs`).
    PoolTelemetryRingHeader => b"GJTRING1",
    /// Pool telemetry ring record header (`crates/pool/src/telemetry_ring.rs`).
    PoolTelemetryRecord => b"TR01",
    /// Pool telemetry rollup bucket sealed frame (`crates/pool/src/telemetry_rollup/types.rs`).
    PoolTelemetryRollupBucket => b"TRB1",
    /// Pool telemetry ring rollup envelope sealed frame (`crates/pool/src/telemetry_rollup/types.rs`).
    PoolTelemetryRingEnvelope => b"TRE1",
    /// Pool MicroStore durable shard route pin (`crates/pool/src/microstore/routing.rs`).
    PoolMicroStoreRoute => b"GJMSR1",

    // --- Auth & NFS state (crates/auth, crates/nfs) ---
    /// Auth authority master key record (`crates/auth/src/records/mod.rs`).
    AuthMasterKey => b"AUTHK001",
    /// NFS native state persistence header (`crates/nfs/src/state/persistence.rs`).
    NfsStatePersistence => b"GAMJAP01",
    /// NFS principal handoff token header (`crates/nfs/src/state/handoff/{encode,decode}.rs`).
    NfsHandoff => b"GAMJAH02",
    /// NFS control record v1 header (`crates/nfs/src/state/control.rs`).
    NfsControlV1 => b"GAMJAN01",
    /// NFS control record v2 header (`crates/nfs/src/state/control.rs`).
    NfsControlV2 => b"GAMJAN02",

    // --- Transport & RPC wire (crates/transport) ---
    /// Transport RPC multiplexed frame header (`crates/transport/src/rpc/frame/mod.rs`).
    RpcFrame => b"GJR1",
    /// Transport RPC request envelope header (`crates/transport/src/wire/mod.rs`).
    RpcRequest => b"GJRPCREQ",
    /// Transport RPC response envelope header (`crates/transport/src/wire/mod.rs`).
    RpcResponse => b"GJRPCRSP",
    /// Transport RPC stream envelope header (`crates/transport/src/wire/mod.rs`).
    RpcStream => b"GJRPCSTM",
    /// Transport `:7000` binary files-stream `FilesError` trailer frame (`crates/transport/src/wire/files.rs`).
    FilesStreamError => b"GJFE01",
    /// Transport table split wire payload header (`crates/transport/src/wire/table.rs`).
    TransportTableSplitWire => b"GJTBS1",
    /// Branch control `:7000` RPC wire header (`crates/contracts/src/branch_rpc.rs`).
    BranchRpcWire => b"GJBRW1",
    /// Table branch `:7000` RPC wire header (`crates/contracts/src/table/branch_rpc.rs`).
    BranchTableRpcWire => b"GJBTW1",
    /// Projection `:7000` RPC wire header (`crates/contracts/src/projection_rpc.rs`).
    ProjectionRpcWire => b"GJPRW1",
    /// Auto-RAG `:7000` RPC wire header (`crates/contracts/src/auto_rag/rpc.rs`).
    AutoRagRpcWire => b"GJRGW1",
    /// Shield `:7000` RPC wire header (`crates/contracts/src/shield/rpc.rs`).
    ShieldRpcWire => b"GJSHW1",
    /// Live CloudEvents `:7000` RPC wire header (`crates/contracts/src/events/live_ring.rs`).
    LiveEventsRpcWire => b"GJEVW1",
    /// Shield quarantine record sealed binary frame (`crates/contracts/src/shield/codec.rs`).
    ShieldQuarantineRecord => b"GJSHQ1",

    // --- Control-plane binary wire (crates/contracts/src/controller/binary_codec) ---
    /// Control-plane batched heartbeat request (`crates/contracts/src/controller/binary_codec/heartbeat.rs`).
    CtrlHeartbeatBatchReq => b"GJCHBQ",
    /// Control-plane batched heartbeat reply (`crates/contracts/src/controller/binary_codec/heartbeat.rs`).
    CtrlHeartbeatBatchRep => b"GJCHBP",
    /// Control-plane watch topology delta request (`crates/contracts/src/controller/binary_codec/delta.rs`).
    CtrlWatchDeltaReq => b"GJCWDQ",
    /// Control-plane watch topology delta reply (`crates/contracts/src/controller/binary_codec/delta.rs`).
    CtrlWatchDeltaRep => b"GJCWDP",
    /// Control-plane aggregated liveness delta request (`crates/contracts/src/controller/binary_codec/delta.rs`).
    CtrlLivenessDeltaReq => b"GJCLDQ",
    /// Control-plane aggregated liveness delta reply (`crates/contracts/src/controller/binary_codec/delta.rs`).
    CtrlLivenessDeltaRep => b"GJCLDP",

    // --- SQS message queue engine & RPC wire (crates/contracts, crates/sqs) ---
    /// SQS internal `:7000` RPC binary wire framing header (`crates/contracts/src/sqs/codec.rs`).
    SqsWire => b"GJSQ01",
    /// SQS cell WAL/overlay message record header (`crates/sqs/src/cell/codec.rs`).
    SqsCellRecord => b"GJSQC1",

    // --- RDB distributed MVCC SQL engine & RPC wire (crates/contracts, crates/rdb) ---
    /// RDB internal `:7000` `/v1/rdb/*` RPC binary wire framing header (`crates/contracts/src/rdb/codec.rs`).
    RdbRpcV1 => b"GJRDB1",
    /// RDB compact schema-positional binary tuple record header (`crates/rdb/src/storage/tuple.rs`).
    RdbTupleV1 => b"GJRDT1",
    /// RDB sealed binary catalog record header (`crates/rdb/src/catalog/codec.rs`).
    RdbCatalogV1 => b"GJRDC1",
    /// RDB sealed transactional SQS outbox record header (`crates/rdb/src/mvcc/outbox.rs`).
    RdbOutboxV1 => b"GJRDO1",

    // --- MSA binaries (apps/controller, apps/csi) ---
    /// Controller catchup log frame header (`apps/controller/src/store/catchup.rs`).
    ControllerCatchupFrame => b"GJCC0001",
    /// Controller command Tier 1 approval mutation tag (`apps/controller/src/store/mod.rs`).
    ControllerCommandMutation => b"CTL1",
    /// CSI kernel block-map persistence header (`apps/csi/src/kernel_map.rs`).
    CsiBlockMap => b"GJBLKMAP",

    // --- Placement (crates/placement) ---
    /// Published owner witness sealed binary record (`crates/placement/src/publication.rs`).
    PlacementOwnerWitness => b"GJPOW001",

    // --- Identity & Vault/KMS (crates/id-vault) ---
    /// Sealed AEAD envelope stored in `_gamja.vault.*` (`crates/id-vault/src/crypto.rs`).
    IdVaultSealedEnvelope => b"GJIVE01",
    /// Self-identifying AWS KMS ciphertext envelope (`crates/id-vault/src/crypto.rs`).
    IdVaultKmsCiphertext => b"GJIVK01",
}

impl Magic {
    /// Byte length of this magic header.
    pub const fn len(self) -> usize {
        self.as_bytes().len()
    }

    /// Always `false`; enforced by compile-time assertion.
    pub const fn is_empty(self) -> bool {
        self.as_bytes().is_empty()
    }

    /// Return this magic header as a fixed-size `[u8; N]` array at compile time.
    ///
    /// Panics at compile time (when evaluated in `const`) or runtime if `self.len() != N`.
    pub const fn as_array<const N: usize>(self) -> [u8; N] {
        let bytes = self.as_bytes();
        assert!(bytes.len() == N, "Gamja binary Magic byte length mismatch");
        let mut out = [0u8; N];
        let mut i = 0;
        while i < N {
            out[i] = bytes[i];
            i += 1;
        }
        out
    }

    /// Fixed-size 4-byte representation for 4-byte magics.
    pub const fn as_4(self) -> [u8; 4] {
        self.as_array::<4>()
    }

    /// Fixed-size 5-byte representation for 5-byte magics.
    pub const fn as_5(self) -> [u8; 5] {
        self.as_array::<5>()
    }

    /// Fixed-size 6-byte representation for 6-byte magics.
    pub const fn as_6(self) -> [u8; 6] {
        self.as_array::<6>()
    }

    /// Fixed-size 8-byte representation for 8-byte magics.
    pub const fn as_8(self) -> [u8; 8] {
        self.as_array::<8>()
    }
}

const fn bytes_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0;
    while i < a.len() {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    true
}

// Compile-time proof: every Magic in Magic::ALL is non-empty and pairwise unique.
const _: () = {
    let mut i = 0;
    while i < Magic::ALL.len() {
        assert!(
            !Magic::ALL[i].as_bytes().is_empty(),
            "empty Gamja binary magic constant detected at compile time"
        );
        let mut j = i + 1;
        while j < Magic::ALL.len() {
            assert!(
                !bytes_eq(Magic::ALL[i].as_bytes(), Magic::ALL[j].as_bytes()),
                "duplicate Gamja binary magic constant detected at compile time"
            );
            j += 1;
        }
        i += 1;
    }
};

#[cfg(test)]
mod tests {
    use super::Magic;
    use std::collections::HashSet;

    #[test]
    fn registry_is_pairwise_unique_and_non_empty() {
        let mut seen_bytes: HashSet<&'static [u8]> = HashSet::with_capacity(Magic::ALL.len());
        let mut seen_variants: HashSet<Magic> = HashSet::with_capacity(Magic::ALL.len());
        for &magic in Magic::ALL {
            assert!(!magic.is_empty(), "{magic:?} must be non-empty");
            assert!(
                seen_variants.insert(magic),
                "duplicate Magic variant {magic:?} in Magic::ALL"
            );
            assert!(
                seen_bytes.insert(magic.as_bytes()),
                "duplicate byte sequence for {magic:?}"
            );
        }
        assert_eq!(Magic::ALL.len(), 122);
    }

    #[test]
    fn fixed_array_helpers_match_slice_bytes() {
        assert_eq!(&Magic::SlabExtentPtr.as_4(), b"GSX1");
        assert_eq!(&Magic::PoolProjectionInode.as_5(), b"PRJI1");
        assert_eq!(&Magic::BranchRef.as_6(), b"GJBR01");
        assert_eq!(&Magic::VolumeDevice.as_8(), b"GAMJAV01");
        assert_eq!(Magic::S3Metadata.as_bytes(), b"GAMJA_S3_META\0");
        assert_eq!(Magic::BranchReceipt.as_bytes(), b"\x82BR_RCPT\0");
    }
}
