//! Persistent TCP/mTLS client implementing Tier 1 `QuorumReplica`.

use super::wire as repl_wire;
use crate::client::{ClientConfig, Connection};
use contracts::controller::{VoteReply, VoteRequest};
use contracts::replication::{
    FetchLogReply, FetchLogRequest, QuorumReplica, ReadFenceReply, ReadFenceRequest, ReplicaId,
    ReplicateReply, ReplicatedBatch, StampDescriptorFormatReply, StampDescriptorFormatRequest,
    SupersedeDescriptorsReply, SupersedeDescriptorsRequest,
};
use model::{Error, Result};

/// Persistent, authenticated peer client implementing Tier 1 [`QuorumReplica`]
/// over loopback or direct mTLS.
#[derive(Clone)]
pub struct ReplicationClient {
    replica: ReplicaId,
    connection: Connection,
}

impl ReplicationClient {
    /// Construct a [`ReplicationClient`] wrapping a pooled [`Connection`].
    pub(crate) fn from_connection(replica: ReplicaId, connection: Connection) -> Result<Self> {
        replica.validate()?;
        Ok(Self {
            replica,
            connection,
        })
    }

    /// Connect to a loopback-only plaintext replication peer (rejects non-loopback).
    pub fn with_config(replica: ReplicaId, config: ClientConfig) -> Result<Self> {
        replica.validate()?;
        Ok(Self {
            replica,
            connection: Connection::replication_peer(config, None)?,
        })
    }

    /// Connect to a replication peer authenticated with mutual TLS and Bearer token.
    pub fn with_tls(
        replica: ReplicaId,
        config: ClientConfig,
        server_ca_pem: &[u8],
        client_certificate_pem: &[u8],
        client_key_pem: &[u8],
    ) -> Result<Self> {
        replica.validate()?;
        let tls = pki::tls::client(server_ca_pem, client_certificate_pem, client_key_pem)?;
        Ok(Self {
            replica,
            connection: Connection::replication_peer(config, Some(tls))?,
        })
    }
}

impl QuorumReplica for ReplicationClient {
    fn replica_id(&self) -> ReplicaId {
        self.replica
    }

    fn replicate_batch(&self, batch: &ReplicatedBatch) -> Result<ReplicateReply> {
        batch.validate()?;
        if batch.total_payload_bytes() as u64 > self.connection.max_stream_bytes() {
            return Err(Error::ResourceExhausted(
                "replicated batch exceeds RPC client stream limit".into(),
            ));
        }
        let (mut reader, content_length) = repl_wire::BatchRequestReader::new(batch)?;
        let response = self.connection.post_reader(
            repl_wire::PATH_QUORUM_REPLICATE,
            &mut reader,
            Some(content_length),
        )?;
        self.connection
            .decode(response, repl_wire::decode_replicate_reply)
    }

    fn read_fence(&self, request: ReadFenceRequest) -> Result<ReadFenceReply> {
        let encoder = repl_wire::encode_read_fence_request(request)?;
        self.connection.message(
            repl_wire::PATH_QUORUM_FENCE,
            encoder,
            repl_wire::decode_read_fence_reply,
        )
    }

    fn request_vote(&self, request: VoteRequest) -> Result<VoteReply> {
        let encoder = repl_wire::encode_vote_request(request)?;
        self.connection.message(
            repl_wire::PATH_QUORUM_VOTE,
            encoder,
            repl_wire::decode_vote_reply,
        )
    }

    fn fetch_log(&self, request: FetchLogRequest) -> Result<FetchLogReply> {
        let encoder = repl_wire::encode_fetch_log_request(request)?;
        let response = self
            .connection
            .post(repl_wire::PATH_QUORUM_FETCH, encoder.finish()?)?;
        if !response.is_success() {
            return self.connection.decode(response, |_| {
                Err(Error::Corruption(
                    "unexpected successful FetchLog error response".into(),
                ))
            });
        }
        repl_wire::read_fetch_log_reply_stream(
            response.into_reader(),
            repl_wire::MAX_FETCH_LOG_WIRE_BYTES,
        )
    }

    fn supersede_descriptors(
        &self,
        request: &SupersedeDescriptorsRequest,
    ) -> Result<SupersedeDescriptorsReply> {
        let encoder = repl_wire::encode_supersede_request(request)?;
        self.connection.message(
            repl_wire::PATH_QUORUM_SUPERSEDE,
            encoder,
            repl_wire::decode_supersede_reply,
        )
    }

    fn stamp_descriptor_format(
        &self,
        request: StampDescriptorFormatRequest,
    ) -> Result<StampDescriptorFormatReply> {
        let encoder = repl_wire::encode_stamp_request(request)?;
        self.connection.message(
            repl_wire::PATH_QUORUM_STAMP,
            encoder,
            repl_wire::decode_stamp_reply,
        )
    }
}
