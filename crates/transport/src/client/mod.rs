mod agent;
mod block;
mod catalog;
mod files;
mod objects;
mod pool;
mod pool_wrappers;
pub mod rdb;
pub(crate) mod slab;
pub mod sqs;
mod table;
mod table_pooled;

pub use agent::AgentClient;
pub use block::{BlockAdminClient, BlockClient};
pub use catalog::CatalogClient;
pub use files::FilesClient;
pub use objects::{CloneCapabilities, ObjectClient};
pub use pool::{
    AgentEndpoint, AgentPool, AgentPoolConfig, DirectPeerPool, PooledAgentClient,
    PooledCatalogClient, PooledFilesClient, PooledObjectClient,
};
pub use rdb::RdbPeerClient;
pub use slab::{SlabAppendItem, SlabClient};
pub use sqs::SqsRpcClient;
pub use table::TableClient;
pub use table_pooled::{DirectoryFetcher, PooledTableClient};

use crate::{
    bootstrap::{parse_direct_agent_endpoint, resolve_first_addr},
    rpc::{RpcClient, RpcRequestBody, RpcResponse, quic::QuicProfile},
    server::auth,
    wire::{self, Decoder, Encoder},
};
use hyper::{HeaderMap, header::HeaderValue};
use model::{Error, Result};
use pki::ClientTlsConfig;
use std::{
    io::{self, Read},
    net::SocketAddr,
    time::Duration,
};

#[derive(Clone)]
pub struct ClientConfig {
    pub address: SocketAddr,
    pub token: String,
    pub timeout: Duration,
    pub max_stream_bytes: u64,
    pub quic_profile: QuicProfile,
}

impl ClientConfig {
    pub fn new(address: SocketAddr, token: impl Into<String>) -> Self {
        Self {
            address,
            token: token.into(),
            timeout: Duration::from_secs(30),
            max_stream_bytes: 64 * 1024 * 1024 * 1024,
            quic_profile: QuicProfile::BulkData,
        }
    }

    /// Client configuration for cluster SPIFFE mTLS (`AuthMode::MtlsPrincipal`, no bearer token).
    pub fn mtls(address: SocketAddr) -> Self {
        Self {
            address,
            token: String::new(),
            timeout: Duration::from_secs(30),
            max_stream_bytes: 64 * 1024 * 1024 * 1024,
            quic_profile: QuicProfile::BulkData,
        }
    }

    /// Select the QUIC flow-control workload profile for this client's connections.
    pub const fn with_quic_profile(mut self, quic_profile: QuicProfile) -> Self {
        self.quic_profile = quic_profile;
        self
    }

    fn validate(&self, has_tls: bool) -> Result<()> {
        if !self.token.is_empty() || !has_tls {
            auth::validate_token(&self.token)?;
        }
        if self.timeout.is_zero()
            || self.max_stream_bytes == 0
            || self.max_stream_bytes > u64::MAX - wire::MAX_MESSAGE as u64
        {
            return Err(Error::InvalidArgument(
                "invalid RPC client timeout or stream limit".into(),
            ));
        }
        Ok(())
    }
}

#[derive(Clone)]
pub(crate) struct Connection {
    max_stream_bytes: u64,
    authorization: Option<HeaderValue>,
    rpc: RpcClient,
    object_owner_epoch: Option<HeaderValue>,
    object_scope: Option<HeaderValue>,
    files_dataset: Option<HeaderValue>,
    table_wire_version: Option<contracts::table::TableWireVersion>,
}

impl Connection {
    pub(crate) fn peer(config: ClientConfig, tls: Option<ClientTlsConfig>) -> Result<Self> {
        if tls.is_none() && !config.address.ip().is_loopback() {
            return Err(Error::InvalidArgument(
                "non-loopback owner RPC requires TLS".into(),
            ));
        }
        Self::build(config, tls, None)
    }

    pub(crate) fn replication_peer(
        config: ClientConfig,
        tls: Option<ClientTlsConfig>,
    ) -> Result<Self> {
        if tls.is_none() && !config.address.ip().is_loopback() {
            return Err(Error::InvalidArgument(
                "non-loopback replication RPC requires TLS".into(),
            ));
        }
        Self::build(config, tls, None)
    }

    pub(crate) fn max_stream_bytes(&self) -> u64 {
        self.max_stream_bytes
    }

    pub(crate) fn control(
        authority: &str,
        token: String,
        tls: Option<ClientTlsConfig>,
    ) -> Result<Self> {
        let (host, port) = parse_direct_agent_endpoint(authority)
            .map_err(|_| Error::InvalidArgument("invalid control address".into()))?;
        let socket = resolve_first_addr(&host, port)?;
        if tls.is_none() && !socket.ip().is_loopback() {
            return Err(Error::InvalidArgument(
                "control RPC needs a valid authority and mTLS outside loopback".into(),
            ));
        }
        let mut config = ClientConfig::new(socket, token);
        config.timeout = Duration::from_secs(2);
        config.quic_profile = QuicProfile::Control;
        Self::build(config, tls, Some(host))
    }

    fn build(
        config: ClientConfig,
        tls: Option<ClientTlsConfig>,
        server_name: Option<String>,
    ) -> Result<Self> {
        config.validate(tls.is_some())?;
        let authorization = if config.token.is_empty() {
            None
        } else {
            let mut val = HeaderValue::from_str(&format!("Bearer {}", config.token))
                .map_err(|_| Error::InvalidArgument("invalid RPC authorization header".into()))?;
            val.set_sensitive(true);
            Some(val)
        };
        let server_name = server_name.unwrap_or_else(|| config.address.ip().to_string());
        let rpc = RpcClient::with_profile(
            config.address,
            server_name,
            tls,
            config.timeout,
            config.quic_profile,
        );
        Ok(Self {
            max_stream_bytes: config.max_stream_bytes,
            authorization,
            rpc,
            object_owner_epoch: None,
            object_scope: None,
            files_dataset: None,
            table_wire_version: None,
        })
    }

    pub(crate) fn with_table_wire_version(
        &self,
        version: contracts::table::TableWireVersion,
    ) -> Self {
        let mut cloned = self.clone();
        cloned.table_wire_version = Some(version);
        cloned
    }

    pub(crate) fn close_transport(&self) {
        self.rpc.close_sessions();
    }

    pub(crate) fn shares_transport(&self, other: &Self) -> bool {
        self.rpc.shares_transport(&other.rpc)
    }

    #[cfg(test)]
    pub(crate) fn rpc(&self) -> &RpcClient {
        &self.rpc
    }

    pub(crate) fn post(&self, path: &str, body: impl AsRef<[u8]>) -> Result<RpcResponse> {
        let slice = body.as_ref();
        self.post_bytes(path, slice, Some(slice.len()))
    }

    pub(crate) fn post_bytes(
        &self,
        path: &str,
        body: &[u8],
        length: Option<usize>,
    ) -> Result<RpcResponse> {
        let headers = self.build_headers()?;
        let declared = length.map(|n| n as u64);
        let response = self.rpc.send_with_timeout(
            path,
            &headers,
            RpcRequestBody::Bytes(body),
            declared,
            None,
        )?;
        if response.status == 401 || response.status == 403 {
            return Err(Error::Unauthorized);
        }
        Ok(response)
    }

    pub(crate) fn post_reader(
        &self,
        path: &str,
        body: &mut dyn Read,
        length: Option<usize>,
    ) -> Result<RpcResponse> {
        let headers = self.build_headers()?;
        let declared = length.map(|n| n as u64);
        let response = self.rpc.send_with_timeout(
            path,
            &headers,
            RpcRequestBody::Reader(body),
            declared,
            None,
        )?;
        if response.status == 401 || response.status == 403 {
            return Err(Error::Unauthorized);
        }
        Ok(response)
    }

    fn build_headers(&self) -> Result<HeaderMap> {
        let mut headers = HeaderMap::new();
        headers.insert(
            hyper::header::CONTENT_TYPE,
            HeaderValue::from_static("application/x-gamja-rpc"),
        );
        if let Some(authorization) = &self.authorization {
            headers.insert(hyper::header::AUTHORIZATION, authorization.clone());
        }
        if let Some(epoch) = &self.object_owner_epoch {
            headers.insert(contracts::headers::OWNER_EPOCH, epoch.clone());
        }
        if let Some(scope) = &self.object_scope {
            headers.insert(contracts::headers::OBJECT_SCOPE, scope.clone());
        }
        if let Some(ds) = &self.files_dataset {
            headers.insert(contracts::headers::DATASET, ds.clone());
        }
        if let Some(version) = self.table_wire_version {
            headers.insert(
                contracts::headers::TABLE_WIRE_VERSION,
                HeaderValue::from_static(version.as_header_value()),
            );
        }
        if let Some(principal) = contracts::shield::current_caller_principal()
            && contracts::shield::validate_caller_principal(&principal).is_ok()
            && let Ok(val) = HeaderValue::from_str(&principal)
        {
            headers.insert(contracts::headers::PRINCIPAL, val);
        }
        if let Some(kind) = contracts::s3_events::publication_kind() {
            headers.insert(
                contracts::headers::S3_PUBLICATION_KIND,
                HeaderValue::from_static(kind.wire_name()),
            );
        }
        if let contracts::s3_events::S3EventOwner::Verified {
            namespace,
            bucket_generation,
        } = contracts::s3_events::publication_owner()
        {
            let owner = HeaderValue::from_str(&format!("{namespace}:{bucket_generation}"))
                .map_err(|_| Error::InvalidArgument("invalid S3 publication owner".into()))?;
            headers.insert(contracts::headers::S3_PUBLICATION_OWNER, owner);
        }
        Ok(headers)
    }

    pub(crate) fn message<T>(
        &self,
        path: &str,
        encoder: Encoder,
        parse: impl FnOnce(&mut Decoder<'_>) -> Result<T>,
    ) -> Result<T> {
        let response = self.post(path, encoder.finish()?)?;
        self.decode(response, parse)
    }

    pub(crate) fn upload(
        &self,
        path: &str,
        prefix: Vec<u8>,
        input: &mut dyn Read,
    ) -> Result<(RpcResponse, u64, [u8; 32])> {
        self.send_upload(path, prefix, input, None)
    }

    pub(crate) fn upload_bytes(
        &self,
        path: &str,
        prefix: Vec<u8>,
        mut input: &[u8],
    ) -> Result<(RpcResponse, u64, [u8; 32])> {
        let payload_bytes = input.len();
        if payload_bytes as u64 > self.max_stream_bytes {
            return Err(Error::ResourceExhausted(
                "upload exceeds RPC client stream limit".into(),
            ));
        }
        let content_length = prefix
            .len()
            .checked_add(payload_bytes)
            .ok_or(Error::InvalidArgument("RPC content length overflow".into()))?;
        let (response, sent, hash) =
            self.send_upload(path, prefix, &mut input, Some(content_length))?;
        if response.is_success() && sent != payload_bytes as u64 {
            return Err(Error::Corruption(
                "RPC upload did not consume the complete payload".into(),
            ));
        }
        Ok((response, sent, hash))
    }

    fn send_upload(
        &self,
        path: &str,
        prefix: Vec<u8>,
        input: &mut dyn Read,
        content_length: Option<usize>,
    ) -> Result<(RpcResponse, u64, [u8; 32])> {
        let mut limited = wire::input::BoundedInput::new(input, self.max_stream_bytes);
        let mut hash = blake3::Hasher::new();
        let response = {
            let hashing = HashingInput {
                input: &mut limited,
                hash: &mut hash,
            };
            let mut body = io::Cursor::new(prefix).chain(hashing);
            self.post_reader(path, &mut body, content_length)
        };
        if limited.exceeded {
            return Err(Error::ResourceExhausted(
                "upload exceeds RPC client stream limit".into(),
            ));
        }
        Ok((
            response?,
            self.max_stream_bytes - limited.remaining,
            *hash.finalize().as_bytes(),
        ))
    }

    pub(crate) fn decode<T>(
        &self,
        response: RpcResponse,
        parse: impl FnOnce(&mut Decoder<'_>) -> Result<T>,
    ) -> Result<T> {
        self.decode_with_limit(response, wire::MAX_MESSAGE, parse)
    }

    pub(crate) fn raw_binary(&self, path: &str, body: Vec<u8>, limit: usize) -> Result<Vec<u8>> {
        let len = body.len();
        let response = self.post_bytes(path, &body, Some(len))?;
        let success_status = response.is_success();
        let mut reader = response.into_reader().take((limit + 1) as u64);
        let mut bytes = Vec::new();
        reader
            .read_to_end(&mut bytes)
            .map_err(|_| Error::OutcomeUnknown("RPC reply was interrupted".into()))?;
        if bytes.len() > limit {
            return Err(Error::Corruption("RPC reply exceeds limit".into()));
        }
        if !success_status {
            let _ = Decoder::response(&bytes)?;
            return Err(Error::Corruption(
                "non-success HTTP status carried a successful RPC result".into(),
            ));
        }
        Ok(bytes)
    }

    pub(crate) async fn raw_binary_async(
        &self,
        path: &str,
        body: Vec<u8>,
        limit: usize,
    ) -> Result<Vec<u8>> {
        let headers = self.build_headers()?;
        let response = self
            .rpc
            .send_bytes_async(path, &headers, bytes::Bytes::from(body), None)
            .await?;
        if response.status == 401 || response.status == 403 {
            return Err(Error::Unauthorized);
        }
        let success_status = response.is_success();
        let bytes = response.into_reader().read_all_limited(limit).await?;
        if !success_status {
            let _ = Decoder::response(&bytes)?;
            return Err(Error::Corruption(
                "non-success HTTP status carried a successful RPC result".into(),
            ));
        }
        Ok(bytes)
    }

    fn decode_with_limit<T>(
        &self,
        response: RpcResponse,
        limit: usize,
        parse: impl FnOnce(&mut Decoder<'_>) -> Result<T>,
    ) -> Result<T> {
        let success_status = response.is_success();
        let mut reader = response.into_reader().take((limit + 1) as u64);
        let mut bytes = Vec::new();
        reader
            .read_to_end(&mut bytes)
            .map_err(|_| Error::OutcomeUnknown("RPC reply was interrupted".into()))?;
        if bytes.len() > limit {
            return Err(Error::Corruption("RPC reply exceeds limit".into()));
        }
        let mut d = Decoder::response(&bytes)?;
        if !success_status {
            return Err(Error::Corruption(
                "non-success HTTP status carried a successful RPC result".into(),
            ));
        }
        let result = parse(&mut d)?;
        d.finish()?;
        Ok(result)
    }
}

struct HashingInput<'a> {
    input: &'a mut dyn Read,
    hash: &'a mut blake3::Hasher,
}
impl Read for HashingInput<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let n = self.input.read(buffer)?;
        self.hash.update(&buffer[..n]);
        Ok(n)
    }
}
