//! Cohesive domain sub-configurations for [`super::AgentConfig`] and [`super::StorageSettings`].

use super::{
    default_drain_secs, default_heartbeat_ms, default_metrics_bind, default_node_id,
    default_rpc_bind, default_workers,
    helpers::{parse_hex16, valid_domain_id},
};
use contracts::replication::ReplicaId;
use gateway_kit::{check_distinct_port, default_true};
use model::{Error, Result};
use placement::{MediaClass, TierRole};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    net::SocketAddr,
    path::{Path, PathBuf},
};

/// Node identity, failure-domain rack, replica ID, and expected pool identity.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct AgentIdentityConfig {
    #[serde(default = "default_node_id")]
    pub node_id: String,
    #[serde(default)]
    pub rack: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replica_id: Option<ReplicaId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_pool_id: Option<String>,
}

impl Default for AgentIdentityConfig {
    fn default() -> Self {
        Self {
            node_id: default_node_id(),
            rack: String::new(),
            replica_id: None,
            expected_pool_id: None,
        }
    }
}

impl AgentIdentityConfig {
    pub fn expected_group(&self) -> Result<Option<[u8; 16]>> {
        self.expected_pool_id
            .as_deref()
            .map(parse_hex16)
            .transpose()
    }

    pub fn validate(&self) -> Result<()> {
        validate_agent_identity(
            &self.node_id,
            &self.rack,
            self.replica_id,
            self.expected_pool_id.as_deref(),
        )
    }
}

/// RPC listener bind, advertised address, metrics bind, heartbeat, and worker/drain bounds.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct AgentNetworkConfig {
    #[serde(default = "default_rpc_bind")]
    pub rpc_bind: SocketAddr,
    /// Optional internal id-vault peer endpoint for Auto-RAG credential resolution.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id_vault_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub advertise_addr: Option<String>,
    #[serde(default = "default_metrics_bind")]
    pub metrics_bind: Option<SocketAddr>,
    #[serde(default = "default_heartbeat_ms")]
    pub heartbeat_interval_ms: u64,
    #[serde(default = "default_workers")]
    pub max_blocking_workers: usize,
    #[serde(default = "default_drain_secs")]
    pub drain_timeout_seconds: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub s3_function_endpoint: Option<String>,
}

impl Default for AgentNetworkConfig {
    fn default() -> Self {
        Self {
            rpc_bind: default_rpc_bind(),
            id_vault_url: None,
            advertise_addr: None,
            metrics_bind: default_metrics_bind(),
            heartbeat_interval_ms: default_heartbeat_ms(),
            max_blocking_workers: default_workers(),
            drain_timeout_seconds: default_drain_secs(),
            s3_function_endpoint: None,
        }
    }
}

impl AgentNetworkConfig {
    pub fn validate(&self) -> Result<()> {
        validate_agent_network(
            self.rpc_bind,
            self.metrics_bind,
            self.heartbeat_interval_ms,
            self.max_blocking_workers,
            self.drain_timeout_seconds,
        )?;
        if let Some(url) = self.s3_function_endpoint.as_deref() {
            gateway_kit::http::parse_and_validate_cluster_endpoint(url, None)
                .map_err(|e| Error::invalid_input("invalid s3_function_endpoint", e))?;
        }
        Ok(())
    }
}

/// Static mTLS directory and console admin permission settings.
#[derive(Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
pub struct AgentSecurityConfig {
    /// Optional standalone static mTLS directory (`ca.crt`, `tls.crt`, `tls.key`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_dir: Option<PathBuf>,
    /// Allow `PeerRole::Console` to invoke `/v1/agent/admin` in direct standalone mode.
    #[serde(default)]
    pub allow_console_admin: bool,
}

impl fmt::Debug for AgentSecurityConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AgentSecurityConfig")
            .field("tls_dir", &self.tls_dir)
            .field("allow_console_admin", &self.allow_console_admin)
            .finish()
    }
}

impl AgentSecurityConfig {
    pub fn validate(&self, _rpc_bind: SocketAddr, has_cluster: bool) -> Result<()> {
        validate_agent_security(has_cluster, self.tls_dir.as_deref())
    }
}

/// Block devices, optional sidecar metadata directory, join candidates, and dynamic bucket/share exposure settings.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct AgentDatasetConfig {
    pub devices: Vec<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata_directory: Option<PathBuf>,
    #[serde(default)]
    pub join_candidates: Vec<PathBuf>,
    #[serde(default = "default_true")]
    pub buckets_enabled: bool,
    #[serde(default = "default_true")]
    pub shares_enabled: bool,
}

impl Default for AgentDatasetConfig {
    fn default() -> Self {
        Self {
            devices: Vec::new(),
            metadata_directory: None,
            join_candidates: Vec::new(),
            buckets_enabled: true,
            shares_enabled: true,
        }
    }
}

impl AgentDatasetConfig {
    pub fn validate(&self) -> Result<()> {
        validate_agent_datasets(&self.devices, &self.join_candidates)
    }
}

/// Storage node placement metadata (media class, zone, tier role, labels, primary affinity).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StoragePlacementSettings {
    pub media_class: MediaClass,
    pub zone: Option<String>,
    pub tier_role: Option<TierRole>,
    pub labels: BTreeMap<String, String>,
    pub primary_affinity: Option<u8>,
}

impl StoragePlacementSettings {
    pub fn validate(&self) -> Result<()> {
        validate_storage_placement(self.zone.as_deref(), self.primary_affinity)
    }
}

/// Optional explicit overrides for Zero-Knob auto-sized storage runtime limits.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StorageZeroKnobOverrides {
    pub max_connections: Option<usize>,
    pub memtable_budget_bytes: Option<u64>,
    pub wal_group_commit_max: Option<usize>,
    pub rebuild_iops_cap: Option<u64>,
    pub scrub_iops_cap: Option<u64>,
    pub background_worker_threads: Option<usize>,
}

impl StorageZeroKnobOverrides {
    pub fn validate(&self) -> Result<()> {
        if self.max_connections.is_some_and(|v| v == 0 || v > 1024)
            || self.memtable_budget_bytes.is_some_and(|v| v == 0)
            || self.wal_group_commit_max.is_some_and(|v| v == 0)
            || self.rebuild_iops_cap.is_some_and(|v| v == 0)
            || self.scrub_iops_cap.is_some_and(|v| v == 0)
            || self
                .background_worker_threads
                .is_some_and(|v| v == 0 || v > 128)
        {
            return Err(Error::InvalidArgument(
                "invalid explicit zero-knob storage tuning override".into(),
            ));
        }
        Ok(())
    }
}

/// Background ILM policy evaluation & scheduled snapshot worker settings (`[lifecycle]`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LifecycleSettings {
    /// Periodic background ILM policy sweep interval in seconds (`0` disables timer).
    #[serde(default = "default_ilm_interval_secs")]
    pub ilm_interval_secs: u64,
    /// Maximum objects evaluated per policy dataset per ILM tick (`1..=4096`).
    #[serde(default = "default_ilm_batch_size")]
    pub ilm_batch_size: usize,
    /// Periodic background snapshot scheduler poll interval in seconds (`0` disables timer).
    #[serde(default = "default_snapshot_interval_secs")]
    pub snapshot_interval_secs: u64,
}

const fn default_ilm_interval_secs() -> u64 {
    60
}
const fn default_ilm_batch_size() -> usize {
    contracts::MAX_OBJECT_BATCH
}
const fn default_snapshot_interval_secs() -> u64 {
    60
}

impl Default for LifecycleSettings {
    fn default() -> Self {
        Self {
            ilm_interval_secs: default_ilm_interval_secs(),
            ilm_batch_size: default_ilm_batch_size(),
            snapshot_interval_secs: default_snapshot_interval_secs(),
        }
    }
}

impl LifecycleSettings {
    pub fn validate(&self) -> Result<()> {
        if self.ilm_interval_secs > 86_400
            || self.snapshot_interval_secs > 86_400
            || !(1..=4096).contains(&self.ilm_batch_size)
        {
            return Err(Error::InvalidArgument(
                "invalid gamja-agent ILM or snapshot lifecycle settings".into(),
            ));
        }
        Ok(())
    }
}

pub(super) fn validate_agent_identity(
    node_id: &str,
    rack: &str,
    replica_id: Option<ReplicaId>,
    expected_pool_id: Option<&str>,
) -> Result<()> {
    pki::validate_node_id(node_id)?;
    if !rack.is_empty() && !valid_domain_id(rack) {
        return Err(Error::InvalidArgument("invalid rack identifier".into()));
    }
    if let Some(id) = replica_id {
        id.validate()?;
    }
    expected_pool_id.map(parse_hex16).transpose()?;
    Ok(())
}

pub(super) fn validate_agent_network(
    rpc_bind: SocketAddr,
    metrics_bind: Option<SocketAddr>,
    heartbeat_interval_ms: u64,
    max_blocking_workers: usize,
    drain_timeout_seconds: u64,
) -> Result<()> {
    if max_blocking_workers == 0
        || max_blocking_workers > 16
        || !(5..=600).contains(&drain_timeout_seconds)
        || !(100..=60_000).contains(&heartbeat_interval_ms)
    {
        return Err(Error::InvalidArgument(
            "invalid gamja-agent worker, drain, heartbeat, or storage settings".into(),
        ));
    }
    if rpc_bind.ip().is_multicast() {
        return Err(Error::InvalidArgument(
            "rpc_bind cannot be multicast".into(),
        ));
    }
    check_distinct_port(
        rpc_bind,
        metrics_bind,
        "rpc_bind and metrics_bind cannot share a port",
    )
}

pub(super) fn validate_agent_security(has_cluster: bool, tls_dir: Option<&Path>) -> Result<()> {
    if has_cluster && tls_dir.is_some() {
        return Err(Error::InvalidArgument(
            "cluster mode (GAMJA_CONTROLLER) and static tls_dir are mutually exclusive".into(),
        ));
    }
    if !has_cluster && tls_dir.is_none() {
        return Err(Error::InvalidArgument(
            "gamja-agent requires mTLS (GAMJA_CONTROLLER or GAMJA_TLS_DIR)".into(),
        ));
    }
    if let Some(dir) = tls_dir
        && !dir.is_absolute()
    {
        return Err(Error::InvalidArgument(
            "tls_dir must be an absolute path".into(),
        ));
    }
    Ok(())
}

pub(super) fn validate_agent_datasets(
    devices: &[PathBuf],
    join_candidates: &[PathBuf],
) -> Result<()> {
    if devices.is_empty()
        || devices.len() > 32
        || devices.iter().collect::<BTreeSet<_>>().len() != devices.len()
    {
        return Err(Error::InvalidArgument(
            "gamja-agent requires 1..=32 distinct device/image paths".into(),
        ));
    }
    if join_candidates.len() > 32
        || join_candidates.iter().collect::<BTreeSet<_>>().len() != join_candidates.len()
    {
        return Err(Error::InvalidArgument(
            "invalid join_candidates list".into(),
        ));
    }
    Ok(())
}

pub(super) fn validate_storage_placement(
    zone: Option<&str>,
    primary_affinity: Option<u8>,
) -> Result<()> {
    if let Some(affinity) = primary_affinity
        && affinity > 100
    {
        return Err(Error::InvalidArgument(
            "primary_affinity must be within 0..=100".into(),
        ));
    }
    if let Some(zone) = zone
        && (zone.is_empty() || zone.len() > 128)
    {
        return Err(Error::InvalidArgument("invalid node zone metadata".into()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn agent_domain_sub_configs_validate_bounds() {
        let id = AgentIdentityConfig::default();
        id.validate().unwrap();
        assert!(
            AgentIdentityConfig {
                rack: "bad rack!".into(),
                ..id
            }
            .validate()
            .is_err()
        );

        let net = AgentNetworkConfig::default();
        net.validate().unwrap();
        assert!(
            AgentNetworkConfig {
                max_blocking_workers: 0,
                ..net.clone()
            }
            .validate()
            .is_err()
        );

        let sec = AgentSecurityConfig {
            tls_dir: Some(PathBuf::from("/var/run/gamja/tls")),
            ..AgentSecurityConfig::default()
        };
        sec.validate(net.rpc_bind, false).unwrap();
        assert!(
            AgentSecurityConfig::default()
                .validate(net.rpc_bind, false)
                .is_err()
        );

        let mut zk = StorageZeroKnobOverrides::default();
        zk.validate().unwrap();
        zk.max_connections = Some(0);
        assert!(zk.validate().is_err());

        let lc = LifecycleSettings::default();
        assert_eq!(
            (
                lc.ilm_interval_secs,
                lc.ilm_batch_size,
                lc.snapshot_interval_secs
            ),
            (60, contracts::MAX_OBJECT_BATCH, 60)
        );
        lc.validate().unwrap();
        assert!(
            LifecycleSettings {
                ilm_batch_size: 0,
                ..lc
            }
            .validate()
            .is_err()
        );
        assert!(
            LifecycleSettings {
                ilm_interval_secs: 86_401,
                ..lc
            }
            .validate()
            .is_err()
        );
        assert!(
            LifecycleSettings {
                snapshot_interval_secs: 86_401,
                ..lc
            }
            .validate()
            .is_err()
        );
    }
}
