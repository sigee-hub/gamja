//! Composition glue between the agent's role state and `replication`'s leadership authority:
//! peer/config mapping, per-shard Primary role installation, local term fencing, and outcome assembly.

use super::types::GroupPromotionOutcome;
use crate::{
    config::ReplicationRole,
    lifecycle::cluster::{PeerEndpoint, ReplicationCluster},
};
use contracts::replication::{AuthorityTerm, ReplicaGroupId, ReplicaId};
use model::Result;
use replication::{QuorumConfig, QuorumCoordinator, QuorumPeer};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
    time::Instant,
};

pub(super) struct OutcomeParams<'a> {
    pub(super) epoch: u64,
    pub(super) new_term: AuthorityTerm,
    pub(super) winner_replica: ReplicaId,
    pub(super) winner_node_id: String,
    pub(super) durable_order: u64,
    pub(super) quorum_confirmed: usize,
    pub(super) total_replicas: usize,
    pub(super) promoted_locally: bool,
    pub(super) fenced_replicas: &'a BTreeSet<ReplicaId>,
    pub(super) started: Instant,
}

pub(super) fn quorum_peers(endpoints: &[PeerEndpoint]) -> Vec<QuorumPeer> {
    endpoints
        .iter()
        .map(|peer| QuorumPeer {
            replica: peer.config.replica_id,
            node: peer.config.node.clone(),
            client: peer.client.clone(),
        })
        .collect()
}

impl ReplicationCluster {
    pub(super) fn quorum_config_for(
        &self,
        group: ReplicaGroupId,
        term: AuthorityTerm,
    ) -> QuorumConfig {
        let mut config = QuorumConfig::new(group, self.meta.config.replica_id, term);
        config.rpc_timeout = self.meta.config.rpc_timeout();
        config
    }

    pub(super) fn quorum_config(&self, term: AuthorityTerm) -> QuorumConfig {
        self.quorum_config_for(self.meta.config.group_id, term)
    }

    /// Promote secondary shard lanes (`shard_id > 0`) to `term` and assume leadership on each
    /// after Shard `0` has already been promoted/elected with `primary_coord`.
    pub(super) fn assume_secondary_lanes_leadership(
        &self,
        term: AuthorityTerm,
        primary_coord: Arc<QuorumCoordinator>,
        quorum_endpoints: &[PeerEndpoint],
    ) -> Result<BTreeMap<u32, Arc<QuorumCoordinator>>> {
        let mut coords = BTreeMap::new();
        coords.insert(0, primary_coord);
        let qpeers = quorum_peers(quorum_endpoints);
        for lane in self.engines.lanes.iter().skip(1) {
            for peer in quorum_endpoints {
                let _ = lane.applier.catch_up_from(peer.client.as_ref());
            }
            let result = lane.applier.promote_to_term(term, 0).and_then(|_| {
                lane.applier
                    .assume_leadership(self.quorum_config_for(lane.group_id, term), qpeers.clone())
            });
            match result {
                Ok(coord) => {
                    coords.insert(lane.shard_id, coord);
                }
                Err(err) => {
                    for coord in coords.values() {
                        coord.shutdown();
                    }
                    return Err(err);
                }
            }
        }
        Ok(coords)
    }

    /// Expose `ReplicationRole::Primary` behind the verified per-shard `coordinators` map
    /// (`0..K-1`), atomically installing each coordinator onto its owning shard `Runtime`.
    ///
    /// Node-local MicroStore route pins are rebuilt from the replicated shard data
    /// ([`pool::MicroStoreRouter::reconcile_routes`]) before the Primary role is exposed; on
    /// failure every shard is demoted back to Follower and the new coordinators are shut down.
    pub(super) fn install_primary_lanes(
        &self,
        coordinators: BTreeMap<u32, Arc<QuorumCoordinator>>,
        quorum_endpoints: Option<Vec<PeerEndpoint>>,
    ) -> Result<()> {
        if let Some(quota) = self.control.quota.load_full()
            && let Err(err) = quota.reload_durable_counters()
        {
            for coord in coordinators.values() {
                coord.shutdown();
            }
            return Err(err);
        }
        let mut prev_rt_coords = Vec::new();
        let install = (|| {
            for lane in &self.engines.lanes {
                if let Some(coord) = coordinators.get(&lane.shard_id)
                    && let Some(old) = lane.runtime.replace_quorum(Arc::clone(coord))?
                {
                    prev_rt_coords.push(old);
                }
            }
            self.engines.microstore_router.reconcile_routes()?;
            self.engines
                .microstore_router
                .refresh_s3_event_subscribers()?;
            self.engines.microstore_router.migrate_s3_descriptors_all()
        })();
        if let Err(err) = install {
            let _ = self
                .engines
                .microstore_router
                .demote_all_shards_to_follower();
            for coord in coordinators.values() {
                coord.shutdown();
            }
            for old in prev_rt_coords {
                self.retire_coordinator(old);
            }
            return Err(err);
        }
        let prev_role_coords: Vec<Arc<QuorumCoordinator>> = {
            let _write = self.role.role_state_lock.lock();
            let mut next = (**self.role.role_state.load()).clone();
            next.role = ReplicationRole::Primary;
            if let Some(endpoints) = quorum_endpoints {
                let mut next_peers: Vec<PeerEndpoint> = next
                    .peers
                    .iter()
                    .filter(|p| !p.config.quorum)
                    .cloned()
                    .collect();
                next_peers.extend(endpoints);
                next.peers = next_peers;
            }
            let prev = std::mem::replace(&mut next.coordinators, coordinators);
            self.role.role_state.store(Arc::new(next));
            prev.into_values().collect()
        };
        for old in prev_role_coords {
            self.retire_coordinator(old);
        }
        for old in prev_rt_coords {
            self.retire_coordinator(old);
        }
        self.wake_heartbeat();
        Ok(())
    }

    pub(super) fn build_promotion_outcome(
        &self,
        params: OutcomeParams<'_>,
    ) -> GroupPromotionOutcome {
        GroupPromotionOutcome {
            epoch: params.epoch,
            group_id: self.meta.config.group_id,
            new_term: params.new_term,
            winner_replica: params.winner_replica,
            winner_node_id: params.winner_node_id,
            durable_order: params.durable_order,
            quorum_confirmed: params.quorum_confirmed,
            total_replicas: params.total_replicas,
            promoted_locally: params.promoted_locally,
            fenced_replicas: params.fenced_replicas.iter().copied().collect(),
            elapsed_ms: params.started.elapsed().as_millis() as u64,
        }
    }

    /// Demote any local Primary role and durably adopt `term` across ALL shard lanes `0..K-1`.
    pub(super) fn fence_local_at_term(&self, term: AuthorityTerm) -> Result<()> {
        self.demote_to_follower_on_higher_term(term);
        self.engines.microstore_router.set_all_follower_mode();
        for lane in &self.engines.lanes {
            lane.applier.observe_term(term)?;
        }
        Ok(())
    }
}
