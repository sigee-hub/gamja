#![allow(clippy::disallowed_types)]
use super::*;
use crate::ClientConfig;
use bytes::Bytes;
use contracts::controller::{VoteReply, VoteRequest};
use contracts::replication::*;
use model::{ChunkId, Error, Result};
use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{Arc, Mutex, atomic::Ordering},
};

const TOKEN: &str = "replication-transport-test-bearer-token-32b";

fn id16(n: u8) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[15] = n;
    b
}
fn rep(n: u8) -> ReplicaId {
    ReplicaId(id16(n))
}
fn grp(n: u8) -> ReplicaGroupId {
    ReplicaGroupId(id16(n))
}

fn mk_entry(order: u64, payload: Vec<u8>) -> ReplicatedEntry {
    let payload_hash = ChunkId::from_bytes(&payload);
    ReplicatedEntry {
        shard_id: 0,
        order,
        epoch: 7,
        origin_incarnation: [0x11; 16],
        origin_sequence: order,
        mutation: format!("BLK1-{order}").into_bytes(),
        payload: Bytes::from(payload),
        payload_hash,
    }
}
fn mk_batch(
    term: u64,
    prev_order: u64,
    prev_term: u64,
    entries: Vec<ReplicatedEntry>,
) -> ReplicatedBatch {
    ReplicatedBatch {
        group: grp(1),
        term: AuthorityTerm(term),
        leader: rep(1),
        prev_order,
        prev_term: AuthorityTerm(prev_term),
        entry_term: AuthorityTerm(term),
        leader_commit: prev_order,
        entries,
    }
}

struct MockQuorum(ReplicaId, Mutex<AuthorityTerm>, Mutex<Vec<ReplicatedBatch>>);
impl MockQuorum {
    fn new(id: ReplicaId, term: u64) -> Self {
        Self(id, Mutex::new(AuthorityTerm(term)), Mutex::default())
    }
}
impl QuorumReplica for MockQuorum {
    fn replica_id(&self) -> ReplicaId {
        self.0
    }
    fn replicate_batch(&self, b: &ReplicatedBatch) -> Result<ReplicateReply> {
        b.validate()?;
        let mut cur = self.1.lock().unwrap();
        if b.term < *cur {
            return Ok(ReplicateReply::StaleTerm { current_term: *cur });
        }
        if b.term > *cur {
            *cur = b.term;
        }
        let mut log = self.2.lock().unwrap();
        let last = log.last().map_or(0, ReplicatedBatch::last_order);
        if b.prev_order > last {
            return Ok(ReplicateReply::LogGap {
                term: *cur,
                last_durable_order: last,
                last_durable_term: log.last().map_or(AuthorityTerm::ZERO, |x| x.entry_term),
            });
        }
        let d = b.last_order();
        log.push(b.clone());
        Ok(ReplicateReply::Accepted {
            term: *cur,
            durable_order: d,
        })
    }
    fn read_fence(&self, r: ReadFenceRequest) -> Result<ReadFenceReply> {
        r.validate()?;
        let cur = *self.1.lock().unwrap();
        if r.term < cur {
            return Ok(ReadFenceReply::StaleTerm { current_term: cur });
        }
        let log = self.2.lock().unwrap();
        Ok(ReadFenceReply::Confirmed {
            term: cur,
            durable_order: log.last().map_or(0, ReplicatedBatch::last_order),
            durable_term: log.last().map_or(AuthorityTerm::ZERO, |b| b.entry_term),
        })
    }
    fn request_vote(&self, r: VoteRequest) -> Result<VoteReply> {
        r.validate()?;
        let mut cur = self.1.lock().unwrap();
        let granted = r.term > *cur;
        if granted {
            *cur = r.term;
        }
        Ok(VoteReply {
            term: *cur,
            granted,
        })
    }
    fn fetch_log(&self, r: FetchLogRequest) -> Result<FetchLogReply> {
        r.validate()?;
        let log = self.2.lock().unwrap();
        let batches: Vec<_> = log
            .iter()
            .filter(|b| b.last_order() > r.after_order)
            .take(r.max_entries as usize)
            .cloned()
            .collect();
        Ok(FetchLogReply {
            term: *self.1.lock().unwrap(),
            leader_commit: log.last().map_or(0, ReplicatedBatch::last_order),
            earliest_retained_order: log.first().map_or(0, ReplicatedBatch::first_order),
            batches,
            has_more: false,
        })
    }
    fn supersede_descriptors(
        &self,
        r: &contracts::replication::SupersedeDescriptorsRequest,
    ) -> Result<contracts::replication::SupersedeDescriptorsReply> {
        r.validate()?;
        let cur = *self.1.lock().unwrap();
        if r.term < cur {
            return Ok(
                contracts::replication::SupersedeDescriptorsReply::StaleTerm { current_term: cur },
            );
        }
        Ok(contracts::replication::SupersedeDescriptorsReply::Applied {
            term: r.term,
            outcomes: vec![contracts::replication::SupersedeOutcome::Applied; r.commands.len()],
        })
    }
    fn stamp_descriptor_format(
        &self,
        r: contracts::replication::StampDescriptorFormatRequest,
    ) -> Result<contracts::replication::StampDescriptorFormatReply> {
        r.validate()?;
        let cur = *self.1.lock().unwrap();
        if r.term < cur {
            return Ok(
                contracts::replication::StampDescriptorFormatReply::StaleTerm { current_term: cur },
            );
        }
        if r.through_order > 2 {
            return Ok(
                contracts::replication::StampDescriptorFormatReply::LogBehind {
                    term: r.term,
                    committed_order: 2,
                },
            );
        }
        Ok(contracts::replication::StampDescriptorFormatReply::Stamped { term: r.term })
    }
}

#[test]
fn replication_rpcs_corruption_mtls_bounds_and_fetch_log_wire() -> Result<()> {
    // 1. All 4 Tier-1 Quorum RPCs + bounds over loopback.
    let q1 = Arc::new(MockQuorum::new(rep(2), 1));
    let srv = start_replication(ServerConfig::loopback(0, TOKEN), Some(q1.clone()))?;
    let cli = ReplicationClient::with_config(rep(2), ClientConfig::new(srv.address(), TOKEN))?;

    let b1 = mk_batch(
        2,
        0,
        0,
        vec![
            mk_entry(1, vec![0xa; 512 * 1024]),
            mk_entry(2, vec![0xb; 512 * 1024]),
        ],
    );
    assert_eq!(
        cli.replicate_batch(&b1)?,
        ReplicateReply::Accepted {
            term: AuthorityTerm(2),
            durable_order: 2
        }
    );
    assert_eq!(
        cli.replicate_batch(&mk_batch(2, 10, 2, vec![mk_entry(11, b"gap".into())]))?,
        ReplicateReply::LogGap {
            term: AuthorityTerm(2),
            last_durable_order: 2,
            last_durable_term: AuthorityTerm(2)
        }
    );
    let fq = ReadFenceRequest {
        group: grp(1),
        term: AuthorityTerm(2),
        leader: rep(1),
        read_order: 2,
    };
    assert_eq!(
        cli.read_fence(fq)?,
        ReadFenceReply::Confirmed {
            term: AuthorityTerm(2),
            durable_order: 2,
            durable_term: AuthorityTerm(2)
        }
    );
    assert_eq!(
        cli.supersede_descriptors(&contracts::replication::SupersedeDescriptorsRequest {
            group: grp(1),
            term: AuthorityTerm(2),
            leader: rep(1),
            commands: vec![contracts::replication::SupersedeDescriptor {
                shard_id: 0,
                lane: 0,
                slot: 1,
                order: 1,
                expected_v1_digest: [0x22; 32],
                v2_bytes: bytes::Bytes::from_static(b"v2-bytes"),
            }],
        })?,
        contracts::replication::SupersedeDescriptorsReply::Applied {
            term: AuthorityTerm(2),
            outcomes: vec![contracts::replication::SupersedeOutcome::Applied],
        }
    );
    assert_eq!(
        cli.stamp_descriptor_format(contracts::replication::StampDescriptorFormatRequest {
            group: grp(1),
            term: AuthorityTerm(2),
            leader: rep(1),
            shard_id: 0,
            through_order: 2,
        })?,
        contracts::replication::StampDescriptorFormatReply::Stamped {
            term: AuthorityTerm(2),
        }
    );
    assert_eq!(
        cli.stamp_descriptor_format(contracts::replication::StampDescriptorFormatRequest {
            group: grp(1),
            term: AuthorityTerm(2),
            leader: rep(1),
            shard_id: 0,
            through_order: 3,
        })?,
        contracts::replication::StampDescriptorFormatReply::LogBehind {
            term: AuthorityTerm(2),
            committed_order: 2,
        }
    );
    let vote = VoteRequest {
        group: grp(1),
        term: AuthorityTerm(3),
        candidate: rep(2),
        last_order: 2,
        last_term: AuthorityTerm(2),
    };
    assert_eq!(
        cli.request_vote(vote)?,
        VoteReply {
            term: AuthorityTerm(3),
            granted: true
        }
    );
    assert_eq!(
        cli.request_vote(vote)?,
        VoteReply {
            term: AuthorityTerm(3),
            granted: false
        }
    );
    *q1.1.lock().unwrap() = AuthorityTerm(5);
    assert_eq!(
        cli.read_fence(fq)?,
        ReadFenceReply::StaleTerm {
            current_term: AuthorityTerm(5)
        }
    );
    assert_eq!(
        cli.replicate_batch(&b1)?,
        ReplicateReply::StaleTerm {
            current_term: AuthorityTerm(5)
        }
    );
    let fetched = cli.fetch_log(FetchLogRequest {
        group: grp(1),
        requester: rep(2),
        min_term: AuthorityTerm(2),
        after_order: 0,
        max_entries: 16,
        max_bytes: 4 << 20,
    })?;
    assert!(
        fetched.term == AuthorityTerm(5)
            && fetched.leader_commit == 2
            && fetched.batches == vec![b1]
    );

    srv.shutdown()?;

    // 2. Pure SPIFFE mTLS principal enforcement & non-loopback plaintext rejection.
    let pair = crate::tests::mtls_pair("repl-test", pki::PeerRole::Agent, pki::PeerRole::Agent)?;
    let bad_role = crate::tests::mtls_pair(
        "repl-test-bad",
        pki::PeerRole::Agent,
        pki::PeerRole::GatewayS3,
    )?;
    let scfg = ServerConfig::mtls(SocketAddr::from((IpAddr::V4(Ipv4Addr::LOCALHOST), 0)));
    let msrv = start_replication_tls(
        scfg,
        Some(Arc::new(MockQuorum::new(rep(3), 1))),
        &pair.srv_cert,
        &pair.srv_key,
        &pair.ca_pem,
    )?;
    let mcli = ReplicationClient::with_tls(
        rep(3),
        ClientConfig::mtls(msrv.address()),
        &pair.ca_pem,
        &pair.cli_cert,
        &pair.cli_key,
    )?;
    assert_eq!(
        mcli.read_fence(fq)?,
        ReadFenceReply::Confirmed {
            term: AuthorityTerm(1),
            durable_order: 0,
            durable_term: AuthorityTerm::ZERO,
        }
    );
    let rogue_cli = ReplicationClient::with_tls(
        rep(3),
        ClientConfig::mtls(msrv.address()),
        &pair.ca_pem,
        &bad_role.cli_cert,
        &bad_role.cli_key,
    )?;
    assert!(rogue_cli.read_fence(fq).is_err());
    msrv.shutdown()?;

    let non_lb = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 9443);
    let mut bad_srv = ServerConfig::loopback(9443, TOKEN);
    bad_srv.bind = non_lb;
    assert!(matches!(
        start_replication(bad_srv, Some(q1)),
        Err(Error::InvalidArgument(_))
    ));
    assert!(matches!(
        ReplicationClient::with_config(rep(2), ClientConfig::new(non_lb, TOKEN)),
        Err(Error::InvalidArgument(_))
    ));

    // 3. MemoryReserve stream bounds.
    let (q3, peak, denied) = (
        Arc::new(MockQuorum::new(rep(2), 1)),
        Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        Arc::new(std::sync::atomic::AtomicUsize::new(0)),
    );
    let (pr, dr) = (peak.clone(), denied.clone());
    let mut cfg = ServerConfig::loopback(0, TOKEN);
    cfg.max_stream_bytes = 2 << 20;
    cfg.memory_reserve = Some(Arc::new(move |b| {
        pr.fetch_max(b, Ordering::SeqCst);
        if b > 512 * 1024 {
            dr.fetch_add(1, Ordering::SeqCst);
            return Err(Error::ResourceExhausted("cap".into()));
        }
        Ok(Box::new(()))
    }));
    let bsrv = start_replication(cfg, Some(q3.clone()))?;
    let bcli = ReplicationClient::with_config(rep(2), ClientConfig::new(bsrv.address(), TOKEN))?;
    assert!(
        matches!(
            bcli.replicate_batch(&mk_batch(
                1,
                0,
                0,
                vec![mk_entry(1, vec![0x33; 600 * 1024])]
            )),
            Err(Error::ResourceExhausted(_) | Error::OutcomeUnknown(_))
        ) && denied.load(Ordering::SeqCst) == 1
            && q3.2.lock().unwrap().is_empty()
    );
    bsrv.shutdown()?;

    // 4. FetchLog wire streaming bounds.
    use super::wire as rw;
    use crate::wire::{FRAME_BYTES, stream};
    let expected = FetchLogReply {
        term: AuthorityTerm(2),
        leader_commit: 2,
        earliest_retained_order: 1,
        batches: vec![mk_batch(2, 0, 0, vec![mk_entry(1, vec![0x11; 90 * 1024])])],
        has_more: true,
    };
    let mut enc = vec![];
    rw::write_fetch_log_reply(&expected, &mut enc)?;
    let mut valid = stream::prefix().to_vec();
    for c in enc.chunks(FRAME_BYTES) {
        valid.extend_from_slice(&stream::data(c));
    }
    valid.extend_from_slice(&stream::terminal(Ok(())));
    assert_eq!(
        rw::read_fetch_log_reply_stream(
            std::io::Cursor::new(&valid),
            rw::MAX_FETCH_LOG_WIRE_BYTES
        )?,
        expected
    );
    assert!(matches!(
        rw::read_fetch_log_reply_stream(std::io::Cursor::new(&valid), (enc.len() - 1) as u64),
        Err(Error::Corruption(_))
    ));
    assert!(matches!(
        rw::read_fetch_log_reply_stream(
            std::io::Cursor::new(&valid[..valid.len() / 2]),
            rw::MAX_FETCH_LOG_WIRE_BYTES
        ),
        Err(Error::OutcomeUnknown(_))
    ));
    let mut err_w = stream::prefix().to_vec();
    err_w.extend_from_slice(&stream::terminal(Err(Error::Conflict("remote".into()))));
    assert!(matches!(
        rw::read_fetch_log_reply_stream(std::io::Cursor::new(&err_w), rw::MAX_FETCH_LOG_WIRE_BYTES),
        Err(Error::Conflict(_))
    ));
    Ok(())
}
