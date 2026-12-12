//! Canonical declarative `:7000` multiplexed RPC route table (Single Source of Truth).
//!
//! Drives three subsystems from one table so routes can never drift across layers:
//! - **QoS & wire opcodes** (`crate::rpc::qos`): `opcode_for_route`, `tier_for_route`, `tier_for_opcode`
//! - **Pre-body RBAC & scope extraction** (`crate::server::rbac`): `authorize_route`
//! - **Service dispatch** (`crate::server::dispatch`): `dispatch_authorized_route`

use crate::{
    control,
    rpc::frame::{QosTier, opcode},
    wire,
};

/// Declarative RBAC and scope-extraction policy enforced BEFORE reading request bodies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RouteRbacPolicy {
    /// Evaluated against `PEER_POLICIES` (`peer:RpcInvoke`); produces `AuthorizedScope::None`.
    Rpc,
    /// Evaluated against `PEER_POLICIES` (`peer:BlockAdmin`); produces `AuthorizedScope::BlockAdmin { role }`.
    BlockAdmin,
    /// Evaluated against `PEER_POLICIES` (`peer:RpcInvoke`) + optional `x-gamja-dataset` header; produces `AuthorizedScope::Files`.
    Files,
    /// Evaluated against `PEER_POLICIES` (`peer:RpcInvoke`); produces `AuthorizedScope::Catalog { role }`.
    Catalog,
    /// Evaluated against `PEER_POLICIES` (`peer:RpcInvoke`); produces `AuthorizedScope::Table { role }`.
    Table,
    /// Evaluated against `PEER_POLICIES` (`peer:RpcInvoke`); per-table `peer:PlatformTable*` checked post-decode.
    PlatformTable,
    /// Evaluated against `PEER_POLICIES` (`peer:AgentAdmin` + `gamja:allow_console_admin`); produces `AuthorizedScope::None`.
    AgentAdmin,
    /// Evaluated against `PEER_POLICIES` (`peer:RpcInvoke` + `peer:ObjectScope`) via `x-gamja-object-scope`; produces `AuthorizedScope::Object`.
    ObjectScope,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ObjectRoute {
    Call,
    Read,
    Write,
    Activation,
    Clone,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FilesRoute {
    Call,
    Read,
    Write,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BlockRoute {
    Call,
    Read,
    Admin,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AgentRoute {
    ReadOnly,
    Admin,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TableRoute {
    Op,
    Admin,
    Split,
    PlatformOp,
    PlatformEnsure,
}

/// Typed route variant for `/v1/repl/*` handlers (eliminates secondary path-string matching).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum ReplicationRoute {
    Replicate,
    Fence,
    Fetch,
    Vote,
    Supersede,
    Stamp,
}

/// Exhaustive typed identifier for every built-in route in [`ROUTE_TABLE`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum RouteId {
    Replication(ReplicationRoute),
    AgentStatus,
    AgentAdmin,
    AgentTelemetry,
    Control,
    BlockCall,
    BlockRead,
    BlockAdmin,
    ObjectsCall,
    ObjectsRead,
    ObjectsWrite,
    ObjectsActivation,
    ObjectsClone,
    FilesCall,
    FilesRead,
    FilesWrite,
    Catalog,
    TableOp,
    TableSplit,
    TableAdmin,
    PlatformTableOp,
    PlatformTableEnsure,
}

impl RouteId {
    const fn ordinal(self) -> usize {
        match self {
            Self::Replication(ReplicationRoute::Replicate) => 0,
            Self::Replication(ReplicationRoute::Fence) => 1,
            Self::Replication(ReplicationRoute::Fetch) => 2,
            Self::Replication(ReplicationRoute::Vote) => 3,
            Self::AgentStatus => 4,
            Self::AgentAdmin => 5,
            Self::Control => 6,
            Self::BlockCall => 7,
            Self::BlockRead => 8,
            Self::BlockAdmin => 9,
            Self::ObjectsCall => 10,
            Self::ObjectsRead => 11,
            Self::ObjectsWrite => 12,
            Self::ObjectsActivation => 13,
            Self::ObjectsClone => 14,
            Self::FilesCall => 15,
            Self::FilesRead => 16,
            Self::FilesWrite => 17,
            Self::Catalog => 18,
            Self::TableOp => 19,
            Self::TableSplit => 20,
            Self::AgentTelemetry => 21,
            Self::TableAdmin => 22,
            Self::PlatformTableOp => 23,
            Self::PlatformTableEnsure => 24,
            Self::Replication(ReplicationRoute::Supersede) => 25,
            Self::Replication(ReplicationRoute::Stamp) => 26,
        }
    }
}

/// Typed dispatch destination resolved directly from [`ROUTE_TABLE`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DispatchTarget {
    Control,
    Objects(ObjectRoute),
    Files(FilesRoute),
    Catalog,
    Block(BlockRoute),
    Replication,
    Agent(AgentRoute),
    Table(TableRoute),
}

/// Single canonical `:7000` RPC route definition.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RpcRoute {
    pub(crate) id: RouteId,
    pub(crate) path: &'static str,
    pub(crate) opcode: u8,
    pub(crate) qos: QosTier,
    pub(crate) rbac: RouteRbacPolicy,
    pub(crate) target: DispatchTarget,
}

/// Canonical `:7000` multiplexed RPC route table.
///
/// Every route's [`RouteId`], path, `GJRPC01` opcode, default [`QosTier`],
/// [`RouteRbacPolicy`], and [`DispatchTarget`] are declared once here. Duplicate route IDs,
/// paths, or opcodes fail at compile time.
pub(crate) const ROUTE_TABLE: &[RpcRoute] = &[
    // P0: Consensus / fencing / liveness / admin / control
    RpcRoute {
        id: RouteId::Replication(ReplicationRoute::Replicate),
        path: "/v1/repl/quorum/replicate",
        opcode: opcode::QUORUM_REPLICATE,
        qos: QosTier::P0,
        rbac: RouteRbacPolicy::Rpc,
        target: DispatchTarget::Replication,
    },
    RpcRoute {
        id: RouteId::Replication(ReplicationRoute::Fence),
        path: "/v1/repl/quorum/fence",
        opcode: opcode::QUORUM_FENCE,
        qos: QosTier::P0,
        rbac: RouteRbacPolicy::Rpc,
        target: DispatchTarget::Replication,
    },
    RpcRoute {
        id: RouteId::Replication(ReplicationRoute::Fetch),
        path: "/v1/repl/quorum/fetch",
        opcode: opcode::QUORUM_FETCH,
        qos: QosTier::P0,
        rbac: RouteRbacPolicy::Rpc,
        target: DispatchTarget::Replication,
    },
    RpcRoute {
        id: RouteId::Replication(ReplicationRoute::Vote),
        path: "/v1/repl/quorum/vote",
        opcode: opcode::QUORUM_VOTE,
        qos: QosTier::P0,
        rbac: RouteRbacPolicy::Rpc,
        target: DispatchTarget::Replication,
    },
    RpcRoute {
        id: RouteId::Replication(ReplicationRoute::Supersede),
        path: "/v1/repl/quorum/supersede",
        opcode: opcode::QUORUM_SUPERSEDE,
        qos: QosTier::P0,
        rbac: RouteRbacPolicy::Rpc,
        target: DispatchTarget::Replication,
    },
    RpcRoute {
        id: RouteId::Replication(ReplicationRoute::Stamp),
        path: "/v1/repl/quorum/stamp",
        opcode: opcode::QUORUM_STAMP,
        qos: QosTier::P0,
        rbac: RouteRbacPolicy::Rpc,
        target: DispatchTarget::Replication,
    },
    RpcRoute {
        id: RouteId::AgentStatus,
        path: wire::agent::PATH_STATUS,
        opcode: opcode::AGENT_STATUS,
        qos: QosTier::P0,
        rbac: RouteRbacPolicy::Rpc,
        target: DispatchTarget::Agent(AgentRoute::ReadOnly),
    },
    RpcRoute {
        id: RouteId::AgentAdmin,
        path: wire::agent::PATH_ADMIN,
        opcode: opcode::AGENT_ADMIN,
        qos: QosTier::P0,
        rbac: RouteRbacPolicy::AgentAdmin,
        target: DispatchTarget::Agent(AgentRoute::Admin),
    },
    RpcRoute {
        id: RouteId::Control,
        path: control::PATH,
        opcode: opcode::CONTROL,
        qos: QosTier::P0,
        rbac: RouteRbacPolicy::Rpc,
        target: DispatchTarget::Control,
    },
    RpcRoute {
        id: RouteId::PlatformTableOp,
        path: wire::table::PATH_PLATFORM_RPC,
        opcode: opcode::PLATFORM_TABLE_OP,
        qos: QosTier::P0,
        rbac: RouteRbacPolicy::PlatformTable,
        target: DispatchTarget::Table(TableRoute::PlatformOp),
    },
    RpcRoute {
        id: RouteId::PlatformTableEnsure,
        path: wire::table::PATH_PLATFORM_ENSURE,
        opcode: opcode::PLATFORM_TABLE_ENSURE,
        qos: QosTier::P0,
        rbac: RouteRbacPolicy::PlatformTable,
        target: DispatchTarget::Table(TableRoute::PlatformEnsure),
    },
    // P1: Foreground data & metadata planes
    RpcRoute {
        id: RouteId::BlockCall,
        path: "/v1/block",
        opcode: opcode::BLOCK,
        qos: QosTier::P1,
        rbac: RouteRbacPolicy::Rpc,
        target: DispatchTarget::Block(BlockRoute::Call),
    },
    RpcRoute {
        id: RouteId::BlockRead,
        path: "/v1/block/read",
        opcode: opcode::BLOCK_READ,
        qos: QosTier::P1,
        rbac: RouteRbacPolicy::Rpc,
        target: DispatchTarget::Block(BlockRoute::Read),
    },
    RpcRoute {
        id: RouteId::BlockAdmin,
        path: "/v1/block/admin",
        opcode: opcode::BLOCK_ADMIN,
        qos: QosTier::P1,
        rbac: RouteRbacPolicy::BlockAdmin,
        target: DispatchTarget::Block(BlockRoute::Admin),
    },
    RpcRoute {
        id: RouteId::ObjectsCall,
        path: "/v1/objects",
        opcode: opcode::OBJECTS,
        qos: QosTier::P1,
        rbac: RouteRbacPolicy::ObjectScope,
        target: DispatchTarget::Objects(ObjectRoute::Call),
    },
    RpcRoute {
        id: RouteId::ObjectsRead,
        path: "/v1/objects/read",
        opcode: opcode::OBJECTS_READ,
        qos: QosTier::P1,
        rbac: RouteRbacPolicy::ObjectScope,
        target: DispatchTarget::Objects(ObjectRoute::Read),
    },
    RpcRoute {
        id: RouteId::ObjectsWrite,
        path: "/v1/objects/write",
        opcode: opcode::OBJECTS_WRITE,
        qos: QosTier::P1,
        rbac: RouteRbacPolicy::ObjectScope,
        target: DispatchTarget::Objects(ObjectRoute::Write),
    },
    RpcRoute {
        id: RouteId::ObjectsActivation,
        path: wire::OBJECT_ACTIVATION_PATH,
        opcode: opcode::OBJECTS_ACTIVATION,
        qos: QosTier::P1,
        rbac: RouteRbacPolicy::ObjectScope,
        target: DispatchTarget::Objects(ObjectRoute::Activation),
    },
    RpcRoute {
        id: RouteId::ObjectsClone,
        path: wire::OBJECT_CLONE_PATH,
        opcode: opcode::OBJECTS_CLONE,
        qos: QosTier::P1,
        rbac: RouteRbacPolicy::ObjectScope,
        target: DispatchTarget::Objects(ObjectRoute::Clone),
    },
    RpcRoute {
        id: RouteId::FilesCall,
        path: wire::files::PATH,
        opcode: opcode::FILES,
        qos: QosTier::P1,
        rbac: RouteRbacPolicy::Files,
        target: DispatchTarget::Files(FilesRoute::Call),
    },
    RpcRoute {
        id: RouteId::FilesRead,
        path: wire::files::PATH_READ,
        opcode: opcode::FILES_READ,
        qos: QosTier::P1,
        rbac: RouteRbacPolicy::Files,
        target: DispatchTarget::Files(FilesRoute::Read),
    },
    RpcRoute {
        id: RouteId::FilesWrite,
        path: wire::files::PATH_WRITE,
        opcode: opcode::FILES_WRITE,
        qos: QosTier::P1,
        rbac: RouteRbacPolicy::Files,
        target: DispatchTarget::Files(FilesRoute::Write),
    },
    RpcRoute {
        id: RouteId::Catalog,
        path: wire::catalog::PATH,
        opcode: opcode::CATALOG,
        qos: QosTier::P1,
        rbac: RouteRbacPolicy::Catalog,
        target: DispatchTarget::Catalog,
    },
    RpcRoute {
        id: RouteId::TableOp,
        path: wire::table::PATH_OP,
        opcode: opcode::TABLE_OP,
        qos: QosTier::P1,
        rbac: RouteRbacPolicy::Table,
        target: DispatchTarget::Table(TableRoute::Op),
    },
    RpcRoute {
        id: RouteId::TableSplit,
        path: wire::table::PATH_SPLIT,
        opcode: opcode::TABLE_SPLIT,
        qos: QosTier::P1,
        rbac: RouteRbacPolicy::Rpc,
        target: DispatchTarget::Table(TableRoute::Split),
    },
    // P2: Background scrub / GC / telemetry / table admin
    RpcRoute {
        id: RouteId::AgentTelemetry,
        path: wire::agent::PATH_TELEMETRY,
        opcode: opcode::AGENT_TELEMETRY,
        qos: QosTier::P2,
        rbac: RouteRbacPolicy::Rpc,
        target: DispatchTarget::Agent(AgentRoute::ReadOnly),
    },
    RpcRoute {
        id: RouteId::TableAdmin,
        path: wire::table::PATH_ADMIN,
        opcode: opcode::TABLE_ADMIN,
        qos: QosTier::P2,
        rbac: RouteRbacPolicy::Rpc,
        target: DispatchTarget::Table(TableRoute::Admin),
    },
];

const ROUTE_COUNT: usize = ROUTE_TABLE.len();

const _: () = {
    let mut seen = [false; ROUTE_COUNT];
    let mut i = 0;
    while i < ROUTE_COUNT {
        let ord = ROUTE_TABLE[i].id.ordinal();
        assert!(ord < ROUTE_COUNT);
        assert!(!seen[ord], "duplicate RouteId in ROUTE_TABLE");
        seen[ord] = true;
        i += 1;
    }
};

/// Compile-time O(1) opcode -> `ROUTE_TABLE` index; rejects duplicate or reserved opcodes.
const OPCODE_INDEX: [Option<usize>; 256] = {
    let mut table = [None; 256];
    let mut i = 0;
    while i < ROUTE_COUNT {
        let op = ROUTE_TABLE[i].opcode;
        assert!(op != opcode::CREDIT, "ROUTE_TABLE must not claim CREDIT");
        assert!(
            op != opcode::CUSTOM_PATH,
            "ROUTE_TABLE must not claim CUSTOM_PATH"
        );
        let idx = op as usize;
        assert!(
            table[idx].is_none(),
            "duplicate GJRPC01 opcode in ROUTE_TABLE"
        );
        table[idx] = Some(i);
        i += 1;
    }
    table
};

const fn cmp_bytes(a: &[u8], b: &[u8]) -> i8 {
    let min_len = if a.len() < b.len() { a.len() } else { b.len() };
    let mut i = 0;
    while i < min_len {
        if a[i] < b[i] {
            return -1;
        }
        if a[i] > b[i] {
            return 1;
        }
        i += 1;
    }
    if a.len() < b.len() {
        -1
    } else if a.len() > b.len() {
        1
    } else {
        0
    }
}

/// Compile-time sorted `ROUTE_TABLE` indices by path for O(log N) lookup; rejects duplicates.
const PATH_INDEX: [usize; ROUTE_COUNT] = {
    let mut indices = [0usize; ROUTE_COUNT];
    let mut i = 0;
    while i < ROUTE_COUNT {
        indices[i] = i;
        i += 1;
    }
    let mut j = 1;
    while j < ROUTE_COUNT {
        let key = indices[j];
        let key_path = ROUTE_TABLE[key].path.as_bytes();
        let mut k = j;
        while k > 0 {
            let prev = indices[k - 1];
            let ord = cmp_bytes(ROUTE_TABLE[prev].path.as_bytes(), key_path);
            assert!(ord != 0, "duplicate RPC path in ROUTE_TABLE");
            if ord > 0 {
                indices[k] = prev;
                k -= 1;
            } else {
                break;
            }
        }
        indices[k] = key;
        j += 1;
    }
    indices
};

/// Resolve a `:7000` route path against [`ROUTE_TABLE`] in O(log N) with zero allocation.
#[inline]
pub(crate) fn lookup_by_path(path: &str) -> Option<&'static RpcRoute> {
    PATH_INDEX
        .binary_search_by(|&idx| ROUTE_TABLE[idx].path.cmp(path))
        .ok()
        .map(|pos| &ROUTE_TABLE[PATH_INDEX[pos]])
}

/// Resolve a `GJRPC01` opcode against [`ROUTE_TABLE`] in O(1).
#[inline]
pub(crate) fn lookup_by_opcode(op: u8) -> Option<&'static RpcRoute> {
    OPCODE_INDEX[op as usize].map(|idx| &ROUTE_TABLE[idx])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        metrics::RpcRoute as MetricsRpcRoute,
        rpc::qos::{opcode_for_route, tier_for_opcode, tier_for_route},
        server::rbac::{self, AuthorizedScope},
    };
    use hyper::HeaderMap;
    use model::Error;
    use pki::{PeerPrincipal, PeerRole};
    use std::collections::HashSet;

    const ROLES_CSI_NODE: &[PeerRole] = &[PeerRole::CsiNode];
    const ROLES_BLOCK_ADMIN: &[PeerRole] = &[
        PeerRole::CsiController,
        PeerRole::Controller,
        PeerRole::CliAdmin,
    ];
    const ROLES_AGENT_OR_CONTROLLER: &[PeerRole] = &[PeerRole::Agent, PeerRole::Controller];
    const ROLES_FILES: &[PeerRole] = &[
        PeerRole::GatewayNfs,
        PeerRole::GatewayWebdav,
        PeerRole::Console,
    ];
    const ROLES_CATALOG: &[PeerRole] = &[
        PeerRole::GatewayS3,
        PeerRole::GatewayNfs,
        PeerRole::GatewayWebdav,
        PeerRole::Console,
        PeerRole::Controller,
    ];
    const ROLES_AGENT_READ: &[PeerRole] = &[
        PeerRole::Controller,
        PeerRole::Console,
        PeerRole::CliAdmin,
        PeerRole::Agent,
        PeerRole::Autopilot,
    ];
    const ROLES_TABLE_OP: &[PeerRole] = &[
        PeerRole::GatewayTable,
        PeerRole::Console,
        PeerRole::Agent,
        PeerRole::Controller,
    ];
    const ROLES_TABLE_ADMIN: &[PeerRole] = &[
        PeerRole::Controller,
        PeerRole::Agent,
        PeerRole::Console,
        PeerRole::CliAdmin,
    ];
    const ROLES_PLATFORM_TABLE: &[PeerRole] = &[
        PeerRole::Agent,
        PeerRole::Controller,
        PeerRole::Console,
        PeerRole::IdVault,
        PeerRole::Autopilot,
        PeerRole::GatewayS3,
        PeerRole::GatewayNfs,
        PeerRole::GatewayTable,
        PeerRole::GatewayRegistry,
        PeerRole::GatewayWebdav,
        PeerRole::GatewaySqs,
        PeerRole::GatewayRdb,
        PeerRole::GatewayFunction,
        PeerRole::GatewayKvstore,
        PeerRole::CsiController,
        PeerRole::CliAdmin,
    ];

    fn expected_roles_for_route(route: &RpcRoute) -> &'static [PeerRole] {
        match route.target {
            DispatchTarget::Replication
            | DispatchTarget::Control
            | DispatchTarget::Table(TableRoute::Split) => ROLES_AGENT_OR_CONTROLLER,
            DispatchTarget::Agent(AgentRoute::ReadOnly) => ROLES_AGENT_READ,
            DispatchTarget::Block(BlockRoute::Call | BlockRoute::Read) => ROLES_CSI_NODE,
            DispatchTarget::Block(BlockRoute::Admin) => ROLES_BLOCK_ADMIN,
            DispatchTarget::Files(_) => ROLES_FILES,
            DispatchTarget::Catalog => ROLES_CATALOG,
            DispatchTarget::Table(TableRoute::Op) => ROLES_TABLE_OP,
            DispatchTarget::Table(TableRoute::Admin) => ROLES_TABLE_ADMIN,
            DispatchTarget::Table(TableRoute::PlatformOp | TableRoute::PlatformEnsure) => {
                ROLES_PLATFORM_TABLE
            }
            DispatchTarget::Agent(AgentRoute::Admin) | DispatchTarget::Objects(_) => &[],
        }
    }

    const ALL_ROLES: [PeerRole; 17] = [
        PeerRole::Agent,
        PeerRole::Controller,
        PeerRole::Console,
        PeerRole::IdVault,
        PeerRole::Autopilot,
        PeerRole::GatewayS3,
        PeerRole::GatewayNfs,
        PeerRole::GatewayTable,
        PeerRole::GatewayRegistry,
        PeerRole::GatewayWebdav,
        PeerRole::GatewaySqs,
        PeerRole::GatewayRdb,
        PeerRole::GatewayFunction,
        PeerRole::GatewayKvstore,
        PeerRole::CsiNode,
        PeerRole::CsiController,
        PeerRole::CliAdmin,
    ];

    fn principal(role: PeerRole) -> PeerPrincipal {
        PeerPrincipal {
            fingerprint: [0u8; 16],
            role,
            node_id: "node-1".into(),
        }
    }

    #[test]
    fn route_table_invariants_and_qos_opcode_parity() {
        assert_eq!(ROUTE_TABLE.len(), 27);

        let mut paths = HashSet::new();
        let mut opcodes = HashSet::new();
        for route in ROUTE_TABLE {
            assert!(route.path.starts_with("/v1/"));
            assert!(route.path.len() <= 64);
            assert!(paths.insert(route.path), "duplicate path: {}", route.path);
            assert!(
                opcodes.insert(route.opcode),
                "duplicate opcode: {:#x}",
                route.opcode
            );
            assert_eq!(lookup_by_path(route.path), Some(route));
            assert_eq!(lookup_by_opcode(route.opcode), Some(route));
            assert_eq!(opcode_for_route(route.path), route.opcode);
            assert_eq!(tier_for_route(route.path), route.qos);
            assert_eq!(tier_for_opcode(route.opcode), route.qos);
        }

        // Control frame & unknown fallback invariants.
        assert_eq!(lookup_by_opcode(opcode::CREDIT), None);
        assert_eq!(lookup_by_opcode(opcode::CUSTOM_PATH), None);
        assert_eq!(tier_for_opcode(opcode::CREDIT), QosTier::P0);
        assert_eq!(opcode_for_route("/v1/unknown"), opcode::CUSTOM_PATH);
        assert_eq!(tier_for_route("/v1/unknown"), QosTier::P1);
        assert_eq!(tier_for_opcode(opcode::CUSTOM_PATH), QosTier::P1);
    }

    #[test]
    fn route_table_covers_every_defined_gjrpc_route_opcode() {
        let defined = [
            opcode::QUORUM_REPLICATE,
            opcode::QUORUM_FENCE,
            opcode::QUORUM_FETCH,
            opcode::QUORUM_VOTE,
            opcode::QUORUM_SUPERSEDE,
            opcode::QUORUM_STAMP,
            opcode::AGENT_STATUS,
            opcode::AGENT_ADMIN,
            opcode::CONTROL,
            opcode::BLOCK,
            opcode::BLOCK_READ,
            opcode::BLOCK_ADMIN,
            opcode::OBJECTS,
            opcode::OBJECTS_READ,
            opcode::OBJECTS_WRITE,
            opcode::OBJECTS_ACTIVATION,
            opcode::OBJECTS_CLONE,
            opcode::FILES,
            opcode::FILES_READ,
            opcode::FILES_WRITE,
            opcode::CATALOG,
            opcode::TABLE_OP,
            opcode::TABLE_SPLIT,
            opcode::AGENT_TELEMETRY,
            opcode::TABLE_ADMIN,
            opcode::PLATFORM_TABLE_OP,
            opcode::PLATFORM_TABLE_ENSURE,
        ];
        assert_eq!(defined.len(), ROUTE_TABLE.len());
        for op in defined {
            assert!(
                lookup_by_opcode(op).is_some(),
                "opcode {op:#x} missing from ROUTE_TABLE"
            );
        }
    }

    #[test]
    fn route_table_rbac_exhaustive_parity_across_all_roles() {
        for route in ROUTE_TABLE {
            // Unauthenticated loopback mode succeeds for every known route.
            let headers = &HeaderMap::new();
            assert!(
                rbac::authorize_route(route.path, headers, false, None, false).is_ok(),
                "loopback mode must accept route {}",
                route.path
            );

            // Enforced mTLS without principal must fail closed for every route.
            assert!(matches!(
                rbac::authorize_route(route.path, headers, true, None, false),
                Err(Error::Unauthorized)
            ));

            for role in ALL_ROLES {
                let p = principal(role);
                let result = rbac::authorize_route(route.path, headers, true, Some(&p), false);
                match route.rbac {
                    RouteRbacPolicy::Rpc => {
                        let allowed = expected_roles_for_route(route);
                        if allowed.contains(&role) {
                            assert_eq!(result.unwrap(), AuthorizedScope::None);
                        } else {
                            assert!(matches!(result, Err(Error::Unauthorized)));
                        }
                    }
                    RouteRbacPolicy::BlockAdmin => {
                        let allowed = expected_roles_for_route(route);
                        if allowed.contains(&role) {
                            assert_eq!(
                                result.unwrap(),
                                AuthorizedScope::BlockAdmin { role: Some(role) }
                            );
                        } else {
                            assert!(matches!(result, Err(Error::Unauthorized)));
                        }
                    }
                    RouteRbacPolicy::Files => {
                        let allowed = expected_roles_for_route(route);
                        if allowed.contains(&role) {
                            assert_eq!(result.unwrap(), AuthorizedScope::Files { dataset: None });
                        } else {
                            assert!(matches!(result, Err(Error::Unauthorized)));
                        }
                    }
                    RouteRbacPolicy::Catalog => {
                        let allowed = expected_roles_for_route(route);
                        if allowed.contains(&role) {
                            assert_eq!(
                                result.unwrap(),
                                AuthorizedScope::Catalog { role: Some(role) }
                            );
                        } else {
                            assert!(matches!(result, Err(Error::Unauthorized)));
                        }
                    }
                    RouteRbacPolicy::Table | RouteRbacPolicy::PlatformTable => {
                        let allowed = expected_roles_for_route(route);
                        if allowed.contains(&role) {
                            assert_eq!(
                                result.unwrap(),
                                AuthorizedScope::Table { role: Some(role) }
                            );
                        } else {
                            assert!(matches!(result, Err(Error::Unauthorized)));
                        }
                    }
                    RouteRbacPolicy::AgentAdmin => {
                        if matches!(role, PeerRole::Controller | PeerRole::CliAdmin) {
                            assert_eq!(result.unwrap(), AuthorizedScope::None);
                        } else {
                            assert!(matches!(result, Err(Error::Unauthorized)));
                        }
                    }
                    RouteRbacPolicy::ObjectScope => {
                        let expected_ok = matches!(
                            role,
                            PeerRole::GatewayS3 | PeerRole::Console | PeerRole::Agent
                        );
                        if expected_ok {
                            assert_eq!(
                                result.unwrap(),
                                AuthorizedScope::Object {
                                    scope: "user".into()
                                }
                            );
                        } else {
                            assert!(matches!(result, Err(Error::Unauthorized)));
                        }
                    }
                }
            }
        }

        // Console admin opt-in strictly unlocks /v1/agent/admin.
        let console = principal(PeerRole::Console);
        assert!(matches!(
            rbac::authorize_route(
                wire::agent::PATH_ADMIN,
                &HeaderMap::new(),
                true,
                Some(&console),
                true,
            ),
            Ok(AuthorizedScope::None)
        ));

        // Unknown route fails with InvalidArgument.
        assert!(matches!(
            rbac::authorize_route("/v1/not-a-route", &HeaderMap::new(), false, None, false),
            Err(Error::InvalidArgument(_))
        ));
    }

    #[test]
    fn non_table_gateways_are_denied_user_table_op_at_dispatch() {
        let headers = &HeaderMap::new();
        for role in [
            PeerRole::GatewayNfs,
            PeerRole::GatewayRegistry,
            PeerRole::GatewayWebdav,
            PeerRole::GatewayS3,
        ] {
            let p = principal(role);
            assert!(
                matches!(
                    rbac::authorize_route("/v1/table/op", headers, true, Some(&p), false),
                    Err(Error::Unauthorized)
                ),
                "{role:?} must be denied /v1/table/op"
            );
        }
        let p = principal(PeerRole::GatewayTable);
        assert!(rbac::authorize_route("/v1/table/op", headers, true, Some(&p), false).is_ok());
    }

    #[test]
    fn route_table_matches_metrics_route_classification() {
        for route in ROUTE_TABLE {
            let expected = match route.target {
                DispatchTarget::Block(BlockRoute::Call | BlockRoute::Read) => {
                    MetricsRpcRoute::Block
                }
                DispatchTarget::Block(BlockRoute::Admin) => MetricsRpcRoute::BlockAdmin,
                DispatchTarget::Replication => MetricsRpcRoute::ReplQuorum,
                DispatchTarget::Objects(_) => MetricsRpcRoute::Objects,
                DispatchTarget::Files(_) => MetricsRpcRoute::Files,
                DispatchTarget::Catalog => MetricsRpcRoute::Catalog,
                DispatchTarget::Agent(AgentRoute::ReadOnly) => MetricsRpcRoute::AgentRead,
                DispatchTarget::Agent(AgentRoute::Admin) => MetricsRpcRoute::AgentAdmin,
                DispatchTarget::Table(TableRoute::Op | TableRoute::PlatformOp) => {
                    MetricsRpcRoute::Table
                }
                DispatchTarget::Table(
                    TableRoute::Admin | TableRoute::Split | TableRoute::PlatformEnsure,
                ) => MetricsRpcRoute::TableAdmin,
                DispatchTarget::Control => MetricsRpcRoute::Other,
            };
            assert_eq!(
                MetricsRpcRoute::from_path(route.path),
                expected,
                "metrics bucket mismatch for {}",
                route.path
            );
        }
    }

    #[test]
    fn a76_every_route_id_dispatches_without_secondary_path_matching() {
        let mut route_ids = HashSet::new();
        let mut repl_routes = HashSet::new();
        for route in ROUTE_TABLE {
            assert!(
                route_ids.insert(route.id),
                "duplicate RouteId in ROUTE_TABLE: {:?}",
                route.id
            );
            assert_eq!(lookup_by_path(route.path).map(|r| r.id), Some(route.id));
            assert_eq!(lookup_by_opcode(route.opcode).map(|r| r.id), Some(route.id));
            if let RouteId::Replication(repl) = route.id {
                repl_routes.insert(repl);
            }
        }
        assert_eq!(route_ids.len(), ROUTE_TABLE.len());
        assert_eq!(
            repl_routes,
            HashSet::from([
                ReplicationRoute::Replicate,
                ReplicationRoute::Fence,
                ReplicationRoute::Fetch,
                ReplicationRoute::Vote,
                ReplicationRoute::Supersede,
                ReplicationRoute::Stamp,
            ])
        );

        let repl_server_src = include_str!("../replication/server.rs");
        assert!(
            !repl_server_src.contains("request.path("),
            "crates/transport/src/replication/server.rs must dispatch on typed ReplicationRoute, never request.path()"
        );
        let dispatch_handler_src = include_str!("dispatch/handler.rs");
        assert!(
            !dispatch_handler_src.contains("DispatchTarget::"),
            "dispatch_authorized_route must dispatch on typed RouteId"
        );
    }
}
