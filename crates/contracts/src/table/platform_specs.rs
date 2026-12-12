//! Canonical `EnsurePlatformTableSpec` definitions for all `_gamja.<service>.<table>` tables.

use super::schema::{
    AttributeType, EnsurePlatformTableSpec, GlobalSecondaryIndex, KeyAttribute, KeySchema,
    LocalSecondaryIndex, PlatformService, Projection, TtlSpec,
};

fn key_attr(name: &str, kind: AttributeType) -> KeyAttribute {
    KeyAttribute {
        name: name.to_owned(),
        kind,
    }
}

mod function;
mod kvstore;
mod s3;
mod sqs;

/// Canonical `_gamja.auth.*` / `_gamja.idp.*` / `_gamja.vault.*` platform table names (single spelling SSOT).
pub const AUTH_DENIALS_TABLE: &str = "_gamja.auth.denials";
pub use super::denial::ATTR_TTL as AUTH_DENIALS_TTL_ATTR;
pub const IDP_DIRECTORY_TABLE: &str = "_gamja.idp.directory";
pub const IDP_OIDC_TABLE: &str = "_gamja.idp.oidc";
pub const IDP_TOKENS_TABLE: &str = "_gamja.idp.tokens";
pub const VAULT_SECRETS_TABLE: &str = "_gamja.vault.secrets";
pub const VAULT_KMS_AUDIT_TABLE: &str = "_gamja.vault.kms_audit";

pub use function::{
    ESM_BY_POLL_STATE_INDEX, FUNCTION_ALIAS_BY_TARGET_INDEX, FUNCTION_ALIAS_RECORD_TARGET_FIELD,
    FUNCTION_ALIAS_TARGET_KEY_ATTR, FUNCTION_ALIASES_TABLE, FUNCTION_INVOCATIONS_TABLE,
    FUNCTION_INVOCATIONS_TTL_ATTR, FUNCTION_ROW_PAYLOAD_ATTR, function_alias_target_key,
    function_alias_target_key_from_payload, function_alias_target_range, function_aliases_spec,
    function_event_invoke_configs_spec, function_event_source_mapping_claims_spec,
    function_event_source_mappings_spec, function_functions_spec, function_invocations_spec,
    function_platform_table_specs, function_policies_spec, function_versions_spec,
};
pub use kvstore::{
    KVSTORE_CLUSTERS_TABLE, KVSTORE_DATA_TABLE, KVSTORE_PUBSUB_TABLE, kvstore_clusters_spec,
    kvstore_data_spec, kvstore_platform_table_specs, kvstore_pubsub_spec,
};
pub use s3::{S3_NOTIFICATIONS_TABLE, s3_notifications_spec};
pub use sqs::{
    SQS_DLQ_TARGET_INDEX, SQS_MOVE_HANDLE_INDEX, SQS_MOVE_TASKS_TABLE, SQS_QUEUE_ARN_INDEX,
    SQS_QUEUES_TABLE, sqs_move_tasks_spec, sqs_platform_table_specs, sqs_queues_spec,
};

fn spec(
    service: PlatformService,
    name: &str,
    pk: (&str, AttributeType),
    sk: Option<(&str, AttributeType)>,
    gsis: Vec<GlobalSecondaryIndex>,
    ttl_attr: Option<&str>,
) -> EnsurePlatformTableSpec {
    EnsurePlatformTableSpec {
        name: name.to_owned(),
        service,
        key_schema: KeySchema {
            partition_key: key_attr(pk.0, pk.1),
            sort_key: sk.map(|(n, k)| key_attr(n, k)),
        },
        lsis: Vec::new(),
        gsis,
        ttl: ttl_attr.map(|attr| TtlSpec {
            attr_name: attr.to_owned(),
            enabled: true,
        }),
    }
}

fn epoch_gsi() -> GlobalSecondaryIndex {
    GlobalSecondaryIndex {
        name: "by_epoch".to_owned(),
        key_schema: KeySchema {
            partition_key: key_attr("epoch_bucket", AttributeType::String),
            sort_key: Some(key_attr("epoch", AttributeType::Number)),
        },
        projection: Projection::All,
    }
}

fn key_gsi() -> GlobalSecondaryIndex {
    GlobalSecondaryIndex {
        name: "by_key".to_owned(),
        key_schema: KeySchema {
            partition_key: key_attr("key_bucket", AttributeType::String),
            sort_key: Some(key_attr("full_key", AttributeType::String)),
        },
        projection: Projection::All,
    }
}

pub fn auth_policies_spec() -> EnsurePlatformTableSpec {
    spec(
        PlatformService::Auth,
        "_gamja.auth.policies",
        ("pk", AttributeType::String),
        Some(("sk", AttributeType::String)),
        vec![epoch_gsi(), key_gsi()],
        None,
    )
}

pub fn auth_resource_policies_spec() -> EnsurePlatformTableSpec {
    spec(
        PlatformService::Auth,
        "_gamja.auth.resource_policies",
        ("pk", AttributeType::String),
        Some(("sk", AttributeType::String)),
        vec![epoch_gsi(), key_gsi()],
        None,
    )
}

pub fn auth_sessions_spec() -> EnsurePlatformTableSpec {
    spec(
        PlatformService::Auth,
        "_gamja.auth.sessions",
        ("pk", AttributeType::String),
        Some(("sk", AttributeType::String)),
        vec![epoch_gsi(), key_gsi()],
        Some("ttl_secs"),
    )
}

/// Denial ingestion may insert a request once. Every gateway shares this wire condition.
pub fn auth_denials_insert_condition() -> super::ConditionExpr {
    super::ConditionExpr {
        expression: format!("attribute_not_exists({})", super::denial::ATTR_REQUEST_ID),
        expr_attr_names: Default::default(),
        expr_attr_values: Default::default(),
    }
}

/// Canonical access-denial audit table (`_gamja.auth.denials`), keyed by `(account, request_id)`
/// with a 7-day native TTL attribute (`ttl`).
pub fn auth_denials_spec() -> EnsurePlatformTableSpec {
    spec(
        PlatformService::Auth,
        AUTH_DENIALS_TABLE,
        (super::denial::ATTR_ACCOUNT, AttributeType::String),
        Some((super::denial::ATTR_REQUEST_ID, AttributeType::String)),
        Vec::new(),
        Some(AUTH_DENIALS_TTL_ATTR),
    )
}

/// Canonical S3 bucket metadata table (`_gamja.s3.buckets`), storing typed bucket records
/// (including optional bucket website configuration fields; never multipart operational state).
pub fn s3_buckets_spec() -> EnsurePlatformTableSpec {
    spec(
        PlatformService::S3,
        "_gamja.s3.buckets",
        ("bucket", AttributeType::String),
        Some(("record_key", AttributeType::String)),
        Vec::new(),
        None,
    )
}

/// Dedicated S3 multipart operational table (`_gamja.s3.multipart`) storing 64-way striped
/// quota counters, part staging intents, GC tasks, web-upload completion jobs, and TTL markers
/// with composite `(pk, sk)` keys and native `ttl_secs`.
pub fn s3_multipart_spec() -> EnsurePlatformTableSpec {
    spec(
        PlatformService::S3,
        "_gamja.s3.multipart",
        ("pk", AttributeType::String),
        Some(("sk", AttributeType::String)),
        Vec::new(),
        Some("ttl_secs"),
    )
}

pub fn s3_uploads_spec() -> EnsurePlatformTableSpec {
    spec(
        PlatformService::S3,
        "_gamja.s3.uploads",
        ("upload_id", AttributeType::String),
        None,
        vec![GlobalSecondaryIndex {
            name: "by_dataset".to_owned(),
            key_schema: KeySchema {
                partition_key: key_attr("dataset_key", AttributeType::String),
                sort_key: Some(key_attr("object_sort", AttributeType::String)),
            },
            projection: Projection::All,
        }],
        Some("ttl_secs"),
    )
}

pub fn s3_parts_spec() -> EnsurePlatformTableSpec {
    spec(
        PlatformService::S3,
        "_gamja.s3.parts",
        ("upload_id", AttributeType::String),
        Some(("part_number", AttributeType::Number)),
        Vec::new(),
        Some("ttl_secs"),
    )
}

pub fn registry_manifests_spec() -> EnsurePlatformTableSpec {
    spec(
        PlatformService::Registry,
        "_gamja.registry.manifests",
        ("repo", AttributeType::String),
        Some(("digest", AttributeType::String)),
        vec![GlobalSecondaryIndex {
            name: "by_kind".to_owned(),
            key_schema: KeySchema {
                partition_key: key_attr("kind", AttributeType::String),
                sort_key: Some(key_attr("repo_digest", AttributeType::String)),
            },
            projection: Projection::All,
        }],
        None,
    )
}

pub fn registry_tags_spec() -> EnsurePlatformTableSpec {
    spec(
        PlatformService::Registry,
        "_gamja.registry.tags",
        ("repo", AttributeType::String),
        Some(("tag", AttributeType::String)),
        vec![GlobalSecondaryIndex {
            name: "by_digest".to_owned(),
            key_schema: KeySchema {
                partition_key: key_attr("digest", AttributeType::String),
                sort_key: Some(key_attr("repo_tag", AttributeType::String)),
            },
            projection: Projection::All,
        }],
        None,
    )
}

pub fn registry_uploads_spec() -> EnsurePlatformTableSpec {
    spec(
        PlatformService::Registry,
        "_gamja.registry.uploads",
        ("record_kind", AttributeType::String),
        Some(("item_key", AttributeType::String)),
        Vec::new(),
        Some("ttl_secs"),
    )
}

/// Dedicated OCI registry repository catalog table (`_gamja.registry.repos`).
pub fn registry_repos_spec() -> EnsurePlatformTableSpec {
    spec(
        PlatformService::Registry,
        "_gamja.registry.repos",
        ("catalog", AttributeType::String),
        Some(("repo", AttributeType::String)),
        Vec::new(),
        None,
    )
}

/// Dedicated OCI registry manifest GC queue table (`_gamja.registry.gc`).
pub fn registry_gc_spec() -> EnsurePlatformTableSpec {
    spec(
        PlatformService::Registry,
        "_gamja.registry.gc",
        ("gc_kind", AttributeType::String),
        Some(("task_key", AttributeType::String)),
        Vec::new(),
        None,
    )
}

pub fn webdav_locks_spec() -> EnsurePlatformTableSpec {
    spec(
        PlatformService::Webdav,
        "_gamja.webdav.locks",
        ("scope_key", AttributeType::String),
        Some(("path_token", AttributeType::String)),
        vec![GlobalSecondaryIndex {
            name: "by_token".to_owned(),
            key_schema: KeySchema {
                partition_key: key_attr("token_id", AttributeType::String),
                sort_key: None,
            },
            projection: Projection::All,
        }],
        Some("ttl_secs"),
    )
}

pub fn nfs_leases_spec() -> EnsurePlatformTableSpec {
    spec(
        PlatformService::Nfs,
        "_gamja.nfs.leases",
        ("partition_key", AttributeType::String),
        Some(("record_key", AttributeType::String)),
        Vec::new(),
        Some("ttl_secs"),
    )
}

pub fn autorag_policies_spec() -> EnsurePlatformTableSpec {
    spec(
        PlatformService::Autorag,
        "_gamja.autorag.policies",
        ("policy_id", AttributeType::String),
        None,
        Vec::new(),
        None,
    )
}

pub fn autorag_outbox_spec() -> EnsurePlatformTableSpec {
    spec(
        PlatformService::Autorag,
        "_gamja.autorag.outbox",
        ("policy_id", AttributeType::String),
        Some(("event_id", AttributeType::String)),
        Vec::new(),
        None,
    )
}

pub fn autorag_dlq_spec() -> EnsurePlatformTableSpec {
    spec(
        PlatformService::Autorag,
        "_gamja.autorag.dlq",
        ("policy_id", AttributeType::String),
        Some(("entry_id", AttributeType::String)),
        Vec::new(),
        None,
    )
}

pub fn shield_quarantine_spec() -> EnsurePlatformTableSpec {
    spec(
        PlatformService::Shield,
        "_gamja.shield.quarantine",
        ("scope", AttributeType::String),
        Some(("principal_id", AttributeType::String)),
        Vec::new(),
        Some("ttl_secs"),
    )
}

pub fn shield_events_spec() -> EnsurePlatformTableSpec {
    spec(
        PlatformService::Shield,
        "_gamja.shield.events",
        ("scope", AttributeType::String),
        Some(("event_key", AttributeType::String)),
        Vec::new(),
        Some("ttl_secs"),
    )
}

pub fn rdb_clusters_spec() -> EnsurePlatformTableSpec {
    spec(
        PlatformService::Rdb,
        "_gamja.rdb.clusters",
        ("cluster_id", AttributeType::String),
        None,
        Vec::new(),
        None,
    )
}

pub fn rdb_databases_spec() -> EnsurePlatformTableSpec {
    spec(
        PlatformService::Rdb,
        "_gamja.rdb.databases",
        ("cluster_id", AttributeType::String),
        Some(("db_name", AttributeType::String)),
        Vec::new(),
        None,
    )
}

pub fn rdb_schemas_spec() -> EnsurePlatformTableSpec {
    spec(
        PlatformService::Rdb,
        "_gamja.rdb.schemas",
        ("db_id", AttributeType::String),
        Some(("schema_name", AttributeType::String)),
        Vec::new(),
        None,
    )
}

pub fn rdb_tables_spec() -> EnsurePlatformTableSpec {
    spec(
        PlatformService::Rdb,
        "_gamja.rdb.tables",
        ("db_id", AttributeType::String),
        Some(("table_key", AttributeType::String)),
        Vec::new(),
        None,
    )
}

pub fn rdb_indexes_spec() -> EnsurePlatformTableSpec {
    spec(
        PlatformService::Rdb,
        "_gamja.rdb.indexes",
        ("db_id", AttributeType::String),
        Some(("index_key", AttributeType::String)),
        Vec::new(),
        None,
    )
}

pub fn rdb_roles_spec() -> EnsurePlatformTableSpec {
    spec(
        PlatformService::Rdb,
        "_gamja.rdb.roles",
        ("cluster_id", AttributeType::String),
        Some(("role_name", AttributeType::String)),
        Vec::new(),
        None,
    )
}

pub fn rdb_snapshots_spec() -> EnsurePlatformTableSpec {
    spec(
        PlatformService::Rdb,
        "_gamja.rdb.snapshots",
        ("db_id", AttributeType::String),
        Some(("snapshot_id", AttributeType::String)),
        Vec::new(),
        None,
    )
}

/// Complete ordered set of `_gamja.rdb.*` catalog platform table specifications.
pub fn rdb_platform_table_specs() -> Vec<EnsurePlatformTableSpec> {
    vec![
        rdb_clusters_spec(),
        rdb_databases_spec(),
        rdb_schemas_spec(),
        rdb_tables_spec(),
        rdb_indexes_spec(),
        rdb_roles_spec(),
        rdb_snapshots_spec(),
    ]
}

pub fn csi_volumes_spec() -> EnsurePlatformTableSpec {
    spec(
        PlatformService::Csi,
        "_gamja.csi.volumes",
        ("cluster_id", AttributeType::String),
        Some(("record_key", AttributeType::String)),
        Vec::new(),
        None,
    )
}

pub fn csi_snapshots_spec() -> EnsurePlatformTableSpec {
    spec(
        PlatformService::Csi,
        "_gamja.csi.snapshots",
        ("cluster_id", AttributeType::String),
        Some(("snapshot_id", AttributeType::String)),
        Vec::new(),
        None,
    )
}

/// Complete ordered set of `_gamja.csi.*` platform table specifications.
pub fn csi_platform_table_specs() -> Vec<EnsurePlatformTableSpec> {
    vec![csi_volumes_spec(), csi_snapshots_spec()]
}

pub fn autopilot_leases_spec() -> EnsurePlatformTableSpec {
    spec(
        PlatformService::Autopilot,
        "_gamja.autopilot.leases",
        ("lease_key", AttributeType::String),
        None,
        Vec::new(),
        None,
    )
}

pub fn autopilot_state_spec() -> EnsurePlatformTableSpec {
    spec(
        PlatformService::Autopilot,
        "_gamja.autopilot.state",
        ("state_key", AttributeType::String),
        None,
        Vec::new(),
        None,
    )
}

pub fn autopilot_audit_spec() -> EnsurePlatformTableSpec {
    spec(
        PlatformService::Autopilot,
        "_gamja.autopilot.audit",
        ("stream_key", AttributeType::String),
        Some(("seq", AttributeType::Number)),
        Vec::new(),
        None,
    )
}

/// Complete ordered set of `_gamja.autopilot.*` platform table specifications.
pub fn autopilot_platform_table_specs() -> Vec<EnsurePlatformTableSpec> {
    vec![
        autopilot_leases_spec(),
        autopilot_state_spec(),
        autopilot_audit_spec(),
    ]
}

fn idp_gsi(name: &str, pk_name: &str, sk_name: &str) -> GlobalSecondaryIndex {
    GlobalSecondaryIndex {
        name: name.to_owned(),
        key_schema: KeySchema {
            partition_key: key_attr(pk_name, AttributeType::String),
            sort_key: Some(key_attr(sk_name, AttributeType::String)),
        },
        projection: Projection::All,
    }
}

/// Canonical unified Identity & SCIM 2.0 Directory table (`_gamja.idp.directory`).
pub fn idp_directory_spec() -> EnsurePlatformTableSpec {
    spec(
        PlatformService::Idp,
        IDP_DIRECTORY_TABLE,
        ("pk", AttributeType::String),
        Some(("sk", AttributeType::String)),
        vec![
            idp_gsi("gsi_email", "gsi_email_pk", "sk"),
            idp_gsi("gsi_client_id", "gsi_client_id_pk", "sk"),
            idp_gsi("gsi_tenant_group", "gsi_tenant_group_pk", "sk"),
            idp_gsi("gsi_kind", "entity_kind", "entity_sk"),
        ],
        Some("expires_at_sec"),
    )
}

/// Canonical federated Workload OIDC issuer registry table (`_gamja.idp.oidc`).
pub fn idp_oidc_spec() -> EnsurePlatformTableSpec {
    spec(
        PlatformService::Idp,
        IDP_OIDC_TABLE,
        ("pk", AttributeType::String),
        Some(("sk", AttributeType::String)),
        Vec::new(),
        None,
    )
}

/// Canonical IdP OAuth/OIDC token family table (`_gamja.idp.tokens`).
pub fn idp_tokens_spec() -> EnsurePlatformTableSpec {
    spec(
        PlatformService::Idp,
        IDP_TOKENS_TABLE,
        ("pk", AttributeType::String),
        Some(("sk", AttributeType::String)),
        vec![idp_gsi("gsi_family_id", "gsi_family_id_pk", "sk")],
        Some("expires_at_sec"),
    )
}

/// Canonical Vault secrets table (`_gamja.vault.secrets`).
pub fn vault_secrets_spec() -> EnsurePlatformTableSpec {
    spec(
        PlatformService::Vault,
        VAULT_SECRETS_TABLE,
        ("pk", AttributeType::String),
        Some(("sk", AttributeType::String)),
        vec![idp_gsi(
            "gsi_tenant_group",
            "gsi_tenant_group_pk",
            "gsi_tenant_group_sk",
        )],
        Some("expires_at_sec"),
    )
}

/// Canonical Vault KMS audit table (`_gamja.vault.kms_audit`).
pub fn vault_kms_audit_spec() -> EnsurePlatformTableSpec {
    spec(
        PlatformService::Vault,
        VAULT_KMS_AUDIT_TABLE,
        ("pk", AttributeType::String),
        Some(("sk", AttributeType::String)),
        Vec::new(),
        None,
    )
}

/// Canonical Console User Space resource ownership metadata table (`_gamja.console.owners`).
pub fn console_owners_spec() -> EnsurePlatformTableSpec {
    spec(
        PlatformService::Console,
        "_gamja.console.owners",
        ("resource_kind", AttributeType::String),
        Some(("resource_id", AttributeType::String)),
        Vec::new(),
        None,
    )
}
