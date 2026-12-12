pub(super) const AGENT_POLICY_JSON: &str = r#"{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "AgentRpcRoutes",
      "Effect": "Allow",
      "Action": "peer:RpcInvoke",
      "Resource": [
        "arn:gamja:rpc:::/v1/repl/quorum/*",
        "arn:gamja:rpc:::/v1/repl/shard/*",
        "arn:gamja:rpc:::/v1/control",
        "arn:gamja:rpc:::/v1/table/split",
        "arn:gamja:rpc:::/v1/table/op",
        "arn:gamja:rpc:::/v1/table/admin",
        "arn:gamja:rpc:::/v1/platform-table/rpc",
        "arn:gamja:rpc:::/v1/platform-table/ensure",
        "arn:gamja:rpc:::/v1/agent/status",
        "arn:gamja:rpc:::/v1/agent/telemetry",
        "arn:gamja:rpc:::/v1/internal/id-vault/auto-rag/resolve-service-secret",
        "arn:gamja:rpc:::/v1/internal/id-vault/auto-rag/import-secret",
        "arn:gamja:rpc:::/v1/objects",
        "arn:gamja:rpc:::/v1/objects/read",
        "arn:gamja:rpc:::/v1/objects/write",
        "arn:gamja:rpc:::/v1/objects/activation",
        "arn:gamja:rpc:::/v1/objects/clone",
        "arn:gamja:rpc:::/v1/branch/call",
        "arn:gamja:rpc:::/v1/branch/table",
        "arn:gamja:rpc:::/v1/projection/read",
        "arn:gamja:rpc:::/v1/projection/write",
        "arn:gamja:rpc:::/v1/autorag/read",
        "arn:gamja:rpc:::/v1/autorag/event",
        "arn:gamja:rpc:::/v1/autorag/admin",
        "arn:gamja:rpc:::/v1/shield/read",
        "arn:gamja:rpc:::/v1/shield/event",
        "arn:gamja:rpc:::/v1/shield/admin",
        "arn:gamja:rpc:::/v1/rdb/*"
      ]
    },
    {
      "Sid": "AgentS3EventInvoke",
      "Effect": "Allow",
      "Action": "peer:RpcInvoke",
      "Resource": "arn:gamja:rpc:::/v1/internal/function/s3-event/invoke"
    },
    {
      "Sid": "AgentTableCompact",
      "Effect": "Allow",
      "Action": "peer:CompactVectors",
      "Resource": "*"
    },
    {
      "Sid": "AgentObjectScope",
      "Effect": "Allow",
      "Action": "peer:ObjectScope",
      "Resource": "arn:gamja:object-scope:::user"
    },
    {
      "Sid": "AgentPlatformTables",
      "Effect": "Allow",
      "Action": [
        "peer:PlatformTableRead",
        "peer:PlatformTableWrite",
        "gamja:InspectPlatformTable"
      ],
      "Resource": "arn:gamja:platform-table:::service/*"
    }
  ]
}"#;

pub(super) const CONTROLLER_POLICY_JSON: &str = r#"{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "ControllerRpcRoutes",
      "Effect": "Allow",
      "Action": "peer:RpcInvoke",
      "Resource": [
        "arn:gamja:rpc:::/v1/repl/quorum/*",
        "arn:gamja:rpc:::/v1/repl/shard/*",
        "arn:gamja:rpc:::/v1/control",
        "arn:gamja:rpc:::/v1/table/split",
        "arn:gamja:rpc:::/v1/table/op",
        "arn:gamja:rpc:::/v1/table/admin",
        "arn:gamja:rpc:::/v1/platform-table/rpc",
        "arn:gamja:rpc:::/v1/platform-table/ensure",
        "arn:gamja:rpc:::/v1/agent/status",
        "arn:gamja:rpc:::/v1/agent/telemetry",
        "arn:gamja:rpc:::/v1/catalog",
        "arn:gamja:rpc:::/v1/branch/call",
        "arn:gamja:rpc:::/v1/branch/table",
        "arn:gamja:rpc:::/v1/projection/read",
        "arn:gamja:rpc:::/v1/projection/write",
        "arn:gamja:rpc:::/v1/autorag/read",
        "arn:gamja:rpc:::/v1/autorag/event",
        "arn:gamja:rpc:::/v1/autorag/admin",
        "arn:gamja:rpc:::/v1/shield/read",
        "arn:gamja:rpc:::/v1/shield/event",
        "arn:gamja:rpc:::/v1/shield/admin",
        "arn:gamja:rpc:::/v1/rdb/*"
      ]
    },
    {
      "Sid": "ControllerPrivilegedRpc",
      "Effect": "Allow",
      "Action": ["peer:AgentAdmin", "peer:BlockAdmin", "peer:Consensus"],
      "Resource": [
        "arn:gamja:rpc:::/v1/agent/admin",
        "arn:gamja:rpc:::/v1/block/admin",
        "arn:gamja:rpc:::/v1/ctrl/consensus/*"
      ]
    },
    {
      "Sid": "ControllerTableCompact",
      "Effect": "Allow",
      "Action": "peer:CompactVectors",
      "Resource": "*"
    },
    {
      "Sid": "ControllerCatalogMutation",
      "Effect": "Allow",
      "Action": ["peer:CatalogCreate", "peer:CatalogDelete"],
      "Resource": "arn:gamja:catalog:::*"
    },
    {
      "Sid": "ControllerPlatformTables",
      "Effect": "Allow",
      "Action": [
        "peer:PlatformTableRead",
        "peer:PlatformTableWrite",
        "gamja:InspectPlatformTable"
      ],
      "Resource": "arn:gamja:platform-table:::service/*"
    }
  ]
}"#;

pub(super) const CONSOLE_POLICY_JSON: &str = r#"{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "ConsoleRpcRoutes",
      "Effect": "Allow",
      "Action": "peer:RpcInvoke",
      "Resource": [
        "arn:gamja:rpc:::/v1/agent/status",
        "arn:gamja:rpc:::/v1/agent/telemetry",
        "arn:gamja:rpc:::/v1/files",
        "arn:gamja:rpc:::/v1/files/read",
        "arn:gamja:rpc:::/v1/files/write",
        "arn:gamja:rpc:::/v1/catalog",
        "arn:gamja:rpc:::/v1/table/op",
        "arn:gamja:rpc:::/v1/table/admin",
        "arn:gamja:rpc:::/v1/platform-table/rpc",
        "arn:gamja:rpc:::/v1/platform-table/ensure",
        "arn:gamja:rpc:::/v1/objects",
        "arn:gamja:rpc:::/v1/objects/read",
        "arn:gamja:rpc:::/v1/objects/write",
        "arn:gamja:rpc:::/v1/objects/activation",
        "arn:gamja:rpc:::/v1/objects/clone",
        "arn:gamja:rpc:::/v1/branch/call",
        "arn:gamja:rpc:::/v1/branch/table",
        "arn:gamja:rpc:::/v1/projection/read",
        "arn:gamja:rpc:::/v1/projection/write",
        "arn:gamja:rpc:::/v1/autorag/read",
        "arn:gamja:rpc:::/v1/autorag/event",
        "arn:gamja:rpc:::/v1/autorag/admin",
        "arn:gamja:rpc:::/v1/shield/read",
        "arn:gamja:rpc:::/v1/shield/event",
        "arn:gamja:rpc:::/v1/shield/admin",
        "arn:gamja:rpc:::/v1/rdb/*"
      ]
    },
    {
      "Sid": "ConsoleAgentAdminOptIn",
      "Effect": "Allow",
      "Action": "peer:AgentAdmin",
      "Resource": "arn:gamja:rpc:::/v1/agent/admin",
      "Condition": {
        "Bool": { "gamja:allow_console_admin": "true" }
      }
    },
    {
      "Sid": "ConsoleTableCompact",
      "Effect": "Allow",
      "Action": "peer:CompactVectors",
      "Resource": "*"
    },
    {
      "Sid": "ConsoleObjectScopes",
      "Effect": "Allow",
      "Action": "peer:ObjectScope",
      "Resource": [
        "arn:gamja:object-scope:::user",
        "arn:gamja:object-scope:::protocol:registry",
        "arn:gamja:object-scope:::tenant:web-multipart-parts"
      ]
    },
    {
      "Sid": "ConsoleCatalogMutation",
      "Effect": "Allow",
      "Action": ["peer:CatalogCreate", "peer:CatalogDelete"],
      "Resource": "arn:gamja:catalog:::*"
    },
    {
      "Sid": "ConsolePlatformTableReadWrite",
      "Effect": "Allow",
      "Action": ["peer:PlatformTableRead", "peer:PlatformTableWrite"],
      "Resource": [
        "arn:gamja:platform-table:::service/auth/*",
        "arn:gamja:platform-table:::service/console/*",
        "arn:gamja:platform-table:::service/idp/*",
        "arn:gamja:platform-table:::service/s3/*",
        "arn:gamja:platform-table:::service/autorag/*"
      ]
    },
    {
      "Sid": "ConsolePlatformTableReadOnly",
      "Effect": "Allow",
      "Action": "peer:PlatformTableRead",
      "Resource": "arn:gamja:platform-table:::service/registry/*"
    },
    {
      "Sid": "ConsoleShieldQuarantineReadOnly",
      "Effect": "Allow",
      "Action": "peer:PlatformTableRead",
      "Resource": "arn:gamja:platform-table:::service/shield/_gamja.shield.quarantine"
    },
    {
      "Sid": "ConsoleInspectPlatformTable",
      "Effect": "Allow",
      "Action": "gamja:InspectPlatformTable",
      "Resource": "arn:gamja:platform-table:::service/*"
    }
  ]
}"#;

pub(super) const ID_VAULT_POLICY_JSON: &str = r#"{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "IdVaultRpcRoutes",
      "Effect": "Allow",
      "Action": "peer:RpcInvoke",
      "Resource": [
        "arn:gamja:rpc:::/v1/platform-table/rpc",
        "arn:gamja:rpc:::/v1/platform-table/ensure"
      ]
    },
    {
      "Sid": "IdVaultPlatformTableReadWrite",
      "Effect": "Allow",
      "Action": ["peer:PlatformTableRead", "peer:PlatformTableWrite"],
      "Resource": [
        "arn:gamja:platform-table:::service/idp/*",
        "arn:gamja:platform-table:::service/vault/*",
        "arn:gamja:platform-table:::service/auth/*"
      ]
    }
  ]
}"#;

pub(super) const AUTOPILOT_POLICY_JSON: &str = r#"{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "AutopilotRpcRoutes",
      "Effect": "Allow",
      "Action": "peer:RpcInvoke",
      "Resource": [
        "arn:gamja:rpc:::/v1/agent/status",
        "arn:gamja:rpc:::/v1/agent/telemetry",
        "arn:gamja:rpc:::/v1/platform-table/rpc",
        "arn:gamja:rpc:::/v1/platform-table/ensure"
      ]
    },
    {
      "Sid": "AutopilotPlatformTableReadWrite",
      "Effect": "Allow",
      "Action": ["peer:PlatformTableRead", "peer:PlatformTableWrite"],
      "Resource": "arn:gamja:platform-table:::service/autopilot/*"
    }
  ]
}"#;

pub(super) const CSI_NODE_POLICY_JSON: &str = r#"{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "CsiNodeRpcRoutes",
      "Effect": "Allow",
      "Action": "peer:RpcInvoke",
      "Resource": [
        "arn:gamja:rpc:::/v1/block",
        "arn:gamja:rpc:::/v1/block/read"
      ]
    }
  ]
}"#;

pub(super) const CSI_CONTROLLER_POLICY_JSON: &str = r#"{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "CsiControllerRpcRoutes",
      "Effect": "Allow",
      "Action": "peer:RpcInvoke",
      "Resource": [
        "arn:gamja:rpc:::/v1/platform-table/rpc",
        "arn:gamja:rpc:::/v1/platform-table/ensure"
      ]
    },
    {
      "Sid": "CsiControllerPlatformTableReadWrite",
      "Effect": "Allow",
      "Action": ["peer:PlatformTableRead", "peer:PlatformTableWrite"],
      "Resource": "arn:gamja:platform-table:::service/csi/*"
    },
    {
      "Sid": "CsiControllerBlockAdmin",
      "Effect": "Allow",
      "Action": "peer:BlockAdmin",
      "Resource": "arn:gamja:rpc:::/v1/block/admin"
    }
  ]
}"#;

pub(super) const CLI_ADMIN_POLICY_JSON: &str = r#"{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "CliAdminRpcRoutes",
      "Effect": "Allow",
      "Action": "peer:RpcInvoke",
      "Resource": [
        "arn:gamja:rpc:::/v1/agent/status",
        "arn:gamja:rpc:::/v1/agent/telemetry",
        "arn:gamja:rpc:::/v1/table/admin",
        "arn:gamja:rpc:::/v1/platform-table/rpc",
        "arn:gamja:rpc:::/v1/platform-table/ensure",
        "arn:gamja:rpc:::/v1/branch/call",
        "arn:gamja:rpc:::/v1/projection/read",
        "arn:gamja:rpc:::/v1/projection/write",
        "arn:gamja:rpc:::/v1/autorag/read",
        "arn:gamja:rpc:::/v1/autorag/admin"
      ]
    },
    {
      "Sid": "CliAdminPrivilegedRpc",
      "Effect": "Allow",
      "Action": ["peer:AgentAdmin", "peer:BlockAdmin"],
      "Resource": [
        "arn:gamja:rpc:::/v1/agent/admin",
        "arn:gamja:rpc:::/v1/block/admin"
      ]
    },
    {
      "Sid": "CliAdminTableCompact",
      "Effect": "Allow",
      "Action": "peer:CompactVectors",
      "Resource": "*"
    },
    {
      "Sid": "CliAdminAuthzPlatformTables",
      "Effect": "Allow",
      "Action": ["peer:PlatformTableRead", "peer:PlatformTableWrite"],
      "Resource": [
        "arn:gamja:platform-table:::service/auth/_gamja.auth.policies",
        "arn:gamja:platform-table:::service/auth/_gamja.auth.resource_policies"
      ]
    }
  ]
}"#;
