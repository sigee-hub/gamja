use super::{IdVaultService, StaticAutoUnseal, call_sigv4, open_test_vault};
use crate::kms::KmsKeyMeta;
use auth::static_key::{CreateStaticKeyRequest, StaticKeyCreated};
use http::StatusCode;
use model::Result;
use serde_json::{Value, json};
use std::sync::Arc;

struct Client<'a> {
    svc: &'a IdVaultService,
    key: StaticKeyCreated,
}

impl<'a> Client<'a> {
    async fn new(svc: &'a IdVaultService, name: &str, action: &str) -> Result<Self> {
        let key=svc.authority.create_static_key_as_root(CreateStaticKeyRequest {
 name:name.into(), description:String::new(),namespace:None,role_arn:None,expires_at:None,
 policy_json:Some(json!({"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":action,"Resource":"*"}]}).to_string())
 }).await?;
        Ok(Self { svc, key })
    }

    async fn request(&self, op: &str, body: Value, branch: &str, expected: StatusCode) -> Value {
        let (service, prefix) = if branch.is_empty() {
            ("kms", "TrentService")
        } else {
            ("secretsmanager", "secretsmanager")
        };
        let headers = [("x-gamja-branch", branch)];
        let (status, raw) = call_sigv4(
            self.svc,
            service,
            "/",
            Some(&format!("{prefix}.{op}")),
            &self.key.access_key,
            self.key.secret_access_key.expose_secret(),
            None,
            serde_json::to_vec(&body).unwrap(),
            if branch.is_empty() { &[] } else { &headers },
        )
        .await;
        let value: Value = serde_json::from_slice(&raw).unwrap();
        assert_eq!(status, expected, "{op} {value}");
        value
    }
}

#[tokio::test]
async fn keys_cross_storage_limit_and_alias_markers_are_scoped() -> Result<()> {
    let h = open_test_vault(Arc::new(StaticAutoUnseal::from_bytes([45; 32]))).await?;
    h.svc.bootstrap_auto_unseal()?;
    let c = Client::new(&h.svc, "catalog", "kms:*").await?;
    for i in 0..1025 {
        let key_id = format!("indigo-{i:04}");
        h.svc.kms.save_key_meta(&KmsKeyMeta {
            tenant: "root".into(),
            arn: format!("arn:gamja:kms:us-east-1:000000000000:key/{key_id}"),
            key_id,
            key_spec: "SYMMETRIC_DEFAULT".into(),
            key_usage: "ENCRYPT_DECRYPT".into(),
            description: String::new(),
            enabled: true,
            rotation_enabled: false,
            active_version: 1,
            created_at_ms: 1,
            tags: Default::default(),
            public_key_spki_b64: None,
        })?;
    }
    let ok = StatusCode::OK;
    let bad = StatusCode::BAD_REQUEST;
    let first = c.request("ListKeys", json!({"Limit":1000}), "", ok).await;
    assert_eq!(first["Truncated"], true);
    assert_eq!(first["Keys"].as_array().unwrap().len(), 1000);
    let marker = first["NextMarker"].as_str().unwrap();
    assert!(matches!(
        crate::tables::ListRequest::new(
            &h.svc.keys,
            "other",
            contracts::iam_actions::kms::LIST_KEYS,
            "KMS#KEY#other",
            None,
            &json!({"Marker":marker}),
            ("Limit", "Marker", 1000)
        ),
        Err(model::Error::InvalidArgument(_))
    ));
    let second = c
        .request("ListKeys", json!({"Limit":25,"Marker":marker}), "", ok)
        .await;
    assert_eq!(second["Truncated"], false);
    assert!(second.get("NextMarker").is_none());
    let ids: Vec<_> = [&first, &second]
        .into_iter()
        .flat_map(|p| p["Keys"].as_array().unwrap())
        .map(|v| v["KeyId"].as_str().unwrap())
        .collect();
    assert_eq!(
        ids,
        (0..1025)
            .map(|i| format!("indigo-{i:04}"))
            .collect::<Vec<_>>()
    );
    for body in [
        json!({"Limit":0}),
        json!({"Limit":1001}),
        json!({"Marker":42}),
        json!({"Marker":format!("{marker}A")}),
    ] {
        c.request("ListKeys", body, "", bad).await;
    }
    c.request("ListAliases", json!({"Marker":marker}), "", bad)
        .await;
    let denied = Client::new(
        &h.svc,
        "restricted",
        contracts::iam_actions::kms::LIST_ALIASES,
    )
    .await?;
    denied
        .request(
            "ListKeys",
            json!({"Marker":marker}),
            "",
            StatusCode::FORBIDDEN,
        )
        .await;
    for name in ["alias/lunar", "alias/solar"] {
        c.request(
            "CreateAlias",
            json!({"AliasName":name,"TargetKeyId":"indigo-0001"}),
            "",
            ok,
        )
        .await;
    }
    let a = c
        .request(
            "ListAliases",
            json!({"Limit":1,"KeyId":"indigo-0001"}),
            "",
            ok,
        )
        .await;
    assert_eq!(a["Aliases"][0]["AliasName"], "alias/lunar");
    c.request("ListAliases", json!({"Marker":a["NextMarker"]}), "", bad)
        .await;
    let b = c
        .request(
            "ListAliases",
            json!({"Marker":a["NextMarker"],"KeyId":"indigo-0001"}),
            "",
            ok,
        )
        .await;
    assert_eq!(b["Aliases"][0]["AliasName"], "alias/solar");
    assert_eq!(b["Truncated"], false);
    Ok(())
}

#[tokio::test]
async fn filtered_secrets_and_version_tokens_preserve_scope_and_exhaustion() -> Result<()> {
    let h = open_test_vault(Arc::new(StaticAutoUnseal::from_bytes([46; 32]))).await?;
    h.svc.bootstrap_auto_unseal()?;
    let c = Client::new(&h.svc, "orchard", "secretsmanager:*").await?;
    let ok = StatusCode::OK;
    let bad = StatusCode::BAD_REQUEST;
    let branch = "orchard";
    for i in 0..10 {
        let name = format!("pear/{i}");
        c.request(
            "CreateSecret",
            json!({"Name":name,"SecretString":"private-value","ClientRequestToken":"violet"}),
            branch,
            ok,
        )
        .await;
        if i < 8 {
            c.request("DeleteSecret", json!({"SecretId":name}), branch, ok)
                .await;
        }
    }
    let first = c
        .request("ListSecrets", json!({"MaxResults":1}), branch, ok)
        .await;
    assert_eq!(first["SecretList"], json!([]));
    let token = first["NextToken"].as_str().unwrap();
    c.request("ListSecrets", json!({"NextToken":token}), "other", bad)
        .await;
    c.request(
        "ListSecrets",
        json!({"NextToken":token,"IncludePlannedDeletion":true}),
        branch,
        bad,
    )
    .await;
    for body in [
        json!({"NextToken":"!"}),
        json!({"MaxResults":101}),
        json!({"MaxResults":-1}),
    ] {
        c.request("ListSecrets", body, branch, bad).await;
    }
    let last = c
        .request(
            "ListSecrets",
            json!({"MaxResults":2,"NextToken":token}),
            branch,
            ok,
        )
        .await;
    assert_eq!(last["SecretList"][0]["Name"], "pear/8");
    assert_eq!(last["SecretList"][1]["Name"], "pear/9");
    assert!(last.get("NextToken").is_none());
    c.request(
        "PutSecretValue",
        json!({"SecretId":"pear/8","SecretString":"private-value","ClientRequestToken":"yellow"}),
        branch,
        ok,
    )
    .await;
    let a = c
        .request(
            "ListSecretVersionIds",
            json!({"SecretId":"pear/8","MaxResults":1}),
            branch,
            ok,
        )
        .await;
    let next = a["NextToken"].as_str().unwrap();
    c.request(
        "ListSecretVersionIds",
        json!({"SecretId":"pear/9","NextToken":next}),
        branch,
        bad,
    )
    .await;
    let b = c
        .request(
            "ListSecretVersionIds",
            json!({"SecretId":"pear/8","NextToken":next,"MaxResults":1}),
            branch,
            ok,
        )
        .await;
    assert_eq!(a["Versions"][0]["VersionId"], "violet");
    assert_eq!(b["Versions"][0]["VersionId"], "yellow");
    assert!(b.get("NextToken").is_none());
    for response in [last, a, b] {
        assert!(!response.to_string().contains("private-value"));
    }
    Ok(())
}
