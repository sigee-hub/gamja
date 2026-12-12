use super::*;
use crate::{crypto::StaticAutoUnseal, tests::open_test_vault};

async fn replay_fixture() -> Result<crate::tests::TestVaultHandle> {
    open_test_vault(Arc::new(StaticAutoUnseal::from_bytes([0x11; 32]))).await
}

fn seed_consumed(idp: &OidcIdp, used_in_payload: bool, expires_at_sec: u64) -> Result<()> {
    idp.dir
        .upsert_client(registration("client", &["openid"]), None)?;
    let rec = StoredRefreshToken {
        tenant: "acme".into(),
        family_id: "family".into(),
        client_id: "client".into(),
        user_id: "alice".into(),
        scope: "openid".into(),
        session_tags: BTreeMap::new(),
        auth_time: None,
        used: used_in_payload,
        expires_at_sec,
    };
    idp.store.put_json(
        idp.store.ids.idp_tokens,
        &format!("{PK_REFRESH_PREFIX}token"),
        SK_META,
        &rec,
        |item| {
            // A stale unused payload reaches the CAS, where the consumed flag forces conflict.
            item.insert("used".into(), AttributeValue::Bool(true));
            item.insert(
                "gsi_family_id_pk".into(),
                AttributeValue::S(rec.family_id.clone()),
            );
        },
    )
}

fn family_revoked(idp: &OidcIdp) -> Result<bool> {
    Ok(idp
        .store
        .get_item(
            idp.store.ids.idp_tokens,
            &format!("{PK_FAMILY_REVOKED_PREFIX}family"),
            SK_META,
        )?
        .is_some())
}

#[tokio::test]
async fn consumed_and_conflicting_refreshes_revoke_and_audit_once() -> Result<()> {
    for used_in_payload in [true, false] {
        let h = replay_fixture().await?;
        let idp = &h.svc.idp;
        seed_consumed(idp, used_in_payload, now_secs() + 3600)?;
        assert!(matches!(
            idp.refresh_token("token", "client", None),
            Err(Error::Unauthorized)
        ));
        assert!(family_revoked(idp)?);
        assert!(
            idp.store
                .get_item(
                    idp.store.ids.idp_tokens,
                    &format!("{PK_REFRESH_PREFIX}token"),
                    SK_META
                )?
                .is_none()
        );
        let events = idp.audit.list(0, 2)?;
        assert_eq!(events.len(), 1);
        let event = &events[0];
        assert_eq!(event.tenant, "acme");
        assert_eq!(event.actor, "alice");
        assert_eq!(event.action, "oidc:RefreshReplayKilledFamily");
        assert_eq!(event.target, "family");
        assert_eq!(event.outcome, "denied");
    }
    Ok(())
}

#[tokio::test]
async fn wrong_client_and_expired_tokens_are_denied_before_replay_handling() -> Result<()> {
    let h = replay_fixture().await?;
    let idp = &h.svc.idp;
    for (client, expiry) in [("other", now_secs() + 3600), ("client", now_secs())] {
        seed_consumed(idp, true, expiry)?;
        assert!(matches!(
            idp.refresh_token("token", client, None),
            Err(Error::Unauthorized)
        ));
        assert!(!family_revoked(idp)?);
        assert!(idp.audit.list(0, 1)?.is_empty());
    }
    Ok(())
}

fn registration(name: &str, scopes: &[&str]) -> OAuthClientRecord {
    OAuthClientRecord {
        tenant: "acme".into(),
        client_id: name.into(),
        client_secret_hash: None,
        confidential: false,
        redirect_uris: vec!["https://example.org/cb".into()],
        allowed_scopes: scopes.iter().map(|s| s.to_string()).collect(),
        principal_tags: BTreeMap::new(),
        transitive_tag_keys: vec![],
        revocation_webhook_url: None,
        enabled: true,
        created_at_ms: 1,
    }
}

fn assert_scope(idp: &OidcIdp, token: &TokenResponse, expected: &str) -> Result<()> {
    assert_eq!(token.scope.as_deref(), Some(expected));
    let claims = idp.verify_access_token(&token.access_token)?;
    assert_eq!(claims.scope.as_deref(), Some(expected));
    Ok(())
}

fn invalid<T>(result: Result<T>) {
    assert!(matches!(result, Err(Error::InvalidArgument(msg)) if msg.as_ref() == "invalid_scope"));
}

async fn scope_fixture() -> Result<crate::tests::TestVaultHandle> {
    let h = replay_fixture().await?;
    h.svc.bootstrap_auto_unseal()?;
    h.svc
        .dir
        .create_user(&crate::idp::directory::CreateUserReq {
            tenant: "acme".into(),
            user_id: "alice".into(),
            email: "alice@example.org".into(),
            password: None,
            email_verified: true,
            principal_tags: BTreeMap::new(),
            transitive_tag_keys: vec![],
        })?;
    Ok(h)
}

fn authorize(idp: &OidcIdp, scope: Option<&str>) -> Result<String> {
    let mut req = serde_json::json!({
        "tenant":"acme","user_id":"alice","client_id":"client",
        "redirect_uri":"https://example.org/cb",
        "code_challenge": URL_SAFE_NO_PAD.encode(Sha256::digest(b"verifier")),
        "code_challenge_method":"S256"
    });
    if let Some(scope) = scope {
        req["scope"] = scope.into();
    }
    idp.issue_auth_code(&serde_json::from_value(req).expect("authorize request"))
}

fn redeem(idp: &OidcIdp, code: &str) -> Result<TokenResponse> {
    idp.exchange_auth_code(code, "client", "https://example.org/cb", "verifier")
}

#[tokio::test]
async fn code_device_and_machine_scopes_follow_registration() -> Result<()> {
    let h = scope_fixture().await?;
    let idp = &h.svc.idp;
    for (scopes, expected) in [(&["email", "orbit:Map"][..], "email"), (&[][..], "")] {
        let mut client = registration("client", scopes);
        client.confidential = true;
        let client = idp.dir.upsert_client(client, Some("MachineSecret!123"))?;
        let device = |scope| idp.start_device_authorization("acme", "client", scope);
        let machine = |scope| idp.mint_client_credentials_token("acme", "client", &client, scope);
        for bad in ["email orbit:map", "openid"] {
            invalid(authorize(idp, Some(bad)));
            invalid(device(Some(bad)));
            invalid(machine(bad));
        }
        assert_scope(idp, &redeem(idp, &authorize(idp, None)?)?, expected)?;
        let code = device(None)?.device_code;
        idp.approve_device_code(&code, "acme", "alice", true)?;
        assert_scope(idp, &idp.exchange_device_code(&code, "client")?, expected)?;
        assert_scope(idp, &machine("")?, "")?;
        if !scopes.is_empty() {
            let machine = idp.client_credentials(
                "acme",
                "client",
                "MachineSecret!123",
                "orbit:Map  email orbit:Map",
            )?;
            assert_scope(idp, &machine, "orbit:Map email")?;
            let pending = authorize(idp, Some("email"))?;
            let code = device(Some("email"))?.device_code;
            idp.approve_device_code(&code, "acme", "alice", true)?;
            idp.dir.upsert_client(registration("client", &[]), None)?;
            assert_scope(idp, &redeem(idp, &pending)?, "")?;
            assert_scope(idp, &idp.exchange_device_code(&code, "client")?, "")?;
        }
    }
    Ok(())
}

#[tokio::test]
async fn refresh_and_exchange_cannot_regain_scope() -> Result<()> {
    let h = scope_fixture().await?;
    let idp = &h.svc.idp;
    let register = |name, scopes: &[&str]| idp.dir.upsert_client(registration(name, scopes), None);
    let all = ["openid", "orbit:Map", "email"];
    register("client", &all)?;
    register("target", &["openid"])?;
    let token = redeem(idp, &authorize(idp, Some("openid orbit:Map openid"))?)?;
    assert_scope(idp, &token, "openid orbit:Map")?;
    let rt = token.refresh_token.as_deref().expect("refresh");
    let exchange = |scope| idp.token_exchange(&token.access_token, "target", scope);
    assert_scope(idp, &exchange(None)?, "openid")?;
    invalid(exchange(Some("openid orbit:Map")));
    register("target", &all)?;
    invalid(exchange(Some("email")));
    assert_scope(idp, &exchange(Some("orbit:Map"))?, "orbit:Map")?;
    invalid(idp.refresh_token(rt, "client", Some("openid email")));
    let narrowed = idp.refresh_token(rt, "client", Some("orbit:Map"))?;
    assert_scope(idp, &narrowed, "orbit:Map")?;
    let rt = narrowed.refresh_token.as_deref().expect("successor");
    invalid(idp.refresh_token(rt, "client", Some("openid")));
    let rotated = idp.refresh_token(rt, "client", None)?;
    assert_scope(idp, &rotated, "orbit:Map")?;
    register("target", &[])?;
    invalid(exchange(Some("openid")));
    assert_scope(idp, &exchange(None)?, "")?;
    register("target", &all)?;
    register("client", &[])?;
    invalid(exchange(Some("orbit:Map")));
    assert_scope(idp, &exchange(None)?, "")?;
    let rt = rotated.refresh_token.as_deref().expect("rotated");
    invalid(idp.refresh_token(rt, "client", Some("orbit:Map")));
    let empty = idp.refresh_token(rt, "client", None)?;
    assert_scope(idp, &empty, "")?;
    register("client", &all)?;
    assert_scope(
        idp,
        &idp.refresh_token(
            empty.refresh_token.as_deref().expect("empty"),
            "client",
            None,
        )?,
        "",
    )?;
    Ok(())
}

#[tokio::test]
async fn http_preserves_omission_and_forwards_refresh_narrowing() -> Result<()> {
    use http::{HeaderMap, Method, StatusCode};
    use http_body_util::BodyExt;
    let h = scope_fixture().await?;
    let idp = &h.svc.idp;
    idp.dir
        .upsert_client(registration("client", &["email", "profile"]), None)?;
    let post = async |path: &str, form: String| {
        let response = h
            .svc
            .handle_raw(&Method::POST, path, &HeaderMap::new(), form.into(), None)
            .await;
        assert_eq!(response.status(), StatusCode::OK);
        response
            .into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes()
    };
    let device: DeviceAuthReply = serde_json::from_slice(
        &post(
            "/oauth2/device_authorization",
            "tenant=acme&client_id=client".into(),
        )
        .await,
    )
    .expect("device authorization");
    idp.approve_device_code(&device.device_code, "acme", "alice", true)?;
    let token = idp.exchange_device_code(&device.device_code, "client")?;
    assert_scope(idp, &token, "profile email")?;
    let rt = token.refresh_token.expect("refresh");
    let refresh: TokenResponse = serde_json::from_slice(
        &post(
            "/oauth2/token",
            format!("grant_type=refresh_token&refresh_token={rt}&client_id=client&scope=email"),
        )
        .await,
    )
    .expect("refresh response");
    assert_scope(idp, &refresh, "email")?;
    let exchange: TokenResponse = serde_json::from_slice(&post("/oauth2/token",format!("grant_type=urn:ietf:params:oauth:grant-type:token-exchange&subject_token={}&audience=client",refresh.access_token)).await).expect("exchange response");
    assert_scope(idp, &exchange, "")
}
