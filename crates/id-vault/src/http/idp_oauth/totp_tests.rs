use super::*;
use crate::{
    crypto::{StaticAutoUnseal, seal_aead},
    idp::{crypto_auth::totp_code_at, directory::CreateUserReq, types::OAuthClientRecord},
    tables::SYSTEM_TENANT,
    tests::open_test_vault,
};
use base64::{Engine, engine::general_purpose::STANDARD};
use model::time::now_secs;
use std::sync::Arc;

const TENANT: &str = "orchid-97";
const USER: &str = "violet.83";
const SECRET: &[u8] = b"\0\xffcustom raw key 699";

fn remote() -> FrontDoorTransport {
    FrontDoorTransport::resolved(Some(std::net::Ipv4Addr::LOCALHOST.into()), Some(true))
}

fn enroll(svc: &IdVaultService) -> Result<Value> {
    svc.bootstrap_auto_unseal()?;
    let request = json!({
        "tenant": TENANT, "user_id": USER, "email": "violet83@example.org",
        "password": "Orchid!Passw0rd", "email_verified": true, "client_id": "petal",
        "redirect_uri": "https://example.org/callback", "scope": "openid",
        "code_challenge": "u".repeat(43), "code_challenge_method": "S256"
    });
    svc.dir
        .create_user(&serde_json::from_value::<CreateUserReq>(request.clone()).unwrap())?;
    svc.dir.upsert_client(
        OAuthClientRecord {
            tenant: TENANT.into(),
            client_id: "petal".into(),
            client_secret_hash: None,
            redirect_uris: vec!["https://example.org/callback".into()],
            allowed_scopes: vec!["openid".into()],
            confidential: false,
            principal_tags: BTreeMap::new(),
            transitive_tag_keys: vec![],
            revocation_webhook_url: None,
            enabled: true,
            created_at_ms: 0,
        },
        None,
    )?;
    svc.dir.set_user_totp_secret(TENANT, USER, SECRET)?;
    Ok(request)
}

#[tokio::test]
async fn failed_issuance_still_consumes_totp() -> Result<()> {
    let h = open_test_vault(Arc::new(StaticAutoUnseal::from_bytes([17; 32]))).await?;
    let svc = &h.svc;
    let mut request = enroll(svc)?;
    request["totp_code"] = json!(totp_code_at(SECRET, now_secs())?);
    let mut invalid = request.clone();
    invalid["redirect_uri"] = json!("https://example.org/unregistered");
    let error = handle_oauth_authorize(svc, invalid, remote())
        .await
        .unwrap_err();
    assert!(
        matches!(&error, Error::InvalidArgument(msg) if msg.contains("redirect")),
        "{error:?}"
    );
    assert!(matches!(
        handle_oauth_authorize(svc, request, remote()).await,
        Err(Error::Unauthorized)
    ));
    Ok(())
}

#[tokio::test]
async fn concurrent_verifications_consume_totp_once() -> Result<()> {
    let h = open_test_vault(Arc::new(StaticAutoUnseal::from_bytes([17; 32]))).await?;
    let svc = &h.svc;
    svc.bootstrap_auto_unseal()?;
    let dek = svc.keys.tenant_dek(SYSTEM_TENANT)?;
    let sealed = STANDARD.encode(seal_aead(
        &dek,
        b"user-totp\0orchid-97\0violet.83",
        SECRET,
        1,
    )?);
    let code = totp_code_at(SECRET, now_secs())?;
    let start = std::sync::Barrier::new(2);
    let verify = || {
        start.wait();
        svc.dir.verify_user_totp(TENANT, USER, &sealed, &code)
    };
    let results = std::thread::scope(|scope| {
        let other = scope.spawn(verify);
        (verify(), other.join().unwrap())
    });
    assert!(
        matches!(
            results,
            (Ok(()), Err(Error::Unauthorized)) | (Err(Error::Unauthorized), Ok(()))
        ),
        "{results:?}"
    );
    Ok(())
}

#[tokio::test]
async fn enrolled_and_existing_secrets_authorize_once() -> Result<()> {
    let h = open_test_vault(Arc::new(StaticAutoUnseal::from_bytes([17; 32]))).await?;
    let svc = &h.svc;
    let mut request = enroll(svc)?;
    assert!(matches!(
        handle_oauth_authorize(svc, request.clone(), remote()).await,
        Err(Error::Unauthorized)
    ));
    request["totp_code"] = json!("12345x");
    assert!(matches!(
        handle_oauth_authorize(svc, request.clone(), remote()).await,
        Err(Error::Unauthorized)
    ));
    let code = totp_code_at(SECRET, now_secs())?;
    request["totp_code"] = json!(code);
    assert!(
        !handle_oauth_authorize(svc, request.clone(), remote())
            .await?
            .is_empty()
    );
    request["totp_code"] = json!(format!(" {code} "));
    assert!(matches!(
        handle_oauth_authorize(svc, request.clone(), remote()).await,
        Err(Error::Unauthorized)
    ));

    // Pin the persisted enrollment format independently of the production writer.
    let previous = b"previous enrollment";
    let dek = svc.keys.tenant_dek(SYSTEM_TENANT)?;
    let sealed = STANDARD.encode(seal_aead(
        &dek,
        b"user-totp\0orchid-97\0violet.83",
        previous,
        1,
    )?);
    svc.dir.update_user_cas(TENANT, USER, |user| {
        user.totp_sealed_b64 = Some(sealed.clone());
        Ok(())
    })?;
    request["totp_code"] = json!(totp_code_at(previous, now_secs())?);
    assert!(
        !handle_oauth_authorize(svc, request, remote())
            .await?
            .is_empty()
    );
    Ok(())
}

#[tokio::test]
async fn totp_rejects_substitution_corruption_and_alternate_context() -> Result<()> {
    let h = open_test_vault(Arc::new(StaticAutoUnseal::from_bytes([19; 32]))).await?;
    let svc = &h.svc;
    svc.bootstrap_auto_unseal()?;
    let dek = svc.keys.tenant_dek(SYSTEM_TENANT)?;
    let mut raw = seal_aead(&dek, b"user-totp\0orchid-97\0violet.83", SECRET, 1)?;
    let sealed = STANDARD.encode(&raw);
    let code = totp_code_at(SECRET, now_secs())?;
    for (tenant, user) in [("other", USER), (TENANT, "other")] {
        assert!(matches!(
            svc.dir.verify_user_totp(tenant, user, &sealed, &code),
            Err(Error::Unauthorized)
        ));
    }
    assert!(svc.dir.set_user_totp_secret("a\0b", USER, SECRET).is_err());
    assert!(svc.dir.set_user_totp_secret(TENANT, USER, &[]).is_err());
    *raw.last_mut().unwrap() ^= 1;
    let wrong = seal_aead(&dek, b"totp\0orchid-97\0violet.83", SECRET, 1)?;
    for bad in [STANDARD.encode(raw), STANDARD.encode(wrong), "%%%".into()] {
        assert!(svc.dir.verify_user_totp(TENANT, USER, &bad, &code).is_err());
    }
    svc.dir.verify_user_totp(TENANT, USER, &sealed, &code)
}
