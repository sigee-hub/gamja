use crate::{
    IdVaultConfig, IdVaultService,
    crypto::{
        ShamirUnsealProvider, StaticAutoUnseal, UnsealProvider, shamir_reconstruct, shamir_split,
    },
    idp::{
        EmailTransportMode, InMemoryMailSender, MailMessage,
        directory::CreateUserReq,
        mail::{PutEmailSettingsReq, save_email_settings},
        types::{EmailDomainPolicy, OAuthClientRecord, SimulateTokenReq},
        verify_email::{SendVerificationReq, VerifyEmailReq},
    },
    tables::{VaultStore, ensure_vault_tables, platform_table_specs},
};
use auth::{
    Authority, Config as AuthConfig,
    authz::{ActorAuthority, UpsertNamespaceInput, UpsertPolicyInput, UpsertRoleInput},
    sigv4::{SigV4Credentials, SigV4Request, SigV4Verifier, sha256_hex, sign_v4},
};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use bytes::Bytes;
use contracts::{
    replication::ReplicaGroupId,
    table::{
        EnsurePlatformTablesReply, EnsurePlatformTablesRequest, EnsuredPlatformTable,
        PartitionDirectoryPort, PartitionDirectorySnapshot, PartitionId, PartitionRange,
        PlatformTableClient, PlatformTableEnsurePort, ScanReq, TableId, TableName, TablePort,
        TableScanPort, TableSchema,
    },
};
use ed25519_dalek::SigningKey;
use http::{HeaderMap, HeaderValue, Method, StatusCode};
use http_body_util::BodyExt;
use model::{
    Error, Result,
    time::{format_rfc3339_utc, now_ms, now_secs},
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, sync::Arc};
use table::engine::TableEngine;
use tempfile::TempDir;
use volume::{Limits, Store, device::Group};

struct LocalTableEnsure {
    engine: Arc<TableEngine>,
}

impl PlatformTableEnsurePort for LocalTableEnsure {
    fn ensure_platform_tables(
        &self,
        req: &EnsurePlatformTablesRequest,
    ) -> Result<EnsurePlatformTablesReply> {
        req.validate()?;
        let mut next_id = self
            .engine
            .list_tables()?
            .iter()
            .map(|s| s.id.get())
            .max()
            .unwrap_or(0)
            .saturating_add(1)
            .max(1);
        let mut ensured = Vec::new();
        for spec in &req.tables {
            let tname = TableName::parse(&spec.name)?;
            match self.engine.get_table_schema_by_name(&tname) {
                Ok(existing) => {
                    ensured.push(EnsuredPlatformTable {
                        table_id: existing.id,
                        name: existing.name.clone(),
                        service: spec.service,
                        created: false,
                    });
                }
                Err(Error::NotFound) => {
                    let tid = TableId(next_id);
                    next_id += 1;
                    let schema = spec.to_table_schema(tid, now_ms())?;
                    self.engine.create_table(&schema)?;
                    ensured.push(EnsuredPlatformTable {
                        table_id: tid,
                        name: tname.to_string(),
                        service: spec.service,
                        created: true,
                    });
                }
                Err(e) => return Err(e),
            }
        }
        Ok(EnsurePlatformTablesReply { tables: ensured })
    }
}

impl PartitionDirectoryPort for LocalTableEnsure {
    fn get_table_schema(&self, table_id: TableId) -> Result<TableSchema> {
        self.engine.get_table_schema(table_id).map(|s| (*s).clone())
    }

    fn get_table_schema_by_name(&self, name: &TableName) -> Result<TableSchema> {
        self.engine
            .get_table_schema_by_name(name)
            .map(|s| (*s).clone())
    }

    fn get_directory(&self, table_id: TableId) -> Result<PartitionDirectorySnapshot> {
        Ok(PartitionDirectorySnapshot {
            table_id,
            epoch: 1,
            partitions: vec![self.route_key(table_id, &[])?],
        })
    }

    fn route_key(&self, table_id: TableId, _pk_bytes: &[u8]) -> Result<PartitionRange> {
        Ok(PartitionRange {
            id: PartitionId(1),
            table_id,
            start_key: Vec::new(),
            end_key: None,
            group_id: ReplicaGroupId([1u8; 16]),
            epoch: 1,
        })
    }
}

struct TestMemSlab {
    blobs: parking_lot::Mutex<std::collections::HashMap<[u8; 32], Bytes>>,
    next_id: std::sync::atomic::AtomicU64,
}

impl TestMemSlab {
    fn shared() -> Arc<dyn contracts::slab::SlabPort> {
        Arc::new(Self {
            blobs: parking_lot::Mutex::new(std::collections::HashMap::new()),
            next_id: std::sync::atomic::AtomicU64::new(1),
        })
    }
}

impl contracts::slab::SlabPort for TestMemSlab {
    fn put(&self, raw: &[u8]) -> Result<contracts::slab::ExtentPtr> {
        let cid = contracts::slab::ContentId::from_bytes(raw);
        self.blobs.lock().insert(cid.0, Bytes::copy_from_slice(raw));
        Ok(contracts::slab::ExtentPtr {
            content_id: cid,
            slab_id: contracts::slab::SlabId(
                self.next_id
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed),
            ),
            byte_offset: 0,
            stored_len: raw.len() as u32,
            raw_len: raw.len() as u32,
            codec: contracts::slab::Codec::Raw,
            delta_base: None,
        })
    }

    fn put_batch(
        &self,
        chunks: &[(&[u8], model::cdc::Sketch)],
    ) -> Result<Vec<contracts::slab::ExtentPtr>> {
        chunks.iter().map(|(raw, _)| self.put(raw)).collect()
    }

    fn put_stream(&self, input: &mut dyn std::io::Read) -> Result<Vec<contracts::slab::ExtentPtr>> {
        let mut buf = Vec::new();
        input.read_to_end(&mut buf)?;
        Ok(vec![self.put(&buf)?])
    }

    fn put_aligned(
        &self,
        raw: &[u8],
        _frame_bytes: usize,
    ) -> Result<Vec<contracts::slab::ExtentPtr>> {
        Ok(vec![self.put(raw)?])
    }

    fn pin(&self, ptr: &contracts::slab::ExtentPtr) -> Result<contracts::slab::ExtentPtr> {
        let _ = self.get(ptr)?;
        Ok(*ptr)
    }

    fn get(&self, ptr: &contracts::slab::ExtentPtr) -> Result<Bytes> {
        self.blobs
            .lock()
            .get(&ptr.content_id.0)
            .cloned()
            .ok_or(Error::NotFound)
    }

    fn get_batch(&self, ptrs: &[contracts::slab::ExtentPtr]) -> Result<Vec<Bytes>> {
        ptrs.iter().map(|p| self.get(p)).collect()
    }

    fn release(&self, _ptr: &contracts::slab::ExtentPtr) -> Result<()> {
        Ok(())
    }

    fn compact(&self) -> Result<contracts::slab::CompactReport> {
        Ok(contracts::slab::CompactReport::default())
    }
}

pub(crate) struct TestVaultHandle {
    _dir: TempDir,
    pub(crate) engine: Arc<TableEngine>,
    pub(crate) svc: Arc<IdVaultService>,
    pub(crate) mail: Arc<InMemoryMailSender>,
    pub(crate) platform_tables: PlatformTableClient,
}

pub(crate) async fn open_test_vault(unseal: Arc<dyn UnsealProvider>) -> Result<TestVaultHandle> {
    open_test_vault_with_guard(unseal, None).await
}

pub(crate) async fn open_test_vault_with_guard(
    unseal: Arc<dyn UnsealProvider>,
    password_guard_cfg: Option<crate::idp::password_guard::PasswordGuardConfig>,
) -> Result<TestVaultHandle> {
    open_test_vault_tuned(unseal, password_guard_cfg, |_| {}).await
}

/// [`open_test_vault`] with a caller-tuned credential-authority configuration.
pub(crate) async fn open_test_vault_with_auth(
    unseal: Arc<dyn UnsealProvider>,
    tune_auth: impl FnOnce(&mut AuthConfig),
) -> Result<TestVaultHandle> {
    open_test_vault_tuned(unseal, None, tune_auth).await
}

async fn open_test_vault_tuned(
    unseal: Arc<dyn UnsealProvider>,
    password_guard_cfg: Option<crate::idp::password_guard::PasswordGuardConfig>,
    tune_auth: impl FnOnce(&mut AuthConfig),
) -> Result<TestVaultHandle> {
    let dir = tempfile::tempdir()?;
    let img = dir.path().join("vol.img");
    let group = Group::create_image(&img, 64 * 1024 * 1024)?;
    let vol = Arc::new(Store::new(group, Limits::default())?);
    let engine = Arc::new(TableEngine::new(vol, TestMemSlab::shared()));
    let ensure = Arc::new(LocalTableEnsure {
        engine: Arc::clone(&engine),
    });
    let ids = ensure_vault_tables(ensure.as_ref(), ensure.as_ref())?;
    let ids2 = ensure_vault_tables(ensure.as_ref(), ensure.as_ref())?;
    assert_eq!(ids, ids2);
    let table_port: Arc<dyn TablePort> = Arc::clone(&engine) as Arc<dyn TablePort>;
    let platform_tables = PlatformTableClient::new(
        Arc::clone(&table_port),
        ensure.clone() as Arc<dyn PlatformTableEnsurePort>,
    );
    let mut auth_cfg = AuthConfig::new("https://id.gamja.test")?;
    auth_cfg.authz.security_max_staleness_secs = 3600;
    tune_auth(&mut auth_cfg);
    let authority = Authority::new(platform_tables.clone(), auth_cfg).await?;
    let vstore = VaultStore::new(table_port, ids);
    let mail = Arc::new(InMemoryMailSender::default());
    let mut svc = IdVaultService::new(
        vstore,
        authority,
        unseal,
        IdVaultConfig {
            issuer: "https://id.gamja.test".to_owned(),
            region: "us-east-1".to_owned(),
            admin_token: Some("adm-tok".to_owned().into()),
            allow_loopback_webhooks: true,
            ..IdVaultConfig::default()
        },
        Some(mail.clone()),
    );
    if let Some(pw_cfg) = password_guard_cfg {
        let mut cloned = (*svc).clone();
        cloned.password_guard = Arc::new(crate::idp::password_guard::PasswordGuard::new(pw_cfg));
        svc = Arc::new(cloned);
    }
    Ok(TestVaultHandle {
        _dir: dir,
        engine,
        svc,
        mail,
        platform_tables,
    })
}

fn amz_date_now() -> String {
    format_rfc3339_utc(now_secs())
        .chars()
        .filter(|c| *c != '-' && *c != ':')
        .collect()
}

#[allow(clippy::too_many_arguments)]
async fn call_sigv4(
    svc: &IdVaultService,
    service: &str,
    path: &str,
    target: Option<&str>,
    ak: &str,
    sk: &str,
    st: Option<&str>,
    body_bytes: Vec<u8>,
    extra: &[(&str, &str)],
) -> (StatusCode, Vec<u8>) {
    let date = amz_date_now();
    let payload_hash = sha256_hex(&body_bytes);
    let mut sign_hdrs = vec![("host", "id.gamja.test"), ("x-amz-date", date.as_str())];
    if let Some(t) = target {
        sign_hdrs.push(("x-amz-target", t));
    }
    if let Some(tok) = st {
        sign_hdrs.push(("x-amz-security-token", tok));
    }
    let auth_hdr = sign_v4(
        SigV4Credentials {
            access_key: ak,
            secret_key: sk,
            region: "us-east-1",
            service,
        },
        "POST",
        path,
        "",
        &sign_hdrs,
        &date,
        &payload_hash,
    );
    let mut headers = HeaderMap::new();
    headers.insert("host", HeaderValue::from_static("id.gamja.test"));
    headers.insert("x-amz-date", HeaderValue::from_str(&date).expect("hdr"));
    headers.insert(
        "authorization",
        HeaderValue::from_str(&auth_hdr).expect("auth"),
    );
    if let Some(t) = target {
        headers.insert("x-amz-target", HeaderValue::from_str(t).expect("target"));
    }
    if let Some(tok) = st {
        headers.insert(
            "x-amz-security-token",
            HeaderValue::from_str(tok).expect("tok"),
        );
    }
    for (k, v) in extra {
        headers.insert(
            http::header::HeaderName::from_bytes(k.as_bytes()).expect("hn"),
            HeaderValue::from_str(v).expect("hv"),
        );
    }
    let resp = svc
        .handle_raw(&Method::POST, path, &headers, Bytes::from(body_bytes), None)
        .await;
    let status = resp.status();
    let bytes = resp
        .into_body()
        .collect()
        .await
        .expect("body")
        .to_bytes()
        .to_vec();
    (status, bytes)
}

#[tokio::test]
async fn shamir_split_reconstruct_and_unseal_flow() -> Result<()> {
    let secret = [0x42u8; 32];
    let shares = shamir_split(&secret, 3, 5)?;
    assert_eq!(shares.len(), 5);
    let bad_rec = shamir_reconstruct(&shares[..2])?;
    assert_ne!(*bad_rec, secret);
    let rec = shamir_reconstruct(&[shares[0].clone(), shares[2].clone(), shares[4].clone()])?;
    assert_eq!(*rec, secret);

    let unseal = Arc::new(ShamirUnsealProvider::new(2, 3)?);
    let h = open_test_vault(unseal).await?;
    let svc = h.svc;
    assert!(svc.keys.is_sealed());
    let shares_out = svc.keys.init_shamir(2, 3)?;
    svc.keys.seal()?;
    assert!(svc.keys.is_sealed());
    svc.keys.submit_unseal_share(shares_out[0].clone())?;
    assert!(svc.keys.is_sealed());
    svc.keys.submit_unseal_share(shares_out[2].clone())?;
    assert!(!svc.keys.is_sealed());
    Ok(())
}

#[tokio::test]
async fn oidc_pkce_refresh_replay_email_domain_and_verification() -> Result<()> {
    let unseal = Arc::new(StaticAutoUnseal::from_bytes([0x11u8; 32]));
    let h = open_test_vault(unseal).await?;
    let (svc, mail) = (h.svc, h.mail);
    svc.bootstrap_auto_unseal()?;

    assert_eq!(platform_table_specs().tables.len(), 5);
    svc.dir.upsert_tenant(
        "acme",
        EmailDomainPolicy {
            allowed_email_domains: vec!["Acme.COM".to_owned()],
        },
    )?;

    // Blocked domain at user create
    let bad = svc.dir.create_user(&CreateUserReq {
        tenant: "acme".to_owned(),
        user_id: "bob".to_owned(),
        email: "bob@evil.org".to_owned(),
        password: Some("SuperSecret123!".to_owned()),
        principal_tags: BTreeMap::new(),
        transitive_tag_keys: Vec::new(),
        email_verified: false,
    });
    assert!(bad.is_err());

    // Allowed domain
    svc.dir.create_user(&CreateUserReq {
        tenant: "acme".to_owned(),
        user_id: "alice".to_owned(),
        email: "Alice@Acme.com".to_owned(),
        password: Some("SuperSecret123!".to_owned()),
        principal_tags: BTreeMap::from([("dept".to_owned(), "eng".to_owned())]),
        transitive_tag_keys: vec!["dept".to_owned()],
        email_verified: false,
    })?;

    save_email_settings(
        &svc.store,
        &svc.keys,
        "acme",
        &PutEmailSettingsReq {
            mode: EmailTransportMode::HttpWebhook,
            from_address: "noreply@acme.com".to_owned(),
            smtp_host: None,
            smtp_port: None,
            smtp_username: None,
            smtp_password: None,
            webhook_url: Some("https://hooks.acme.com/mail".to_owned()),
            webhook_token: Some("tok-1".to_owned()),
            allow_loopback: false,
        },
    )?;

    svc.email_verifier
        .send_verification(
            &svc.keys,
            &SendVerificationReq {
                tenant: "acme".to_owned(),
                user_id: "alice".to_owned(),
                email: None,
                client_ip: Some("10.0.0.1".to_owned()),
            },
        )
        .await?;
    let sent: Vec<MailMessage> = std::mem::take(&mut *mail.sent.lock());
    assert_eq!(sent.len(), 1);
    let otp = sent[0]
        .text_body
        .lines()
        .find_map(|l| l.strip_prefix("Verification code: "))
        .expect("otp");

    // Wrong OTP fails, correct OTP verifies email
    assert!(
        svc.email_verifier
            .verify_code(&VerifyEmailReq {
                tenant: "acme".to_owned(),
                user_id: "alice".to_owned(),
                otp: Some("000000".to_owned()),
                magic_token: None,
            })
            .is_err()
    );
    let v = svc.email_verifier.verify_code(&VerifyEmailReq {
        tenant: "acme".to_owned(),
        user_id: "alice".to_owned(),
        otp: Some(otp.to_owned()),
        magic_token: None,
    })?;
    assert!(v.verified);

    // OIDC PKCE + Refresh Rotation + Replay Family Kill
    svc.dir.upsert_client(
        OAuthClientRecord {
            tenant: "acme".to_owned(),
            client_id: "web-app".to_owned(),
            client_secret_hash: None,
            redirect_uris: vec!["https://app.acme.com/cb".to_owned()],
            allowed_scopes: vec![
                "openid".to_owned(),
                "profile".to_owned(),
                "email".to_owned(),
            ],
            confidential: false,
            principal_tags: BTreeMap::new(),
            transitive_tag_keys: Vec::new(),
            revocation_webhook_url: None,
            enabled: true,
            created_at_ms: now_ms(),
        },
        None,
    )?;
    let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    let code = svc
        .idp
        .issue_auth_code(&crate::idp::IssueAuthCodeReq {
            tenant: "acme".to_owned(),
            client_id: "web-app".to_owned(),
            user_id: "alice".to_owned(),
            redirect_uri: "https://app.acme.com/cb".to_owned(),
            scope: Some("openid profile email".to_owned()),
            code_challenge: challenge,
            code_challenge_method: "S256".to_owned(),
            nonce: None,
            session_tags: BTreeMap::new(),
        })
        .expect("issue_auth_code");
    let tok1 = svc
        .idp
        .exchange_auth_code(&code, "web-app", "https://app.acme.com/cb", verifier)
        .expect("exchange_auth_code");
    let refresh1 = tok1.refresh_token.clone().expect("rt1");
    let tok2 = svc
        .idp
        .refresh_token(&refresh1, "web-app", None)
        .expect("refresh1");
    let refresh2 = tok2.refresh_token.expect("rt2");
    // Replay refresh1 -> kills family, revoking refresh2 as well!
    assert!(svc.idp.refresh_token(&refresh1, "web-app", None).is_err());
    assert!(svc.idp.refresh_token(&refresh2, "web-app", None).is_err());
    assert!(svc.audit.verify_chain()? >= 3);
    Ok(())
}

async fn exchange_projected_identity(
    svc: Arc<IdVaultService>,
    projected_token: &str,
) -> Result<transport::public_client::credentials::Credentials> {
    use gateway_kit::http::{HttpServerConfig, serve_api_http};
    use std::{
        future::{Future, poll_fn},
        sync::atomic::{AtomicU64, AtomicUsize, Ordering},
        task::Poll,
        time::Duration,
    };
    use transport::{
        http_client::{HttpClient, HttpClientConfig},
        public_client::credentials::{
            CachingProvider, CredentialProvider, TokenSource, WebIdentityProvider,
        },
    };

    struct TestClock(AtomicU64);
    impl model::time::Clock for TestClock {
        fn now_ms(&self) -> u64 {
            self.0.load(Ordering::SeqCst)
        }
    }

    let dir = tempfile::tempdir()?;
    let path = dir.path().join("projected-token");
    model::fs::atomic_write(&path, projected_token.as_bytes(), Some(0o600))?;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let endpoint = format!("http://{}", listener.local_addr()?);
    let (stop, stopping) = tokio::sync::watch::channel(false);
    let calls = Arc::new(AtomicUsize::new(0));
    let count = calls.clone();
    let server = tokio::spawn(serve_api_http(
        listener,
        None,
        HttpServerConfig::api(4, Duration::from_secs(5), Duration::from_millis(200)),
        stopping,
        move |request, peer| {
            let svc = svc.clone();
            let count = count.clone();
            async move {
                assert_eq!(request.uri().path(), contracts::public_api::STS_PATH);
                if request.headers().contains_key(http::header::AUTHORIZATION) {
                    assert!(
                        request
                            .headers()
                            .contains_key(contracts::headers::amz::SECURITY_TOKEN)
                    );
                } else {
                    count.fetch_add(1, Ordering::SeqCst);
                }
                crate::http::handle_hyper_request(svc, request, peer.map(|addr| addr.ip()), None)
                    .await
            }
        },
    ));
    let provider = Arc::new(
        WebIdentityProvider::new(
            HttpClient::new(HttpClientConfig::default())?,
            &endpoint,
            TokenSource::File(path),
            "arn:gamja:iam::acme:role/PlatformAdmin",
            "alice-session",
        )
        .map_err(Error::backend)?,
    );
    let log_capture = model::log::LogCapture::new(model::log::LogLevel::Debug);
    let clock = Arc::new(TestClock(AtomicU64::new(now_ms())));
    let cache = Arc::new(CachingProvider::with_clock(provider, clock.clone()));
    let first = cache.credentials().await.map_err(Error::backend)?;
    let first_expiry = first.expires_at.expect("STS expiration");
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    clock.0.store((first_expiry - 301) * 1000, Ordering::SeqCst);
    assert_eq!(
        cache
            .credentials()
            .await
            .map_err(Error::backend)?
            .access_key_id,
        first.access_key_id
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    clock.0.store((first_expiry - 300) * 1000, Ordering::SeqCst);

    // Poll all 50 futures once before any socket I/O can complete on this
    // current-thread test runtime. This proves single flight even when the
    // refreshed STS expiry is still within the artificial clock's window.
    let mut waiters: Vec<_> = (0..50).map(|_| Box::pin(cache.credentials())).collect();
    let mut refreshed = Vec::with_capacity(50);
    poll_fn(|cx| {
        let mut index = 0;
        while index < waiters.len() {
            match waiters[index].as_mut().poll(cx) {
                Poll::Ready(result) => {
                    drop(waiters.swap_remove(index));
                    refreshed.push(result);
                }
                Poll::Pending => index += 1,
            }
        }
        if waiters.is_empty() {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    })
    .await;
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    let mut refreshed = refreshed.into_iter();
    let creds = refreshed
        .next()
        .expect("first result")
        .map_err(Error::backend)?;
    assert_ne!(creds.access_key_id, first.access_key_id);
    for result in refreshed {
        assert_eq!(
            result.map_err(Error::backend)?.access_key_id,
            creds.access_key_id
        );
    }
    let debug_output = format!("{creds:?}");
    assert!(!debug_output.contains(creds.secret_access_key.expose_secret()));
    assert!(
        !debug_output.contains(
            creds
                .session_token
                .as_ref()
                .expect("session token")
                .expose_secret()
        )
    );
    // Actual signed client call: verify the refreshed ASIA credentials are
    // accepted by the unchanged id-vault verifier at the configured edge origin.
    clock.0.store(now_ms(), Ordering::SeqCst);
    let client = transport::public_client::PublicClient::new(
        &endpoint,
        "us-east-1",
        cache.clone(),
        Arc::new(auth::sigv4::SigV4Signer),
        HttpClient::new(HttpClientConfig::default())?,
    )
    .map_err(Error::backend)?;
    let response = client
        .call(
            transport::public_client::ServiceId::Sts,
            http::Request::builder()
                .method(Method::POST)
                .uri(contracts::public_api::STS_PATH)
                .header(
                    http::header::CONTENT_TYPE,
                    "application/x-www-form-urlencoded",
                )
                .body(Bytes::from_static(
                    b"Action=GetCallerIdentity&Version=2011-06-15",
                ))
                .map_err(Error::backend)?,
        )
        .await
        .map_err(Error::backend)?;
    assert_eq!(response.status, StatusCode::OK);
    assert!(
        std::str::from_utf8(&response.body)
            .map_err(Error::backend)?
            .contains("GetCallerIdentityResult")
    );
    assert_eq!(calls.load(Ordering::SeqCst), 2);

    // Exercise signed HTTP error handling through the live id-vault STS endpoint.
    let signed_err = client
        .call(
            transport::public_client::ServiceId::Sts,
            http::Request::builder()
                .method(Method::POST)
                .uri(contracts::public_api::STS_PATH)
                .header(
                    http::header::CONTENT_TYPE,
                    "application/x-www-form-urlencoded",
                )
                .body(Bytes::from_static(
                    b"Action=UnsupportedAction&Version=2011-06-15",
                ))
                .map_err(Error::backend)?,
        )
        .await
        .expect_err("unsupported STS action must fail");
    assert!(matches!(
        signed_err,
        transport::public_client::PublicApiError::Response {
            status: StatusCode::BAD_REQUEST,
            code: transport::public_client::AwsErrorCode::InvalidParameterValue,
        }
    ));

    // Exercise STS WebIdentity exchange error handling with a test-only invalid
    // projected token and confirm neither token nor any credential secret leaks.
    let bad_token = "test-only-rejected-web-identity-token-sentinel";
    let bad_token_path = dir.path().join("rejected-token");
    model::fs::atomic_write(&bad_token_path, bad_token.as_bytes(), Some(0o600))?;
    let failing_provider = WebIdentityProvider::new(
        HttpClient::new(HttpClientConfig::default())?,
        &endpoint,
        TokenSource::File(bad_token_path),
        "arn:gamja:iam::acme:role/PlatformAdmin",
        "alice-session",
    )
    .map_err(Error::backend)?;
    let exchange_err = failing_provider
        .credentials()
        .await
        .expect_err("rejected projected token must fail STS exchange");
    assert!(matches!(
        exchange_err,
        transport::public_client::credentials::CredentialError::Sts(
            transport::public_client::PublicApiError::Response { .. }
        )
    ));
    assert_eq!(calls.load(Ordering::SeqCst), 3);

    let captured_logs = log_capture.snapshot();
    assert!(
        captured_logs.contains("exchanging web identity token via STS"),
        "{captured_logs}"
    );
    assert!(
        captured_logs.contains("STS web identity exchange failed"),
        "{captured_logs}"
    );
    assert!(
        captured_logs.contains("signed public API request"),
        "{captured_logs}"
    );
    assert!(
        captured_logs.contains("sending signed public API request"),
        "{captured_logs}"
    );
    assert!(
        captured_logs.contains("public API request failed"),
        "{captured_logs}"
    );
    for secret in [
        projected_token,
        bad_token,
        first.secret_access_key.expose_secret(),
        first
            .session_token
            .as_ref()
            .expect("first session token")
            .expose_secret(),
        creds.secret_access_key.expose_secret(),
        creds
            .session_token
            .as_ref()
            .expect("refreshed session token")
            .expose_secret(),
    ] {
        assert!(
            !captured_logs.contains(secret),
            "secret material leaked in captured logs"
        );
    }

    drop(client);
    stop.send(true).map_err(Error::backend)?;
    server.await.map_err(Error::backend)??;
    Ok(creds)
}

#[tokio::test]
async fn sts_secrets_kms_pki_ssh_and_audit_chain() -> Result<()> {
    let unseal = Arc::new(StaticAutoUnseal::from_bytes([0x22u8; 32]));
    let h = open_test_vault(unseal).await?;
    let svc = h.svc;
    svc.bootstrap_auto_unseal()?;

    svc.dir.create_user(&CreateUserReq {
        tenant: "acme".to_owned(),
        user_id: "alice".to_owned(),
        email: "alice@acme.com".to_owned(),
        password: None,
        principal_tags: BTreeMap::from([("env".to_owned(), "prod".to_owned())]),
        transitive_tag_keys: vec!["env".to_owned()],
        email_verified: true,
    })?;
    svc.dir.upsert_client(
        OAuthClientRecord {
            tenant: "acme".to_owned(),
            client_id: "cli".to_owned(),
            client_secret_hash: None,
            redirect_uris: vec!["http://localhost/cb".to_owned()],
            allowed_scopes: vec!["openid".to_owned(), "email".to_owned()],
            confidential: false,
            principal_tags: BTreeMap::new(),
            transitive_tag_keys: Vec::new(),
            revocation_webhook_url: None,
            enabled: true,
            created_at_ms: now_ms(),
        },
        None,
    )?;
    let root = ActorAuthority::root();
    svc.authority.authz_store().upsert_namespace(
        &root,
        UpsertNamespaceInput {
            namespace: "acme".to_owned(),
            display_name: None,
            description: None,
            boundary_policy_json: None,
        },
    )?;
    svc.authority.authz_store().upsert_policy(
        &root,
        UpsertPolicyInput {
            namespace: "acme".to_owned(),
            name: "vault-full".to_owned(),
            description: None,
            policy_json: json!({
                "Version": "2012-10-17",
                "Statement": [{
                    "Effect": "Allow",
                    "Action": ["secretsmanager:*", "kms:*", "pki:*", "ssh:*", "sts:AssumeRole"],
                    "Resource": "*",
                    "Condition": { "StringEquals": { "aws:PrincipalTag/env": "prod" } }
                }]
            })
            .to_string(),
        },
    )?;
    let trust_json = json!({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": { "Federated": "https://id.gamja.test" },
            "Action": ["sts:AssumeRoleWithWebIdentity", "sts:TagSession"],
            "Condition": { "Bool": { "gamja:email_verified": "true" } }
        }]
    })
    .to_string();
    svc.authority.authz_store().upsert_role(
        &root,
        UpsertRoleInput {
            namespace: "acme".to_owned(),
            name: "PlatformAdmin".to_owned(),
            description: None,
            trust_policy_json: trust_json,
            attached_policies: vec!["vault-full".to_owned()],
            inline_policy_json: None,
            permission_boundary: None,
            max_session_secs: 3600,
            allow_console_admin: false,
            enabled: true,
        },
    )?;
    svc.authority.sync_authz_epoch()?;

    let verifier = "v1234567890123456789012345678901234567890123";
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    let code = svc
        .idp
        .issue_auth_code(&crate::idp::IssueAuthCodeReq {
            tenant: "acme".to_owned(),
            client_id: "cli".to_owned(),
            user_id: "alice".to_owned(),
            redirect_uri: "http://localhost/cb".to_owned(),
            scope: Some("openid email".to_owned()),
            code_challenge: challenge,
            code_challenge_method: "S256".to_owned(),
            nonce: None,
            session_tags: BTreeMap::new(),
        })
        .expect("sts issue_auth_code");
    let oidc_tok = svc
        .idp
        .exchange_auth_code(&code, "cli", "http://localhost/cb", verifier)
        .expect("sts exchange_auth_code");
    let sim = svc.idp.simulate_token(
        &svc.iam,
        &SimulateTokenReq {
            tenant: "acme".to_owned(),
            user_id: "alice".to_owned(),
            role_arn: Some("arn:gamja:iam::acme:role/PlatformAdmin".to_owned()),
            action: Some("kms:Encrypt".to_owned()),
            resource: Some("*".to_owned()),
            client_id: Some("cli".to_owned()),
            scopes: vec!["openid".to_owned()],
            session_tags: BTreeMap::new(),
        },
    )?;
    assert_eq!(sim.role_trust_allowed, Some(true));
    assert_eq!(sim.action_allowed, Some(true));

    // Exercise the actual unsigned WebIdentity exchange over the shared HTTP
    // transport, including the refresh boundary and concurrent in-flight waiters.
    let creds = exchange_projected_identity(svc.clone(), &oidc_tok.access_token).await?;
    let ak = creds.access_key_id;
    let sk = creds.secret_access_key.expose_secret();
    let st = creds
        .session_token
        .as_ref()
        .expect("STS session token")
        .expose_secret();

    // Secrets Manager over SigV4 HTTP + branch isolation
    let (s, _) = call_sigv4(
        &svc,
        "secretsmanager",
        "/",
        Some("secretsmanager.CreateSecret"),
        &ak,
        sk,
        Some(st),
        serde_json::to_vec(&json!({ "Name": "db/pass", "SecretString": "s3cr3t!" })).expect("j"),
        &[],
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let (s, body) = call_sigv4(
        &svc,
        "secretsmanager",
        "/",
        Some("secretsmanager.GetSecretValue"),
        &ak,
        sk,
        Some(st),
        serde_json::to_vec(&json!({ "SecretId": "db/pass" })).expect("j"),
        &[],
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let got: Value = serde_json::from_slice(&body).expect("json");
    assert_eq!(got["SecretString"], "s3cr3t!");

    // Branch isolation: write on feat-1 does not affect main
    let (s, _) = call_sigv4(
        &svc,
        "secretsmanager",
        "/",
        Some("secretsmanager.CreateSecret"),
        &ak,
        sk,
        Some(st),
        serde_json::to_vec(&json!({ "Name": "db/pass", "SecretString": "branch-secret" }))
            .expect("j"),
        &[("x-gamja-branch", "feat-1")],
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let (_, b_feat) = call_sigv4(
        &svc,
        "secretsmanager",
        "/",
        Some("secretsmanager.GetSecretValue"),
        &ak,
        sk,
        Some(st),
        serde_json::to_vec(&json!({ "SecretId": "db/pass" })).expect("j"),
        &[("x-gamja-branch", "feat-1")],
    )
    .await;
    assert_eq!(
        serde_json::from_slice::<Value>(&b_feat).expect("j")["SecretString"],
        "branch-secret"
    );

    // KMS CreateKey + Encrypt + Decrypt (WITHOUT KeyId hint!) + Ed25519 Sign/Verify
    let (s, b) = call_sigv4(
        &svc,
        "kms",
        "/",
        Some("TrentService.CreateKey"),
        &ak,
        sk,
        Some(st),
        serde_json::to_vec(&json!({ "KeySpec": "SYMMETRIC_DEFAULT" })).expect("j"),
        &[],
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let key_id = serde_json::from_slice::<Value>(&b).expect("j")["KeyMetadata"]["KeyId"]
        .as_str()
        .expect("kid")
        .to_owned();
    let (s, b_enc) = call_sigv4(
        &svc,
        "kms",
        "/",
        Some("TrentService.Encrypt"),
        &ak,
        sk,
        Some(st),
        serde_json::to_vec(&json!({
            "KeyId": key_id,
            "Plaintext": STANDARD.encode(b"kms-envelope-test"),
            "EncryptionContext": { "bucket": "docs" }
        }))
        .expect("j"),
        &[],
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let cipher_b64 = serde_json::from_slice::<Value>(&b_enc).expect("j")["CiphertextBlob"]
        .as_str()
        .expect("cb")
        .to_owned();
    let (s, b_dec) = call_sigv4(
        &svc,
        "kms",
        "/",
        Some("TrentService.Decrypt"),
        &ak,
        sk,
        Some(st),
        serde_json::to_vec(&json!({
            "CiphertextBlob": cipher_b64,
            "EncryptionContext": { "bucket": "docs" }
        }))
        .expect("j"),
        &[],
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let dec_b64 = serde_json::from_slice::<Value>(&b_dec).expect("j")["Plaintext"]
        .as_str()
        .expect("pt")
        .to_owned();
    assert_eq!(STANDARD.decode(dec_b64).expect("d"), b"kms-envelope-test");

    // Asymmetric Ed25519 Sign/Verify
    let (_, b_ed) = call_sigv4(
        &svc,
        "kms",
        "/",
        Some("TrentService.CreateKey"),
        &ak,
        sk,
        Some(st),
        serde_json::to_vec(&json!({ "KeySpec": "ED25519" })).expect("j"),
        &[],
    )
    .await;
    let ed_id = serde_json::from_slice::<Value>(&b_ed).expect("j")["KeyMetadata"]["KeyId"]
        .as_str()
        .expect("ed")
        .to_owned();
    let (s, b_sig) = call_sigv4(
        &svc,
        "kms",
        "/",
        Some("TrentService.Sign"),
        &ak,
        sk,
        Some(st),
        serde_json::to_vec(&json!({
            "KeyId": ed_id,
            "Message": STANDARD.encode(b"sign-me"),
            "SigningAlgorithm": "EDDSA"
        }))
        .expect("j"),
        &[],
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let sig_b64 = serde_json::from_slice::<Value>(&b_sig).expect("j")["Signature"]
        .as_str()
        .expect("sig")
        .to_owned();
    let (s, b_ver) = call_sigv4(
        &svc,
        "kms",
        "/",
        Some("TrentService.Verify"),
        &ak,
        sk,
        Some(st),
        serde_json::to_vec(&json!({
            "KeyId": ed_id,
            "Message": STANDARD.encode(b"sign-me"),
            "Signature": sig_b64,
            "SigningAlgorithm": "EDDSA"
        }))
        .expect("j"),
        &[],
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(
        serde_json::from_slice::<Value>(&b_ver).expect("j")["SignatureValid"],
        true
    );

    // Vault role token exchange (trust-policy evaluated) + Dynamic SSH CA via Bearer token + PKI via SigV4
    let role_tok = svc.idp.mint_vault_role_token(
        &svc.iam,
        &oidc_tok.access_token,
        "PlatformAdmin",
        "openid",
    )?;
    let mut bhdr = HeaderMap::new();
    bhdr.insert(
        "authorization",
        HeaderValue::from_str(&format!("Bearer {}", role_tok.access_token)).expect("bh"),
    );
    let sk_user = SigningKey::from_bytes(&[0x77u8; 32]);
    let mut ssh_blob = Vec::new();
    let alg = b"ssh-ed25519";
    ssh_blob.extend_from_slice(&(alg.len() as u32).to_be_bytes());
    ssh_blob.extend_from_slice(alg);
    ssh_blob.extend_from_slice(&32u32.to_be_bytes());
    ssh_blob.extend_from_slice(sk_user.verifying_key().as_bytes());
    let ssh_pub = format!("ssh-ed25519 {}", STANDARD.encode(&ssh_blob));
    let ssh_resp = svc
        .handle_raw(
            &Method::POST,
            "/v1/ssh/sign/ops",
            &bhdr,
            Bytes::from(
                serde_json::to_vec(&json!({
                    "public_key": ssh_pub,
                    "valid_principals": ["ubuntu"]
                }))
                .expect("j"),
            ),
            None,
        )
        .await;
    assert_eq!(ssh_resp.status(), StatusCode::OK);

    let (pki_s, _) = call_sigv4(
        &svc,
        "pki",
        "/v1/pki/issue/ops",
        None,
        &ak,
        sk,
        Some(st),
        serde_json::to_vec(&json!({
            "common_name": "app-01",
            "san_dns": ["app-01.acme.internal"]
        }))
        .expect("j"),
        &[],
    )
    .await;
    assert_eq!(pki_s, StatusCode::OK);

    assert!(svc.audit.verify_chain()? >= 8);
    Ok(())
}

#[tokio::test]
async fn unified_authority_role_asia_sts_and_akia_static_key_authorize_id_vault_and_gateway_sigv4()
-> Result<()> {
    let unseal = Arc::new(StaticAutoUnseal::from_bytes([0x33u8; 32]));
    let h = open_test_vault(unseal).await?;
    let svc = h.svc;
    svc.bootstrap_auto_unseal()?;

    // 1. Create IAM namespace, policy, and role in shared `_gamja.auth.policies` via Authority.
    let root = ActorAuthority::root();
    svc.authority.authz_store().upsert_namespace(
        &root,
        UpsertNamespaceInput {
            namespace: "acme".to_owned(),
            display_name: None,
            description: None,
            boundary_policy_json: None,
        },
    )?;
    svc.authority.authz_store().upsert_policy(
        &root,
        UpsertPolicyInput {
            namespace: "acme".to_owned(),
            name: "unified-s3-vault".to_owned(),
            description: None,
            policy_json: json!({
                "Version": "2012-10-17",
                "Statement": [{
                    "Effect": "Allow",
                    "Action": ["s3:GetObject", "secretsmanager:*", "kms:*"],
                    "Resource": "*"
                }]
            })
            .to_string(),
        },
    )?;
    svc.authority.authz_store().upsert_role(
        &root,
        UpsertRoleInput {
            namespace: "acme".to_owned(),
            name: "UnifiedRole".to_owned(),
            description: None,
            trust_policy_json: json!({
                "Version": "2012-10-17",
                "Statement": [{
                    "Effect": "Allow",
                    "Principal": { "Federated": "https://id.gamja.test" },
                    "Action": "sts:AssumeRoleWithWebIdentity"
                }]
            })
            .to_string(),
            attached_policies: vec!["unified-s3-vault".to_owned()],
            inline_policy_json: None,
            permission_boundary: None,
            max_session_secs: 3600,
            allow_console_admin: false,
            enabled: true,
        },
    )?;
    svc.authority.sync_authz_epoch()?;

    // 2. Mint OIDC token via IdVaultService and exchange via POST /sts -> AWS-standard `ASIA...`.
    svc.dir.create_user(&CreateUserReq {
        tenant: "acme".to_owned(),
        user_id: "bob".to_owned(),
        email: "bob@acme.test".to_owned(),
        password: Some("StrongPass!1234".to_owned()),
        email_verified: true,
        principal_tags: BTreeMap::new(),
        transitive_tag_keys: Vec::new(),
    })?;
    svc.dir.upsert_client(
        OAuthClientRecord {
            tenant: "acme".to_owned(),
            client_id: "cli".to_owned(),
            client_secret_hash: None,
            redirect_uris: vec!["http://localhost/cb".to_owned()],
            allowed_scopes: vec!["openid".to_owned()],
            confidential: false,
            principal_tags: BTreeMap::new(),
            transitive_tag_keys: Vec::new(),
            revocation_webhook_url: None,
            enabled: true,
            created_at_ms: now_ms(),
        },
        None,
    )?;
    let verifier = "v-unified-123456789012345678901234567890123456";
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    let code = svc.idp.issue_auth_code(&crate::idp::IssueAuthCodeReq {
        tenant: "acme".to_owned(),
        client_id: "cli".to_owned(),
        user_id: "bob".to_owned(),
        redirect_uri: "http://localhost/cb".to_owned(),
        scope: Some("openid".to_owned()),
        code_challenge: challenge,
        code_challenge_method: "S256".to_owned(),
        nonce: None,
        session_tags: BTreeMap::new(),
    })?;
    let oidc_tok = svc
        .idp
        .exchange_auth_code(&code, "cli", "http://localhost/cb", verifier)?;
    let sts_body = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("Action", "AssumeRoleWithWebIdentity")
        .append_pair("Version", "2011-06-15")
        .append_pair("RoleArn", "arn:gamja:iam::acme:role/UnifiedRole")
        .append_pair("RoleSessionName", "bob-unified")
        .append_pair("WebIdentityToken", &oidc_tok.access_token)
        .finish();
    let sts_resp = svc
        .handle_raw(
            &Method::POST,
            "/sts",
            &HeaderMap::new(),
            Bytes::from(sts_body),
            None,
        )
        .await;
    assert_eq!(sts_resp.status(), StatusCode::OK);
    let xml = String::from_utf8(
        sts_resp
            .into_body()
            .collect()
            .await
            .expect("xml")
            .to_bytes()
            .to_vec(),
    )
    .expect("utf8");
    let doc = xmltree::Element::parse(xml.as_bytes()).expect("doc");
    let creds = doc
        .get_child("AssumeRoleWithWebIdentityResult")
        .and_then(|r| r.get_child("Credentials"))
        .expect("creds");
    let ak = creds
        .get_child("AccessKeyId")
        .and_then(|e| e.get_text())
        .expect("ak")
        .into_owned();
    let sk = creds
        .get_child("SecretAccessKey")
        .and_then(|e| e.get_text())
        .expect("sk")
        .into_owned();
    let st = creds
        .get_child("SessionToken")
        .and_then(|e| e.get_text())
        .expect("st")
        .into_owned();
    assert!(
        auth::sts::is_sts_access_key(&ak),
        "expected ASIA 20-char key, got {ak}"
    );

    // 3. `ASIA...` token authorizes Secrets Manager on `gamja-id` AND S3 SigV4 on a separate Gateway Authority!
    let (sm_st, _) = call_sigv4(
        &svc,
        "secretsmanager",
        "/",
        Some("secretsmanager.CreateSecret"),
        &ak,
        &sk,
        Some(&st),
        serde_json::to_vec(&json!({"Name": "unified/db", "SecretString": "s3cr3t"})).expect("j"),
        &[],
    )
    .await;
    assert_eq!(sm_st, StatusCode::OK);

    let mut gw_cfg = AuthConfig::new("https://gw-s3.gamja.test")?;
    gw_cfg.authz.security_max_staleness_secs = 3600;
    let gw_auth = Authority::new(h.platform_tables.clone(), gw_cfg).await?;
    let gw_sess = gw_auth
        .signing_session(&ak)
        .await?
        .expect("gateway Authority must resolve gamja-id ASIA STS session");
    assert_eq!(gw_sess.credential.secret_key.expose_secret(), sk);
    assert_eq!(
        gw_sess.credential.session_token.as_deref(),
        Some(st.as_str())
    );
    assert!(gw_sess.allows("s3:GetObject", "arn:aws:s3:::acme-bucket/report.parquet")?);
    assert!(!gw_sess.allows("s3:DeleteObject", "arn:aws:s3:::acme-bucket/report.parquet")?);

    // Verify full SigV4 S3 request signed with the `ASIA...` token against `SigV4Verifier`.
    let date = amz_date_now();
    let s3_sig = sign_v4(
        SigV4Credentials {
            access_key: &ak,
            secret_key: &sk,
            region: "us-east-1",
            service: "s3",
        },
        "GET",
        "/acme-bucket/report.parquet",
        "",
        &[
            ("host", "s3.gamja.test"),
            ("x-amz-date", &date),
            ("x-amz-security-token", &st),
        ],
        &date,
        &sha256_hex(b""),
    );
    let mut s3_hdrs = HeaderMap::new();
    s3_hdrs.insert("host", HeaderValue::from_static("s3.gamja.test"));
    s3_hdrs.insert("x-amz-date", HeaderValue::from_str(&date).expect("h"));
    s3_hdrs.insert(
        "x-amz-security-token",
        HeaderValue::from_str(&st).expect("h"),
    );
    s3_hdrs.insert("authorization", HeaderValue::from_str(&s3_sig).expect("h"));
    let verifier_s3 = SigV4Verifier::new("us-east-1", &["s3"], 300);
    let validated = verifier_s3
        .parse_and_validate_at(
            SigV4Request {
                method: "GET",
                path: "/acme-bucket/report.parquet",
                query: "",
                headers: &s3_hdrs,
                body: b"",
            },
            now_secs(),
        )
        .expect("sigv4 parse");
    validated
        .verify_signature(gw_sess.credential.secret_key.expose_secret())
        .expect("sigv4 verify");

    // 4. Mint an `AKIA...` static IAM key via `/v1/sys/authz/static-key` -> works on BOTH `gamja-id` & Gateway!
    let mut adm_hdrs = HeaderMap::new();
    adm_hdrs.insert("authorization", HeaderValue::from_static("Bearer adm-tok"));
    let sk_resp = svc
        .handle_raw(
            &Method::POST,
            "/v1/sys/authz/static-key",
            &adm_hdrs,
            Bytes::from(
                serde_json::to_vec(&json!({
                    "name": "unified-ci",
                    "namespace": "acme",
                    "role_arn": "arn:gamja:iam::acme:role/UnifiedRole"
                }))
                .expect("j"),
            ),
            None,
        )
        .await;
    assert_eq!(sk_resp.status(), StatusCode::OK);
    let sk_json: Value =
        serde_json::from_slice(&sk_resp.into_body().collect().await.expect("b").to_bytes())
            .expect("j");
    let static_ak = sk_json["access_key"].as_str().expect("ak").to_owned();
    let static_sk = sk_json["secret_access_key"]
        .as_str()
        .expect("sk")
        .to_owned();
    assert!(
        auth::static_key::is_static_access_key(&static_ak),
        "expected AKIA 20-char key, got {static_ak}"
    );

    let (kms_st, _) = call_sigv4(
        &svc,
        "kms",
        "/",
        Some("TrentService.CreateKey"),
        &static_ak,
        &static_sk,
        None,
        serde_json::to_vec(&json!({"KeySpec": "SYMMETRIC_DEFAULT"})).expect("j"),
        &[],
    )
    .await;
    assert_eq!(kms_st, StatusCode::OK);

    let gw_static = gw_auth
        .signing_session(&static_ak)
        .await?
        .expect("gateway Authority must resolve AKIA static key");
    assert_eq!(gw_static.credential.session_token, None);
    assert!(gw_static.allows("s3:GetObject", "arn:aws:s3:::acme-bucket/report.parquet")?);

    // 5. Prove `_gamja.idp.{directory,tokens}` store ZERO `AUTHZ#` or `STS#` records.
    for tid in [svc.store.ids.idp_directory, svc.store.ids.idp_tokens] {
        let scan = h.engine.scan(&ScanReq {
            table_id: tid,
            index_name: None,
            filter: None,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
            consistent_read: true,
            limit: 1000,
            segment: 0,
            total_segments: 1,
            exclusive_start_key: None,
        })?;
        for item in &scan.items {
            if let Some(contracts::table::AttributeValue::S(pk)) = item.get("pk") {
                assert!(
                    !pk.starts_with("AUTHZ#") && !pk.starts_with("STS#"),
                    "forbidden legacy IAM/STS record in _gamja.idp.*: {pk}"
                );
            }
        }
    }
    Ok(())
}

#[tokio::test]
async fn scim_and_idp_directory_share_single_idp_directory_and_oidc_authority() -> Result<()> {
    let unseal = Arc::new(StaticAutoUnseal::from_bytes([0x44u8; 32]));
    let h = open_test_vault(unseal).await?;
    let svc = h.svc;
    svc.bootstrap_auto_unseal()?;

    // 1. Enable SCIM on the shared Authority and provision a user via /scim/v2/Users.
    let scim_bearer = "scim_unified_directory_test_token_123456";
    svc.authority
        .reload_external_auth(auth::ExternalAuthState {
            oidc: None,
            saml: None,
            scim: auth::ScimConfig {
                enabled: true,
                static_bearer_token: Some(zeroize::Zeroizing::new(scim_bearer.to_owned())),
                ..auth::ScimConfig::new()
            },
        })
        .await?;

    let srv = svc
        .authority
        .clone()
        .serve("127.0.0.1:0".parse().expect("addr"))
        .await?;
    let http = transport::http_client::HttpClient::new(Default::default()).expect("http");
    let create_req = transport::http_client::HttpRequest::post(format!(
        "http://{}/scim/v2/Users",
        srv.local_addr()
    ))
    .header("authorization", &format!("Bearer {scim_bearer}"))
    .expect("hdr")
    .header("content-type", "application/scim+json")
    .expect("hdr")
    .body(
        serde_json::to_vec(&json!({
            "externalId": "ext-scim-alice",
            "userName": "scim-alice",
            "displayName": "SCIM Alice",
            "active": true,
            "emails": [{"value": "scim-alice@acme.test", "primary": true}]
        }))
        .expect("json"),
    );
    let resp = http.send(create_req).await.expect("send");
    assert_eq!(resp.status, 201);
    let created: Value = resp.json().expect("json");
    let scim_uid = created["id"].as_str().expect("id").to_owned();

    // 2. Immediately visible in gamja-id DirectoryService (single `_gamja.idp.directory` table!).
    let idp_user = svc
        .dir
        .get_user("root", &scim_uid)?
        .expect("SCIM user must live in _gamja.idp.directory");
    assert_eq!(idp_user.status, crate::idp::UserStatus::Active);
    assert_eq!(idp_user.email, "scim-alice@acme.test");
    assert_eq!(idp_user.user_name.as_deref(), Some("scim-alice"));
    let by_email = svc
        .dir
        .find_user_by_email("root", "scim-alice@ACME.TEST")?
        .expect("gsi_email lookup must find SCIM user");
    assert_eq!(by_email.user_id, scim_uid);

    // 3. Deactivating via SCIM PATCH immediately suspends the IdP UserRecord.
    let patch_req = transport::http_client::HttpRequest::new(
        http::Method::PATCH,
        format!("http://{}/scim/v2/Users/{scim_uid}", srv.local_addr()),
    )
    .header("authorization", &format!("Bearer {scim_bearer}"))
    .expect("hdr")
    .header("content-type", "application/scim+json")
    .expect("hdr")
    .body(
        serde_json::to_vec(&json!({
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            "Operations": [{"op": "replace", "path": "active", "value": false}]
        }))
        .expect("json"),
    );
    let patch_resp = http.send(patch_req).await.expect("send");
    assert_eq!(patch_resp.status, 200);
    let suspended = svc.dir.get_user("root", &scim_uid)?.expect("user");
    assert_eq!(suspended.status, crate::idp::UserStatus::Suspended);

    // 4. Reverse direction: a user created via gamja-id DirectoryService is visible to SCIM GET /scim/v2/Users.
    svc.dir.create_user(&CreateUserReq {
        tenant: "root".to_owned(),
        user_id: "idp-carol".to_owned(),
        email: "carol@acme.test".to_owned(),
        password: Some("StrongPass!1234".to_owned()),
        email_verified: true,
        principal_tags: BTreeMap::new(),
        transitive_tag_keys: Vec::new(),
    })?;
    let list_req = transport::http_client::HttpRequest::get(format!(
        "http://{}/scim/v2/Users",
        srv.local_addr()
    ))
    .header("authorization", &format!("Bearer {scim_bearer}"))
    .expect("hdr");
    let list_resp = http.send(list_req).await.expect("send");
    assert_eq!(list_resp.status, 200);
    let listed: Value = list_resp.json().expect("json");
    let resources = listed["Resources"].as_array().expect("Resources array");
    assert!(
        resources
            .iter()
            .any(|u| u["id"] == "idp-carol" && u["active"] == true),
        "IdP-created user must be visible via unified SCIM directory: {listed}"
    );
    srv.shutdown().await?;

    // 5. Workload OIDC issuer saved via Authority::replace_workload_oidc_issuers lives in `_gamja.idp.oidc`.
    let saved_issuers = svc
        .authority
        .replace_workload_oidc_issuers(vec![contracts::ops::WorkloadOidcIssuerConfig {
            name: "k8s-prod".into(),
            issuer_url: "https://kubernetes.default.svc.cluster.local".into(),
            audiences: vec!["gamja-sts".into()],
            allowed_algorithms: vec!["RS256".into()],
            jwks_uri_override: None,
            enabled: true,
        }])
        .await?;
    assert_eq!(saved_issuers.len(), 1);
    let raw_oidc_rows =
        svc.store
            .query_pk(svc.store.ids.idp_oidc, "WORKLOAD_OIDC", None, true, 32)?;
    assert_eq!(raw_oidc_rows.len(), 1);
    Ok(())
}

#[tokio::test]
async fn readyz_manual_unseal_keeps_initialized_auth_reachable() -> Result<()> {
    let unseal = Arc::new(ShamirUnsealProvider::new(2, 3)?);
    let h = open_test_vault(unseal).await?;
    let svc = h.svc;
    let headers = HeaderMap::new();

    // Before init/unseal: the initialized authority is ready, but crypto is sealed.
    let live = svc
        .handle_raw(&Method::GET, "/livez", &headers, Bytes::new(), None)
        .await;
    assert_eq!(live.status(), http::StatusCode::OK);
    let r1 = svc
        .handle_raw(&Method::GET, "/readyz", &headers, Bytes::new(), None)
        .await;
    assert_eq!(r1.status(), http::StatusCode::OK);
    let sealed: Value = serde_json::from_slice(
        &r1.into_body()
            .collect()
            .await
            .expect("readiness body")
            .to_bytes(),
    )
    .expect("readiness JSON");
    assert_eq!(sealed, json!({"ready": true, "sealed": true}));
    let crypto = svc
        .handle_raw(&Method::POST, "/sts", &headers, Bytes::new(), None)
        .await;
    assert_eq!(crypto.status(), StatusCode::SERVICE_UNAVAILABLE);

    // Init Shamir (auto-unseals after init): /readyz returns 200.
    let shares = svc.keys.init_shamir(2, 3)?;
    let r2 = svc
        .handle_raw(&Method::GET, "/readyz", &headers, Bytes::new(), None)
        .await;
    assert_eq!(r2.status(), http::StatusCode::OK);

    // Re-seal: auth remains ready while crypto refuses requests.
    svc.keys.seal()?;
    let r3 = svc
        .handle_raw(&Method::GET, "/readyz", &headers, Bytes::new(), None)
        .await;
    assert_eq!(r3.status(), http::StatusCode::OK);
    let crypto = svc
        .handle_raw(&Method::POST, "/sts", &headers, Bytes::new(), None)
        .await;
    assert_eq!(crypto.status(), StatusCode::SERVICE_UNAVAILABLE);

    // Partial share (1/2): the service is still ready.
    let _ = svc.keys.submit_unseal_share(shares[0].clone())?;
    let r4 = svc
        .handle_raw(&Method::GET, "/readyz", &headers, Bytes::new(), None)
        .await;
    assert_eq!(r4.status(), http::StatusCode::OK);

    // Threshold reached (2/2): /readyz returns 200.
    let _ = svc.keys.submit_unseal_share(shares[1].clone())?;
    let r5 = svc
        .handle_raw(&Method::GET, "/readyz", &headers, Bytes::new(), None)
        .await;
    assert_eq!(r5.status(), http::StatusCode::OK);
    // Draining/bootstrap readiness still fails closed, even with the keys unsealed.
    svc.set_ready(false);
    let not_ready = svc
        .handle_raw(&Method::GET, "/readyz", &headers, Bytes::new(), None)
        .await;
    assert_eq!(not_ready.status(), StatusCode::SERVICE_UNAVAILABLE);
    Ok(())
}

#[tokio::test]
async fn readyz_auto_unseal_requires_unsealed_crypto_capability() -> Result<()> {
    let h = open_test_vault(Arc::new(StaticAutoUnseal::from_bytes([0x11; 32]))).await?;
    let svc = h.svc;
    let headers = HeaderMap::new();

    // An auto-unseal replica must never advertise ready before obtaining its root KEK.
    for (sealed, expected_status) in [
        (true, StatusCode::SERVICE_UNAVAILABLE),
        (false, StatusCode::OK),
        (true, StatusCode::SERVICE_UNAVAILABLE),
    ] {
        assert_eq!(svc.keys.is_sealed(), sealed);
        let response = svc
            .handle_raw(&Method::GET, "/readyz", &headers, Bytes::new(), None)
            .await;
        assert_eq!(response.status(), expected_status);
        let payload: Value = serde_json::from_slice(
            &response
                .into_body()
                .collect()
                .await
                .expect("readiness body")
                .to_bytes(),
        )
        .expect("readiness JSON");
        assert_eq!(payload, json!({"ready": !sealed, "sealed": sealed}));
        if sealed {
            svc.bootstrap_auto_unseal()?;
        } else {
            svc.keys.seal()?;
        }
    }

    // Re-running bootstrap auto-unseal restores the KEK; draining still wins.
    assert!(!svc.keys.is_sealed());
    svc.set_ready(false);
    let response = svc
        .handle_raw(&Method::GET, "/readyz", &headers, Bytes::new(), None)
        .await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    Ok(())
}

#[tokio::test]
async fn static_key_bootstrap_rejects_legacy_aliases_and_uses_canonical_error_status() -> Result<()>
{
    let unseal = Arc::new(StaticAutoUnseal::from_bytes([0x11u8; 32]));
    let h = open_test_vault(unseal).await?;
    let svc = h.svc;
    let mut adm_hdrs = HeaderMap::new();
    adm_hdrs.insert("authorization", HeaderValue::from_static("Bearer adm-tok"));

    for legacy_body in [
        json!({ "userid": "legacy-user" }),
        json!({ "name": "ci", "role_name": "AdminRole" }),
        json!({ "name": "ci", "inline_policy_json": "{}" }),
        json!({ "name": "ci", "unexpected_field": true }),
    ] {
        let resp = svc
            .handle_raw(
                &Method::POST,
                "/v1/sys/authz/static-key",
                &adm_hdrs,
                Bytes::from(serde_json::to_vec(&legacy_body).expect("json")),
                None,
            )
            .await;
        assert_eq!(
            resp.status(),
            StatusCode::BAD_REQUEST,
            "legacy/unknown static-key payload must be rejected: {legacy_body}"
        );
    }

    // Verify canonical model::ErrorKind::rpc_status() delegation.
    assert_eq!(
        crate::http::status_for_error(&Error::Unauthorized),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        crate::http::status_for_error(&Error::InvalidArgument("bad".into())),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        crate::http::status_for_error(&Error::NotFound),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        crate::http::status_for_error(&Error::Conflict("dup".into())),
        StatusCode::CONFLICT
    );
    assert_eq!(
        crate::http::status_for_error(&Error::ResourceExhausted("busy".into())),
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(
        crate::http::status_for_error(&Error::Corruption("corrupt".into())),
        StatusCode::INTERNAL_SERVER_ERROR
    );

    // Route-level status check: native JSON stays 401 Unauthorized, while AWS JSON
    // (`AccessDeniedException`) and STS XML (`AccessDenied`) preserve HTTP 403 Forbidden.
    svc.bootstrap_auto_unseal()?;
    let empty_hdrs = HeaderMap::new();
    let native_unauth = svc
        .handle_raw(
            &Method::POST,
            "/v1/sys/authz/static-key",
            &empty_hdrs,
            Bytes::from_static(br#"{"name":"ci"}"#),
            None,
        )
        .await;
    assert_eq!(native_unauth.status(), StatusCode::UNAUTHORIZED);

    for (target, body) in [
        (
            "secretsmanager.GetSecretValue",
            br#"{"SecretId":"prod/db"}"#.as_slice(),
        ),
        ("TrentService.ListKeys", br#"{}"#.as_slice()),
    ] {
        let mut aws_hdrs = HeaderMap::new();
        aws_hdrs.insert("x-amz-target", HeaderValue::from_static(target));
        let aws_resp = svc
            .handle_raw(
                &Method::POST,
                "/",
                &aws_hdrs,
                Bytes::copy_from_slice(body),
                None,
            )
            .await;
        assert_eq!(
            aws_resp.status(),
            StatusCode::FORBIDDEN,
            "AWS JSON {target} access denial must preserve HTTP 403"
        );
        let aws_bytes = aws_resp
            .into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes();
        let aws_json: serde_json::Value = serde_json::from_slice(&aws_bytes).expect("json");
        assert_eq!(aws_json["__type"], "AccessDeniedException");
    }

    let sts_resp = svc
        .handle_raw(
            &Method::POST,
            "/sts",
            &empty_hdrs,
            Bytes::from_static(b"Action=GetCallerIdentity&Version=2011-06-15"),
            None,
        )
        .await;
    assert_eq!(
        sts_resp.status(),
        StatusCode::FORBIDDEN,
        "AWS STS XML access denial must preserve HTTP 403"
    );
    let sts_bytes = sts_resp
        .into_body()
        .collect()
        .await
        .expect("body")
        .to_bytes();
    let sts_xml = std::str::from_utf8(&sts_bytes).expect("utf8");
    assert!(
        sts_xml.contains("<Code>AccessDenied</Code>"),
        "expected AccessDenied XML code, got: {sts_xml}"
    );
    Ok(())
}

#[tokio::test]
async fn sts_get_caller_identity_xml_preserves_requested_partition_and_account() -> Result<()> {
    let handle = open_test_vault(Arc::new(StaticAutoUnseal::from_bytes([0x5au8; 32]))).await?;
    let svc = &handle.svc;
    svc.bootstrap_auto_unseal()?;
    crate::tests_peer_rpc::seed_lambda_exec_role(&svc.authority);
    for (requested, arn) in [
        (
            "arn:aws:iam::000000000000:role/lambda-exec",
            "arn:aws:sts::000000000000:assumed-role/lambda-exec/wire-test",
        ),
        (
            "arn:gamja:iam::root:role/lambda-exec",
            "arn:gamja:sts::root:assumed-role/lambda-exec/wire-test",
        ),
    ] {
        let issued = svc
            .authority
            .assume_role_as_service(
                "lambda.amazonaws.com",
                auth::sts::assume::AssumeRoleRequest {
                    role_arn: requested,
                    role_session_name: "wire-test",
                    duration_seconds: Some(900),
                    ..Default::default()
                },
            )
            .await?;
        let cached_session = svc
            .authority
            .signing_session(&issued.credentials.access_key_id)
            .await?
            .expect("issued session must resolve");
        assert_eq!(
            cached_session.caller_arn()?,
            "arn:gamja:sts::root:assumed-role/lambda-exec/wire-test"
        );
        assert_eq!(cached_session.caller_identity_wire_arn()?, arn);
        let (status, body) = call_sigv4(
            svc,
            "sts",
            "/sts",
            None,
            &issued.credentials.access_key_id,
            issued.credentials.secret_access_key.expose_secret(),
            Some(&issued.credentials.session_token),
            b"Action=GetCallerIdentity&Version=2011-06-15".to_vec(),
            &[("content-type", "application/x-www-form-urlencoded")],
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
        let xml = std::str::from_utf8(&body).unwrap();
        assert!(xml.contains(&format!("<Arn>{arn}</Arn>")), "{xml}");
        assert!(xml.contains("<Account>000000000000</Account>"), "{xml}");
        assert!(
            xml.contains(&format!(
                "<UserId>{}:wire-test</UserId>",
                issued.credentials.access_key_id
            )),
            "{xml}"
        );
    }
    Ok(())
}

mod aws_compat {
    use super::{StaticAutoUnseal, VaultStore, call_sigv4, open_test_vault};
    use crate::audit::AuditLog;
    use auth::static_key::CreateStaticKeyRequest;
    use contracts::table::*;
    use http::StatusCode;
    use model::{Error, Result};
    use parking_lot::Mutex;
    use serde_json::{Value, json};
    use std::{
        sync::{Arc, mpsc},
        thread,
        time::Duration,
    };
    use tokio::sync::oneshot;

    struct AuditGate {
        inner: Arc<dyn TablePort>,
        reactor: thread::ThreadId,
        entered: Mutex<Option<oneshot::Sender<()>>>,
        release: Mutex<mpsc::Receiver<()>>,
    }

    impl TablePort for AuditGate {
        fn put_item(&self, req: &PutItemReq) -> Result<PutItemResp> {
            // Fail immediately on the old inline path instead of deadlocking the test.
            if thread::current().id() == self.reactor {
                return Err(Error::backend_message("audit write ran on the reactor"));
            }
            let Some(entered) = self.entered.lock().take() else {
                return Err(Error::backend_message("injected audit failure"));
            };
            entered.send(()).unwrap();
            self.release
                .lock()
                .recv_timeout(Duration::from_secs(5))
                .unwrap();
            self.inner.put_item(req)
        }
        fn get_item(&self, req: &GetItemReq) -> Result<GetItemResp> {
            self.inner.get_item(req)
        }
        fn query(&self, req: &QueryReq) -> Result<QueryResp> {
            self.inner.query(req)
        }
        fn delete_item(&self, req: &DeleteItemReq) -> Result<DeleteItemResp> {
            self.inner.delete_item(req)
        }
        fn update_item(&self, req: &UpdateItemReq) -> Result<UpdateItemResp> {
            self.inner.update_item(req)
        }
        fn batch_get(&self, req: &BatchGetReq) -> Result<BatchGetResp> {
            self.inner.batch_get(req)
        }
        fn batch_write(&self, req: &BatchWriteReq) -> Result<BatchWriteResp> {
            self.inner.batch_write(req)
        }
        fn transact_write(&self, req: &TransactWriteReq) -> Result<TransactWriteResp> {
            self.inner.transact_write(req)
        }
        fn prepare_transact_item(&self, req: &PrepareTransactReq) -> Result<PrepareTransactResp> {
            self.inner.prepare_transact_item(req)
        }
        fn commit_transact(&self, req: &CommitTransactReq) -> Result<()> {
            self.inner.commit_transact(req)
        }
        fn abort_transact(&self, req: &AbortTransactReq) -> Result<()> {
            self.inner.abort_transact(req)
        }
        fn table_metrics(&self, id: TableId) -> Result<TableMetricsSnapshot> {
            self.inner.table_metrics(id)
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn signed_kms_waits_for_audit_without_holding_the_reactor() -> Result<()> {
        let h = open_test_vault(Arc::new(StaticAutoUnseal::from_bytes([0x42; 32]))).await?;
        let mut svc = (*h.svc).clone();
        svc.bootstrap_auto_unseal()?;
        let policy = json!({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Action": contracts::iam_actions::kms::LIST_KEYS,
                "Resource": "*"
            }]
        });
        let key = svc
            .authority
            .create_static_key_as_root(CreateStaticKeyRequest {
                name: "kms-test".into(),
                description: String::new(),
                namespace: None,
                role_arn: None,
                expires_at: None,
                policy_json: Some(policy.to_string()),
            })
            .await?;
        let before = svc.audit.verify_chain()?;
        let (entered, waiting) = oneshot::channel();
        let (release, gate) = mpsc::channel();
        let table = Arc::new(AuditGate {
            inner: svc.store.table.clone(),
            reactor: thread::current().id(),
            entered: Mutex::new(Some(entered)),
            release: Mutex::new(gate),
        });
        Arc::make_mut(&mut svc.kms).audit =
            Arc::new(AuditLog::new(VaultStore::new(table, svc.store.ids)));
        let request = |body: Vec<u8>| {
            call_sigv4(
                &svc,
                "kms",
                "/",
                Some("TrentService.ListKeys"),
                &key.access_key,
                key.secret_access_key.expose_secret(),
                None,
                body,
                &[],
            )
        };
        let (bad, body) = request(b"{".to_vec()).await;
        assert_eq!(bad, StatusCode::BAD_REQUEST);
        assert_eq!(
            serde_json::from_slice::<Value>(&body).unwrap()["__type"],
            "InvalidParameterException"
        );
        let pending = request(b"{}".to_vec());
        tokio::pin!(pending);
        tokio::select! {
            _ = &mut pending => panic!("response before audit release"),
            signal = waiting => signal.unwrap(),
        }
        assert_eq!(svc.audit.verify_chain()?, before);
        release.send(()).unwrap();
        let (ok, body) = pending.await;
        assert_eq!(ok, StatusCode::OK);
        assert_eq!(
            serde_json::from_slice::<Value>(&body).unwrap(),
            json!({"Keys":[],"Truncated":false})
        );
        assert_eq!(svc.audit.verify_chain()?, before + 1);

        let (failed, body) = request(b"{}".to_vec()).await;
        assert_eq!(
            failed,
            crate::http::status_for_error(&Error::backend_message("injected audit failure"))
        );
        let error: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(error["__type"], "InternalServiceError");
        assert_eq!(error["message"], error["Message"]);
        assert!(error.get("Keys").is_none());
        assert_eq!(svc.audit.verify_chain()?, before + 1);
        Ok(())
    }

    #[tokio::test]
    async fn vault_errors_keep_authentication_order_and_json_contract() -> Result<()> {
        use bytes::Bytes;
        use http::{HeaderMap, Method, header::CONTENT_TYPE};
        use http_body_util::BodyExt;

        let h = open_test_vault(Arc::new(StaticAutoUnseal::from_bytes([0x43; 32]))).await?;
        h.svc.bootstrap_auto_unseal()?;
        let before = h.svc.audit.verify_chain()?;
        let mut headers = HeaderMap::new();
        headers.insert("x-vault-token", "invalid".parse().unwrap());
        for (path, expected) in [
            ("/v1/secret/data/key", StatusCode::UNAUTHORIZED),
            ("/v1/pki/issue/role", StatusCode::UNAUTHORIZED),
            ("/v1/ssh/sign/role", StatusCode::UNAUTHORIZED),
            ("/v1/auth/jwt/login", StatusCode::BAD_REQUEST),
            ("/v1/auth/kubernetes/login", StatusCode::BAD_REQUEST),
        ] {
            let response = h
                .svc
                .handle_raw(
                    &Method::POST,
                    path,
                    &headers,
                    Bytes::from_static(b"{}"),
                    None,
                )
                .await;
            assert_eq!(response.status(), expected, "{path}");
            assert_eq!(response.headers()[CONTENT_TYPE], "application/json");
            let body = response.into_body().collect().await.unwrap().to_bytes();
            let error: Value = serde_json::from_slice(&body).unwrap();
            assert!(error["__type"].is_string());
            assert!(error["message"].is_string());
            assert_eq!(error["message"], error["error"]);
        }
        assert_eq!(h.svc.audit.verify_chain()?, before);
        Ok(())
    }
}
