//! Atomic secret writes shared by the public API and the one-way import.

use super::*;
use crate::tables::encode_json_item;
use contracts::table::{
    ConditionExpr, MAX_PLATFORM_ITEM_BYTES, TransactWriteAction, TransactWriteReq,
};

impl SecretsManager {
    pub(crate) fn create_secret(
        &self,
        body: &Value,
        caller: &VerifiedCaller,
        branch: &str,
    ) -> Result<Value> {
        let mut meta = self.authorize_secret_creation(body, caller, branch)?;
        if self.load_meta(&meta.tenant, branch, &meta.name)?.is_some() {
            return Err(Error::Conflict(
                format!("secret '{}' already exists", meta.name).into(),
            ));
        }
        let version = self.create_authorized_secret(body, caller, &mut meta)?;
        Ok(json!({"ARN": meta.arn, "Name": meta.name, "VersionId": version.map(|v| v.version_id)}))
    }

    pub(crate) fn write_vault_secret(
        &self,
        path: &str,
        secret_string: String,
        caller: &VerifiedCaller,
        branch: &str,
    ) -> Result<u64> {
        let tenant = caller.principal.namespace();
        let req = json!({ "Name": path, "SecretString": secret_string });
        match self.load_for_write(tenant, branch, path)? {
            Some(meta) => {
                // Vault checks literal paths first, but existing ARN IDs target the named secret.
                let name = secret_name(path)?;
                let target = if name != path {
                    self.load_for_write(tenant, branch, name)?
                        .ok_or(Error::NotFound)?
                } else {
                    meta
                };
                self.put_secret_value(&req, caller, target)
                    .map(|v| v.version_num)
            }
            None => {
                let mut meta = self.authorize_secret_creation(&req, caller, branch)?;
                self.create_authorized_secret(&req, caller, &mut meta)?
                    .map(|v| v.version_num)
                    .ok_or_else(|| Error::corruption("missing Vault secret version"))
            }
        }
    }

    fn authorize_secret_creation(
        &self,
        body: &Value,
        caller: &VerifiedCaller,
        branch: &str,
    ) -> Result<SecretMeta> {
        let name = req_str(body, "Name")?;
        validate_secret_name(name)?;
        let tenant = caller.principal.namespace();
        let mut meta = self.new_meta(tenant, &caller.account_id, branch, name);
        meta.tags = parse_tags_array(body.get("Tags"))?;
        self.authz
            .authorize_caller(caller, sm_act::CREATE_SECRET, &meta.arn, &meta.tags)?;
        Ok(meta)
    }

    fn create_authorized_secret(
        &self,
        body: &Value,
        caller: &VerifiedCaller,
        meta: &mut SecretMeta,
    ) -> Result<Option<SecretVersionRecord>> {
        meta.description = body
            .get("Description")
            .and_then(Value::as_str)
            .map(str::to_owned);
        meta.kms_key_id = body
            .get("KmsKeyId")
            .and_then(Value::as_str)
            .map(str::to_owned);
        let version = self.prepare_initial_value(meta, body)?;
        self.commit_secret_creation(meta, version.as_ref())?;
        self.audit.record(AuditInput {
            tenant: &meta.tenant,
            actor: caller.principal.arn(),
            action: sm_act::CREATE_SECRET,
            target: &meta.arn,
            outcome: "ok",
        })?;
        Ok(version)
    }

    pub(super) fn prepare_initial_value(
        &self,
        meta: &mut SecretMeta,
        body: &Value,
    ) -> Result<Option<SecretVersionRecord>> {
        if body.get("SecretString").is_some() || body.get("SecretBinary").is_some() {
            let (plain, is_binary) = extract_secret_bytes(body)?;
            let requested_id = body.get("ClientRequestToken").and_then(Value::as_str);
            self.prepare_secret_version(
                meta,
                &plain,
                is_binary,
                requested_id,
                &["AWSCURRENT".to_owned()],
            )
            .map(Some)
        } else {
            Ok(None)
        }
    }

    pub(crate) fn resolve_for_write(
        &self,
        tenant: &str,
        branch: &str,
        id: &str,
    ) -> Result<(SecretMeta, String)> {
        self.load_for_write(tenant, branch, secret_name(id)?)?
            .ok_or(Error::NotFound)
    }

    fn replayed_version(
        &self,
        meta: &SecretMeta,
        token: Option<&str>,
        plaintext: &[u8],
        is_binary: bool,
    ) -> Result<Option<SecretVersionRecord>> {
        let Some(id) = token.filter(|id| !id.is_empty()) else {
            return Ok(None);
        };
        let pk = secret_pk(&meta.tenant, &meta.branch, &meta.name);
        let Some(existing) = self.store.get_json::<SecretVersionRecord>(
            self.store.ids.vault_secrets,
            &pk,
            &format!("{SK_VER_PREFIX}{id}"),
        )?
        else {
            return Ok(None);
        };
        if existing.is_binary != is_binary
            || !model::crypto::ct_eq(
                self.open_secret_version(meta, &existing)?.as_slice(),
                plaintext,
            )
        {
            return Err(Error::Conflict(
                "version token already used for different contents".into(),
            ));
        }
        Ok(Some(existing))
    }

    pub(super) fn commit_value(
        &self,
        meta: &mut SecretMeta,
        body: &Value,
        previous: String,
        stages: &[String],
    ) -> Result<SecretVersionRecord> {
        let (plain, binary) = extract_secret_bytes(body)?;
        let token = body.get("ClientRequestToken").and_then(Value::as_str);
        if let Some(existing) = self.replayed_version(meta, token, &plain, binary)? {
            // The token may have appeared after authorization. Only report stages
            // from the same metadata snapshot, including its tags and deletion state.
            let (_, current) = self
                .load_for_write(&meta.tenant, &meta.branch, &meta.name)?
                .ok_or(Error::NotFound)?;
            if current != previous {
                return Err(Error::Conflict("secret changed during token replay".into()));
            }
            return Ok(existing);
        }
        let version = self.prepare_secret_version(meta, &plain, binary, token, stages)?;
        self.commit_secret(meta, Some(&version), Some(previous))?;
        Ok(version)
    }

    pub(super) fn load_for_write(
        &self,
        tenant: &str,
        branch: &str,
        name: &str,
    ) -> Result<Option<(SecretMeta, String)>> {
        self.store.get_json_with_raw(
            self.store.ids.vault_secrets,
            &secret_pk(tenant, branch, name),
            SK_META,
        )
    }

    pub(super) fn new_meta(
        &self,
        tenant: &str,
        account_id: &str,
        branch: &str,
        name: &str,
    ) -> SecretMeta {
        let now = now_ms();
        SecretMeta {
            tenant: tenant.to_owned(),
            branch: branch.to_owned(),
            name: name.to_owned(),
            arn: self.secret_arn(account_id, name),
            description: None,
            kms_key_id: None,
            tags: BTreeMap::new(),
            created_at_ms: now,
            last_changed_ms: now,
            deleted_at_ms: None,
            scheduled_deletion_ms: None,
            next_ver_num: 1,
            version_stages: BTreeMap::new(),
        }
    }

    /// The metadata is the uniqueness authority. Commit its conditional insert and initial
    /// version together so a lost race or failed creation leaves no orphan version behind.
    pub(super) fn commit_secret_creation(
        &self,
        meta: &SecretMeta,
        version: Option<&SecretVersionRecord>,
    ) -> Result<()> {
        self.commit_secret(meta, version, None)
    }

    // Match the exact metadata used to allocate the number, including its stage bindings.
    pub(crate) fn commit_secret(
        &self,
        meta: &SecretMeta,
        version: Option<&SecretVersionRecord>,
        previous: Option<String>,
    ) -> Result<()> {
        let table_id = self.store.ids.vault_secrets;
        let pk = secret_pk(&meta.tenant, &meta.branch, &meta.name);
        let absent = || ConditionExpr {
            expression: "attribute_not_exists(pk)".into(),
            expr_attr_names: BTreeMap::new(),
            expr_attr_values: BTreeMap::new(),
        };
        let mut items = vec![TransactWriteAction::Put {
            table_id,
            item: encode_json_item(&pk, SK_META, meta, |item| add_meta_index(meta, item))?,
            condition: Some(match previous {
                Some(raw) => ConditionExpr {
                    expression: "payload = :previous".into(),
                    expr_attr_names: BTreeMap::new(),
                    expr_attr_values: BTreeMap::from([(
                        ":previous".into(),
                        AttributeValue::S(raw),
                    )]),
                },
                None => absent(),
            }),
        }];
        if let Some(version) = version {
            items.push(TransactWriteAction::Put {
                table_id,
                item: encode_json_item(
                    &pk,
                    &format!("{SK_VER_PREFIX}{}", version.version_id),
                    version,
                    |_| {},
                )?,
                condition: Some(absent()),
            });
        }
        let req = TransactWriteReq {
            client_request_token: None,
            items,
        };
        req.validate_with_limit(MAX_PLATFORM_ITEM_BYTES)?;
        self.store.table.transact_write(&req)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{crypto::StaticAutoUnseal, tests::open_test_vault};
    use contracts::table::{ConditionCheck, TableConflict};

    #[tokio::test]
    async fn losing_create_transaction_leaves_no_extra_version() {
        let vault = open_test_vault(Arc::new(StaticAutoUnseal::from_bytes([0x5a; 32])))
            .await
            .unwrap();
        vault.svc.bootstrap_auto_unseal().unwrap();
        let manager = &vault.svc.secrets;
        let mut first = manager.new_meta(
            "root",
            "000000000000",
            DEFAULT_BRANCH,
            "_gamja/auto-rag/docs",
        );
        let mut second = first.clone();
        let stages = ["AWSCURRENT".to_owned()];
        let v1 = manager
            .prepare_secret_version(&mut first, b"first", false, Some("first"), &stages)
            .unwrap();
        let v2 = manager
            .prepare_secret_version(&mut second, b"second", false, Some("second"), &stages)
            .unwrap();
        manager.commit_secret_creation(&first, Some(&v1)).unwrap();
        let err = manager
            .commit_secret_creation(&second, Some(&v2))
            .unwrap_err();
        assert_eq!(
            TableConflict::of(&err),
            Some(TableConflict::Condition(ConditionCheck::TxPut))
        );
        let pk = secret_pk("root", DEFAULT_BRANCH, &first.name);
        let rows = manager
            .store
            .query_pk(manager.store.ids.vault_secrets, &pk, None, true, 10)
            .unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(
            manager
                .load_meta("root", DEFAULT_BRANCH, &first.name)
                .unwrap()
                .unwrap()
                .version_stages
                .get("AWSCURRENT"),
            Some(&v1.version_id)
        );
        assert!(
            manager
                .store
                .get_item(manager.store.ids.vault_secrets, &pk, "VER#second")
                .unwrap()
                .is_none()
        );
    }

    async fn kv_caller(svc: &crate::IdVaultService) -> Result<VerifiedCaller> {
        use auth::{
            sigv4::{SigV4Request, sign_request},
            static_key::CreateStaticKeyRequest,
        };
        use transport::public_client::credentials::Credentials;

        let key = svc.authority.create_static_key_as_root(CreateStaticKeyRequest {
            name: "kv-write".into(),
            description: String::new(),
            namespace: None,
            role_arn: None,
            expires_at: None,
            policy_json: Some(json!({
                "Version": "2012-10-17",
                "Statement": [{"Effect": "Allow", "Resource": "*",
                    "Action": [sm_act::CREATE_SECRET, sm_act::PUT_SECRET_VALUE, sm_act::GET_SECRET_VALUE, sm_act::DELETE_SECRET]}]
            }).to_string()),
        }).await?;
        let credentials = Credentials {
            access_key_id: key.access_key,
            secret_access_key: key.secret_access_key,
            session_token: None,
            expires_at: None,
        };
        let mut request = http::Request::post("https://id.gamja.test/")
            .body(bytes::Bytes::new())
            .unwrap();
        let service = "secretsmanager";
        sign_request(
            &mut request,
            &credentials,
            &svc.secrets.region,
            service,
            model::time::now_secs(),
        )
        .unwrap();
        svc.secrets
            .authz
            .verify_sigv4(
                SigV4Request {
                    method: "POST",
                    path: "/",
                    query: "",
                    headers: request.headers(),
                    body: &[],
                },
                &[service],
            )
            .await
    }

    #[tokio::test]
    async fn vault_put_reads_metadata_once_and_respects_deletion() -> Result<()> {
        let vault = open_test_vault(Arc::new(StaticAutoUnseal::from_bytes([0x52; 32]))).await?;
        vault.svc.bootstrap_auto_unseal()?;
        let manager = &vault.svc.secrets;
        let caller = kv_caller(&vault.svc).await?;
        let opts = SecretRequestOpts {
            branch: Some("dev".into()),
            as_of_ms: None,
        };
        let path = "app/token";
        let metrics = || {
            manager
                .store
                .table
                .table_metrics(manager.store.ids.vault_secrets)
        };
        let put =
            |value| manager.vault_kv_put(path, &json!({"data": {"value": value}}), &caller, &opts);
        let before = metrics()?.read_ops_total;
        let first = put(1)?;
        assert_eq!(metrics()?.read_ops_total, before + 1);
        let second = put(2)?;
        assert_eq!(metrics()?.read_ops_total, before + 2);
        let meta = manager.resolve_existing(caller.principal.namespace(), "dev", path)?;
        assert_eq!(first["data"]["version"].as_u64(), Some(1));
        assert_eq!(second["data"]["version"].as_u64(), Some(2));
        assert_ne!(
            meta.version_stages["AWSCURRENT"],
            meta.version_stages["AWSPREVIOUS"]
        );
        let latest = manager.vault_kv_get(path, &caller, &opts)?;
        assert_eq!(latest["request_id"], meta.version_stages["AWSCURRENT"]);
        assert_eq!(
            latest["data"]["metadata"]["version"],
            second["data"]["version"]
        );
        assert_eq!(latest["data"]["data"]["value"], 2);

        // An ARN-shaped path is created literally, then resolves its named target on update.
        manager.vault_kv_put(&meta.arn, &json!(3), &caller, &opts)?;
        let by_arn = manager.vault_kv_put(&meta.arn, &json!(4), &caller, &opts)?;
        let updated = manager.resolve_existing(caller.principal.namespace(), "dev", path)?;
        assert_eq!(by_arn["data"]["version"], 3);
        assert_eq!(
            updated.version_stages["AWSPREVIOUS"],
            meta.version_stages["AWSCURRENT"]
        );
        assert_eq!(
            manager.vault_kv_get(path, &caller, &opts)?["request_id"],
            updated.version_stages["AWSCURRENT"]
        );

        manager.handle_target("DeleteSecret", &json!({"SecretId": path}), &caller, &opts)?;
        let deleted = metrics()?;
        assert!(matches!(put(5), Err(Error::Conflict(_))));
        assert_eq!(metrics()?.read_ops_total, deleted.read_ops_total + 1);
        assert_eq!(metrics()?.write_ops_total, deleted.write_ops_total);
        assert!(matches!(
            manager.vault_kv_put("bad#path", &json!({}), &caller, &opts),
            Err(Error::InvalidArgument(_))
        ));
        Ok(())
    }

    #[tokio::test]
    async fn selected_version_survives_a_later_commit_and_aws_ids_stay_strings() -> Result<()> {
        let vault = open_test_vault(Arc::new(StaticAutoUnseal::from_bytes([0x53; 32]))).await?;
        vault.svc.bootstrap_auto_unseal()?;
        let manager = &vault.svc.secrets;
        let caller = kv_caller(&vault.svc).await?;
        let tenant = caller.principal.namespace();
        let opts = SecretRequestOpts::default();
        let path = "app/history";
        let get = json!({"SecretId": path});
        let created = manager.handle_target(
            "CreateSecret",
            &json!({"Name":path,"SecretString":"first","ClientRequestToken":"first-id"}),
            &caller,
            &opts,
        )?;
        assert_eq!(created["VersionId"], "first-id");
        let second = manager.vault_kv_put(path, &json!({"data":{"n":2}}), &caller, &opts)?;
        assert_eq!(second["data"]["version"], 2);

        // Fix the cutoff without relying on distinct wall-clock ticks.
        let stale = manager
            .load_for_write(tenant, DEFAULT_BRANCH, path)?
            .unwrap();
        let mut record = manager.select_version(&stale.0, &get, None)?;
        record.created_at_ms = 10;
        let pk = secret_pk(tenant, DEFAULT_BRANCH, path);
        let table = manager.store.ids.vault_secrets;
        manager.store.put_json(
            table,
            &pk,
            &format!("{SK_VER_PREFIX}{}", record.version_id),
            &record,
            |_| {},
        )?;

        // Interleave a later write between selection and response serialization.
        let selected = manager.get_secret_value(&get, &caller, DEFAULT_BRANCH, None)?;
        let third = manager.handle_target(
            "PutSecretValue",
            &json!({"SecretId":path,"SecretString":"third","ClientRequestToken":"third-id"}),
            &caller,
            &opts,
        )?;
        assert_eq!(third["VersionId"], "third-id");
        assert!(third.get("version_num").is_none());
        let held = selected.into_vault_response()?;
        assert_eq!(held["request_id"], record.version_id);
        assert_eq!(held["data"]["metadata"]["version"], 2);
        assert_eq!(held["data"]["data"]["n"], 2);
        let historical = |cutoff| {
            manager.vault_kv_get(
                path,
                &caller,
                &SecretRequestOpts {
                    branch: None,
                    as_of_ms: Some(cutoff),
                },
            )
        };
        assert_eq!(historical(10)?, held);
        assert!(matches!(historical(9), Err(Error::NotFound)));
        let aws = manager.handle_target("GetSecretValue", &get, &caller, &opts)?;
        assert_eq!(aws["VersionId"], "third-id");
        assert!(aws["CreatedDate"].is_number());
        assert_eq!(aws["SecretString"], "third");
        assert!(aws.get("version_num").is_none());
        let latest = manager.vault_kv_get(path, &caller, &opts)?;
        assert_eq!(latest["data"]["metadata"]["version"], 3);
        assert_eq!(latest["request_id"], aws["VersionId"]);

        let err = manager
            .put_secret_value(
                &json!({"SecretString":"stale","ClientRequestToken":"loser"}),
                &caller,
                stale,
            )
            .err()
            .unwrap();
        assert_eq!(
            TableConflict::of(&err),
            Some(TableConflict::Condition(ConditionCheck::TxPut))
        );
        assert!(manager.store.get_item(table, &pk, "VER#loser")?.is_none());
        assert_eq!(manager.vault_kv_get(path, &caller, &opts)?, latest);
        Ok(())
    }

    #[tokio::test]
    async fn stale_tag_save_cannot_rewind_current_or_reuse_number() -> Result<()> {
        let vault = open_test_vault(Arc::new(StaticAutoUnseal::from_bytes([0x55; 32]))).await?;
        vault.svc.bootstrap_auto_unseal()?;
        let manager = &vault.svc.secrets;
        let caller = kv_caller(&vault.svc).await?;
        let opts = SecretRequestOpts::default();
        let path = "custom/opal";
        let put = |n| manager.vault_kv_put(path, &json!({"data":{"n":n}}), &caller, &opts);
        assert_eq!(put(1)?["data"]["version"], 1);
        let (mut stale, previous) =
            manager.resolve_for_write(caller.principal.namespace(), DEFAULT_BRANCH, path)?;
        stale.tags.insert("shade".into(), "green".into());
        assert_eq!(put(2)?["data"]["version"], 2);
        let err = manager
            .commit_secret(&stale, None, Some(previous))
            .unwrap_err();
        assert_eq!(
            TableConflict::of(&err),
            Some(TableConflict::Condition(ConditionCheck::TxPut))
        );
        let latest = manager.vault_kv_get(path, &caller, &opts)?;
        assert_eq!(latest["data"]["metadata"]["version"], 2);
        assert_eq!(latest["data"]["data"]["n"], 2);
        assert_eq!(put(3)?["data"]["version"], 3);
        Ok(())
    }

    #[tokio::test]
    async fn token_replay_keeps_original_row_and_stage_bindings() -> Result<()> {
        let vault = open_test_vault(Arc::new(StaticAutoUnseal::from_bytes([0x56; 32]))).await?;
        vault.svc.bootstrap_auto_unseal()?;
        let manager = &vault.svc.secrets;
        let caller = kv_caller(&vault.svc).await?;
        let opts = SecretRequestOpts::default();
        let path = "custom/iris";
        let tenant = caller.principal.namespace();
        let body = json!({"SecretId":path,"SecretString":"iris","ClientRequestToken":"violet"});
        manager.handle_target("CreateSecret", &json!({"Name":path}), &caller, &opts)?;
        let snapshot = || manager.resolve_for_write(tenant, DEFAULT_BRANCH, path);
        // A reads the empty secret, then B commits the same token.
        let before_insert = snapshot()?;
        let committed = manager.put_secret_value(&body, &caller, snapshot()?)?;
        let (meta, after_insert) = snapshot()?;
        assert_eq!(meta.next_ver_num, 2);
        assert!(matches!(
            manager.put_secret_value(&body, &caller, before_insert),
            Err(Error::Conflict(_))
        ));
        let retried = manager.put_secret_value(&body, &caller, snapshot()?)?;
        assert_eq!(retried.aws["VersionId"], "violet");
        assert_eq!(retried.aws["VersionStages"], json!(["AWSCURRENT"]));
        assert_eq!(retried.version_num, committed.version_num);
        assert_eq!(retried.version_num, 1);
        assert_eq!(snapshot()?.1, after_insert);
        let row = || {
            manager.store.get_item(
                manager.store.ids.vault_secrets,
                &secret_pk(tenant, DEFAULT_BRANCH, path),
                "VER#violet",
            )
        };
        let original = row()?.unwrap();
        manager.vault_kv_put(path, &json!({"data":{"n":2}}), &caller, &opts)?;
        let (mut meta, raw) = snapshot()?;
        let replay = manager.put_secret_value(&body, &caller, snapshot()?)?;
        assert_eq!(replay.version_num, 1);
        assert_eq!(replay.aws["VersionStages"], json!(["AWSPREVIOUS"]));
        for conflicting in [
            json!({"SecretString":"changed"}),
            json!({"SecretBinary":STANDARD.encode("iris")}),
        ] {
            let mut request = conflicting;
            request["SecretId"] = json!(path);
            request["ClientRequestToken"] = json!("violet");
            assert!(matches!(
                manager.handle_target("PutSecretValue", &request, &caller, &opts),
                Err(Error::Conflict(_))
            ));
        }
        // Even a fresh metadata comparison cannot authorize a duplicate insert.
        let duplicate = manager.prepare_secret_version(
            &mut meta,
            b"changed",
            false,
            Some("violet"),
            &["AWSCURRENT".into()],
        )?;
        let err = manager
            .commit_secret(&meta, Some(&duplicate), Some(raw.clone()))
            .unwrap_err();
        assert_eq!(
            TableConflict::of(&err),
            Some(TableConflict::Condition(ConditionCheck::TxPut))
        );
        assert_eq!(row()?.unwrap(), original);
        assert_eq!(snapshot()?.1, raw);
        assert_eq!(
            manager.vault_kv_put(path, &json!(3), &caller, &opts)?["data"]["version"],
            3
        );
        Ok(())
    }

    #[tokio::test]
    async fn oversized_secret_and_exhausted_number_fail_before_writing() -> Result<()> {
        let vault = open_test_vault(Arc::new(StaticAutoUnseal::from_bytes([0x54; 32]))).await?;
        vault.svc.bootstrap_auto_unseal()?;
        let manager = &vault.svc.secrets;
        let caller = kv_caller(&vault.svc).await?;
        let writes = |table| {
            manager
                .store
                .table
                .table_metrics(table)
                .map(|m| m.write_ops_total)
        };
        let ids = manager.store.ids;
        let before = (writes(ids.vault_secrets)?, writes(ids.vault_kms_audit)?);
        let limit = crate::crypto::MAX_ENVELOPE_BYTES - ring::aead::AES_256_GCM.tag_len();
        let oversized = "x".repeat(limit + 1);
        assert!(matches!(
            manager.write_vault_secret("large", oversized, &caller, DEFAULT_BRANCH),
            Err(Error::InvalidArgument(_))
        ));
        let mut meta = manager.new_meta(
            caller.principal.namespace(),
            &caller.account_id,
            DEFAULT_BRANCH,
            "full",
        );
        meta.next_ver_num = u64::MAX;
        assert!(matches!(
            manager.prepare_secret_version(&mut meta, b"x", false, None, &[]),
            Err(Error::Conflict(_))
        ));
        assert_eq!(
            (writes(ids.vault_secrets)?, writes(ids.vault_kms_audit)?),
            before
        );
        Ok(())
    }
}
