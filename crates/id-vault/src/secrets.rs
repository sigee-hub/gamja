//! AWS Secrets Manager (`X-Amz-Target: secretsmanager.<Op>`, `x-amz-json-1.1`)
//! + branch/time-travel (`x-gamja-branch`, `x-gamja-as-of`) + Vault/ESO KV v2 (`/v1/secret/data/*`).

use crate::{
    audit::{AuditInput, AuditLog},
    authz_bridge::{IamBridge, VerifiedCaller},
    crypto::{KeyHierarchy, open_aead, seal_aead, secret_aad},
    json_fields::req_str,
    tables::{VaultStore, decode_payload},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use contracts::{iam_actions::secretsmanager as sm_act, table::AttributeValue};
use model::{Error, Result, time::now_ms};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{collections::BTreeMap, sync::Arc};
use zeroize::Zeroizing;

mod create;
mod peer;

pub(crate) const SK_META: &str = "META";
pub(crate) const SK_VER_PREFIX: &str = "VER#";
const DEFAULT_BRANCH: &str = "main";
const DEFAULT_RECOVERY_WINDOW_DAYS: u64 = 30;
const MS_PER_DAY: u64 = 86_400_000;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SecretMeta {
    pub tenant: String,
    pub branch: String,
    pub name: String,
    pub arn: String,
    pub description: Option<String>,
    pub kms_key_id: Option<String>,
    pub tags: BTreeMap<String, String>,
    pub created_at_ms: u64,
    pub last_changed_ms: u64,
    pub deleted_at_ms: Option<u64>,
    pub scheduled_deletion_ms: Option<u64>,
    pub next_ver_num: u64,
    pub version_stages: BTreeMap<String, String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct SecretVersionRecord {
    pub version_id: String,
    pub version_num: u64,
    pub created_at_ms: u64,
    pub sealed_b64: String,
    pub is_binary: bool,
}

pub(crate) struct VersionedSecret {
    pub aws: Value,
    pub version_num: u64,
}

#[derive(Clone, Debug, Default)]
pub struct SecretRequestOpts {
    pub branch: Option<String>,
    pub as_of_ms: Option<u64>,
}

#[derive(Clone)]
pub struct SecretsManager {
    pub store: VaultStore,
    pub keys: Arc<KeyHierarchy>,
    pub authz: Arc<IamBridge>,
    pub audit: Arc<AuditLog>,
    pub region: String,
}

impl SecretsManager {
    pub fn new(
        store: VaultStore,
        keys: Arc<KeyHierarchy>,
        authz: Arc<IamBridge>,
        audit: Arc<AuditLog>,
        region: impl Into<String>,
    ) -> Self {
        Self {
            store,
            keys,
            authz,
            audit,
            region: region.into(),
        }
    }

    pub fn handle_target(
        &self,
        op: &str,
        body: &Value,
        caller: &VerifiedCaller,
        opts: &SecretRequestOpts,
    ) -> Result<Value> {
        let branch = normalize_branch(opts.branch.as_deref())?;
        match op {
            "CreateSecret" => self.create_secret(body, caller, &branch),
            "PutSecretValue" => {
                let id = req_str(body, "SecretId")?;
                let meta = self.resolve_for_write(caller.principal.namespace(), &branch, id)?;
                self.put_secret_value(body, caller, meta).map(|v| v.aws)
            }
            "GetSecretValue" => self
                .get_secret_value(body, caller, &branch, opts.as_of_ms)
                .map(|v| v.aws),
            "UpdateSecret" => self.update_secret(body, caller, &branch),
            "DeleteSecret" => self.delete_secret(body, caller, &branch),
            "RestoreSecret" => self.restore_secret(body, caller, &branch),
            "DescribeSecret" => self.describe_secret(body, caller, &branch),
            "ListSecrets" => self.list_secrets(body, caller, &branch),
            "ListSecretVersionIds" => self.list_version_ids(body, caller, &branch),
            "UpdateSecretVersionStage" => self.update_version_stage(body, caller, &branch),
            "TagResource" => self.tag_resource(body, caller, &branch),
            "UntagResource" => self.untag_resource(body, caller, &branch),
            "GetRandomPassword" => self.get_random_password(body, caller),
            _ => Err(Error::InvalidArgument(
                format!("unsupported Secrets Manager operation: {op}").into(),
            )),
        }
    }

    fn put_secret_value(
        &self,
        body: &Value,
        caller: &VerifiedCaller,
        (mut meta, previous): (SecretMeta, String),
    ) -> Result<VersionedSecret> {
        if meta.deleted_at_ms.is_some() {
            return Err(Error::Conflict("secret is marked for deletion".into()));
        }
        self.authz
            .authorize_caller(caller, sm_act::PUT_SECRET_VALUE, &meta.arn, &meta.tags)?;
        let stages = parse_string_list(body.get("VersionStages"))
            .unwrap_or_else(|| vec!["AWSCURRENT".to_owned()]);
        let ver = self.commit_value(&mut meta, body, previous, &stages)?;
        self.audit.record(AuditInput {
            tenant: &meta.tenant,
            actor: caller.principal.arn(),
            action: sm_act::PUT_SECRET_VALUE,
            target: &meta.arn,
            outcome: "ok",
        })?;
        Ok(VersionedSecret {
            aws: json!({
                "ARN": meta.arn,
                "Name": meta.name,
                "VersionId": ver.version_id,
                "VersionStages": stages_for_version(&meta.version_stages, &ver.version_id),
            }),
            version_num: ver.version_num,
        })
    }

    pub(crate) fn get_secret_value(
        &self,
        body: &Value,
        caller: &VerifiedCaller,
        branch: &str,
        as_of_ms: Option<u64>,
    ) -> Result<VersionedSecret> {
        let secret_id = req_str(body, "SecretId")?;
        let meta = self.resolve_existing(caller.principal.namespace(), branch, secret_id)?;
        if meta.deleted_at_ms.is_some() {
            return Err(Error::Conflict("secret is marked for deletion".into()));
        }
        self.authz
            .authorize_caller(caller, sm_act::GET_SECRET_VALUE, &meta.arn, &meta.tags)?;
        let ver = self.select_version(&meta, body, as_of_ms)?;
        let plain = self.open_secret_version(&meta, &ver)?;
        let stages = stages_for_version(&meta.version_stages, &ver.version_id);
        self.audit.record(AuditInput {
            tenant: &meta.tenant,
            actor: caller.principal.arn(),
            action: sm_act::GET_SECRET_VALUE,
            target: &meta.arn,
            outcome: "ok",
        })?;
        let mut out = json!({
            "ARN": meta.arn,
            "Name": meta.name,
            "VersionId": ver.version_id,
            "VersionStages": stages,
            "CreatedDate": (ver.created_at_ms as f64) / 1000.0,
        });
        if ver.is_binary {
            out["SecretBinary"] = Value::String(STANDARD.encode(plain.as_slice()));
        } else {
            let s = std::str::from_utf8(plain.as_slice())
                .map_err(|_| Error::corruption("non-utf8 secret string"))?;
            out["SecretString"] = Value::String(s.to_owned());
        }
        Ok(VersionedSecret {
            aws: out,
            version_num: ver.version_num,
        })
    }

    fn open_secret_version(
        &self,
        meta: &SecretMeta,
        ver: &SecretVersionRecord,
    ) -> Result<Zeroizing<Vec<u8>>> {
        let dek = self.keys.tenant_dek(&meta.tenant)?;
        let sealed = STANDARD
            .decode(&ver.sealed_b64)
            .map_err(|_| Error::corruption("corrupt secret base64"))?;
        let aad = secret_aad(&meta.tenant, &meta.name, ver.version_num);
        open_aead(&dek, &aad, &sealed)
    }

    fn update_secret(&self, body: &Value, caller: &VerifiedCaller, branch: &str) -> Result<Value> {
        let secret_id = req_str(body, "SecretId")?;
        let (mut meta, previous) =
            self.resolve_for_write(caller.principal.namespace(), branch, secret_id)?;
        self.authz
            .authorize_caller(caller, sm_act::UPDATE_SECRET, &meta.arn, &meta.tags)?;
        if let Some(desc) = body.get("Description").and_then(Value::as_str) {
            meta.description = Some(desc.to_owned());
        }
        if let Some(kid) = body.get("KmsKeyId").and_then(Value::as_str) {
            meta.kms_key_id = Some(kid.to_owned());
        }
        let version = if body.get("SecretString").is_some() || body.get("SecretBinary").is_some() {
            Some(self.commit_value(&mut meta, body, previous, &["AWSCURRENT".to_owned()])?)
        } else {
            meta.last_changed_ms = now_ms();
            self.commit_secret(&meta, None, Some(previous))?;
            None
        };
        let ver_id = version.map(|v| v.version_id);
        self.audit.record(AuditInput {
            tenant: &meta.tenant,
            actor: caller.principal.arn(),
            action: sm_act::UPDATE_SECRET,
            target: &meta.arn,
            outcome: "ok",
        })?;
        Ok(json!({ "ARN": meta.arn, "Name": meta.name, "VersionId": ver_id }))
    }

    pub(crate) fn delete_secret(
        &self,
        body: &Value,
        caller: &VerifiedCaller,
        branch: &str,
    ) -> Result<Value> {
        let secret_id = req_str(body, "SecretId")?;
        let (mut meta, previous) =
            self.resolve_for_write(caller.principal.namespace(), branch, secret_id)?;
        self.authz
            .authorize_caller(caller, sm_act::DELETE_SECRET, &meta.arn, &meta.tags)?;
        let force = body
            .get("ForceDeleteWithoutRecovery")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let now = now_ms();
        let pk = secret_pk(&meta.tenant, &meta.branch, &meta.name);
        if force {
            let items = self
                .store
                .query_pk(self.store.ids.vault_secrets, &pk, None, true, 1024)?;
            for item in items {
                if let Some(AttributeValue::S(sk)) = item.get("sk") {
                    self.store
                        .delete_item(self.store.ids.vault_secrets, &pk, sk)?;
                }
            }
            self.audit.record(AuditInput {
                tenant: &meta.tenant,
                actor: caller.principal.arn(),
                action: sm_act::DELETE_SECRET,
                target: &meta.arn,
                outcome: "ok",
            })?;
            return Ok(json!({
                "ARN": meta.arn,
                "Name": meta.name,
                "DeletionDate": (now as f64) / 1000.0,
            }));
        }
        let days = body
            .get("RecoveryWindowInDays")
            .and_then(Value::as_u64)
            .unwrap_or(DEFAULT_RECOVERY_WINDOW_DAYS)
            .clamp(7, 30);
        let sched = now.saturating_add(days.saturating_mul(MS_PER_DAY));
        meta.deleted_at_ms = Some(now);
        meta.scheduled_deletion_ms = Some(sched);
        self.commit_secret(&meta, None, Some(previous))?;
        self.audit.record(AuditInput {
            tenant: &meta.tenant,
            actor: caller.principal.arn(),
            action: sm_act::DELETE_SECRET,
            target: &meta.arn,
            outcome: "ok",
        })?;
        Ok(json!({
            "ARN": meta.arn,
            "Name": meta.name,
            "DeletionDate": (sched as f64) / 1000.0,
        }))
    }

    fn restore_secret(&self, body: &Value, caller: &VerifiedCaller, branch: &str) -> Result<Value> {
        let secret_id = req_str(body, "SecretId")?;
        let (mut meta, previous) =
            self.resolve_for_write(caller.principal.namespace(), branch, secret_id)?;
        self.authz
            .authorize_caller(caller, sm_act::RESTORE_SECRET, &meta.arn, &meta.tags)?;
        meta.deleted_at_ms = None;
        meta.scheduled_deletion_ms = None;
        meta.last_changed_ms = now_ms();
        self.commit_secret(&meta, None, Some(previous))?;
        self.audit.record(AuditInput {
            tenant: &meta.tenant,
            actor: caller.principal.arn(),
            action: sm_act::RESTORE_SECRET,
            target: &meta.arn,
            outcome: "ok",
        })?;
        Ok(json!({ "ARN": meta.arn, "Name": meta.name }))
    }

    fn prepare_secret_version(
        &self,
        meta: &mut SecretMeta,
        plaintext: &[u8],
        is_binary: bool,
        requested_id: Option<&str>,
        stages: &[String],
    ) -> Result<SecretVersionRecord> {
        // Reject before tenant_dek can provision a key for a new tenant.
        if plaintext.len() > crate::crypto::MAX_ENVELOPE_BYTES - ring::aead::AES_256_GCM.tag_len() {
            return Err(Error::InvalidArgument(
                "secret exceeds ciphertext limit".into(),
            ));
        }
        let ver_num = meta.next_ver_num;
        meta.next_ver_num = ver_num
            .checked_add(1)
            .ok_or_else(|| Error::Conflict("secret version exhausted".into()))?;
        let ver_id = match requested_id {
            Some(id) if !id.is_empty() => id.to_owned(),
            _ => {
                let mut raw = [0u8; 16];
                getrandom::fill(&mut raw).map_err(|_| Error::backend_message("CSPRNG failure"))?;
                model::hex::encode(&raw)
            }
        };
        let dek = self.keys.tenant_dek(&meta.tenant)?;
        let aad = secret_aad(&meta.tenant, &meta.name, ver_num);
        let sealed = seal_aead(&dek, &aad, plaintext, 1)?;
        let now = now_ms();
        let rec = SecretVersionRecord {
            version_id: ver_id.clone(),
            version_num: ver_num,
            created_at_ms: now,
            sealed_b64: STANDARD.encode(&sealed),
            is_binary,
        };
        for st in stages {
            meta.assign_stage(st, &ver_id);
        }
        meta.last_changed_ms = now;
        Ok(rec)
    }

    fn select_version(
        &self,
        meta: &SecretMeta,
        body: &Value,
        as_of_ms: Option<u64>,
    ) -> Result<SecretVersionRecord> {
        let pk = secret_pk(&meta.tenant, &meta.branch, &meta.name);
        if let Some(as_of) = as_of_ms {
            return historical_version(&self.store, &pk, as_of);
        }
        let ver_id = if let Some(vid) = body.get("VersionId").and_then(Value::as_str) {
            vid.to_owned()
        } else {
            let stage = body
                .get("VersionStage")
                .and_then(Value::as_str)
                .unwrap_or("AWSCURRENT");
            meta.version_stages
                .get(stage)
                .cloned()
                .ok_or(Error::NotFound)?
        };
        self.store
            .get_json(
                self.store.ids.vault_secrets,
                &pk,
                &format!("{SK_VER_PREFIX}{ver_id}"),
            )?
            .ok_or(Error::NotFound)
    }

    pub(crate) fn resolve_existing(
        &self,
        tenant: &str,
        branch: &str,
        secret_id: &str,
    ) -> Result<SecretMeta> {
        let name = secret_name(secret_id)?;
        self.load_meta(tenant, branch, name)?.ok_or(Error::NotFound)
    }

    pub(crate) fn load_meta(
        &self,
        tenant: &str,
        branch: &str,
        name: &str,
    ) -> Result<Option<SecretMeta>> {
        let pk = secret_pk(tenant, branch, name);
        self.store
            .get_json(self.store.ids.vault_secrets, &pk, SK_META)
    }

    fn secret_arn(&self, account_id: &str, name: &str) -> String {
        format!(
            "arn:gamja:secretsmanager:{}:{}:secret:{name}",
            self.region, account_id
        )
    }
}

fn secret_name(secret_id: &str) -> Result<&str> {
    if secret_id.starts_with("arn:") {
        secret_id
            .split(":secret:")
            .nth(1)
            .ok_or_else(|| Error::InvalidArgument("invalid SecretId ARN".into()))
    } else {
        Ok(secret_id)
    }
}

// Sort keys contain opaque version IDs, so every page can hold a better match.
fn historical_version(store: &VaultStore, pk: &str, as_of: u64) -> Result<SecretVersionRecord> {
    let mut best: Option<SecretVersionRecord> = None;
    store.visit_pk_prefix(store.ids.vault_secrets, pk, SK_VER_PREFIX, |item| {
        let ver: SecretVersionRecord = decode_payload(item)?;
        if ver.created_at_ms <= as_of
            && best
                .as_ref()
                .is_none_or(|b| ver.version_num > b.version_num)
        {
            best = Some(ver);
        }
        Ok(())
    })?;
    best.ok_or(Error::NotFound)
}

fn add_meta_index(meta: &SecretMeta, item: &mut contracts::table::Item) {
    item.insert(
        "gsi_tenant_group_pk".to_owned(),
        AttributeValue::S(format!("SECRET#{}", meta.tenant)),
    );
    item.insert(
        "gsi_tenant_group_sk".to_owned(),
        AttributeValue::S(format!("{}#{}", meta.branch, meta.name)),
    );
}

pub(crate) fn secret_pk(tenant: &str, branch: &str, name: &str) -> String {
    format!("SECRET#{tenant}#{branch}#{name}")
}

pub(crate) fn normalize_branch(raw: Option<&str>) -> Result<String> {
    let b = raw
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_BRANCH);
    if b.contains('#') || b.contains('\0') {
        return Err(Error::InvalidArgument("invalid secret branch name".into()));
    }
    Ok(b.to_owned())
}

fn validate_secret_name(name: &str) -> Result<()> {
    if name.is_empty() || name.len() > 512 || name.contains("..") || name.contains('#') {
        return Err(Error::InvalidArgument("invalid secret name".into()));
    }
    Ok(())
}

// Text already lives in the request. Only decoded binary data needs an
// owned buffer that is wiped when the request operation finishes.
enum SecretBytes<'a> {
    Borrowed(&'a [u8]),
    Decoded(Zeroizing<Vec<u8>>),
}

impl std::ops::Deref for SecretBytes<'_> {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        match self {
            Self::Borrowed(bytes) => bytes,
            Self::Decoded(bytes) => bytes,
        }
    }
}

fn extract_secret_bytes(body: &Value) -> Result<(SecretBytes<'_>, bool)> {
    if let Some(s) = body.get("SecretString").and_then(Value::as_str) {
        return Ok((SecretBytes::Borrowed(s.as_bytes()), false));
    }
    if let Some(b64) = body.get("SecretBinary").and_then(Value::as_str) {
        let mut bytes = Zeroizing::new(Vec::new());
        STANDARD
            .decode_vec(b64, &mut bytes)
            .map_err(|_| Error::InvalidArgument("invalid SecretBinary base64".into()))?;
        return Ok((SecretBytes::Decoded(bytes), true));
    }
    Err(Error::InvalidArgument(
        "must specify SecretString or SecretBinary".into(),
    ))
}

pub(crate) fn parse_tags_array(val: Option<&Value>) -> Result<BTreeMap<String, String>> {
    let mut out = BTreeMap::new();
    let Some(arr) = val.and_then(Value::as_array) else {
        return Ok(out);
    };
    for item in arr {
        let k = req_str(item, "Key")?;
        let v = item.get("Value").and_then(Value::as_str).unwrap_or("");
        out.insert(k.to_owned(), v.to_owned());
    }
    Ok(out)
}

pub(crate) fn parse_string_list(val: Option<&Value>) -> Option<Vec<String>> {
    val.and_then(Value::as_array).map(|arr| {
        arr.iter()
            .filter_map(|v| v.as_str().map(str::to_owned))
            .collect()
    })
}

// The stage map is ordered by label. Borrow labels in that order until JSON serialization.
pub(crate) fn group_version_stages<'a>(
    stages: impl IntoIterator<Item = (&'a String, &'a String)>,
) -> BTreeMap<&'a str, Vec<&'a str>> {
    let mut grouped = BTreeMap::<&str, Vec<&str>>::new();
    for (label, id) in stages {
        grouped.entry(id).or_default().push(label);
    }
    grouped
}

pub(crate) fn stages_for_version<'a>(
    stages: &'a BTreeMap<String, String>,
    version_id: &str,
) -> Vec<&'a str> {
    stages
        .iter()
        .filter(|(_, id)| *id == version_id)
        .map(|(label, _)| label.as_str())
        .collect()
}

pub(crate) fn meta_to_json(meta: &SecretMeta) -> Value {
    let tags: Vec<Value> = meta
        .tags
        .iter()
        .map(|(k, v)| json!({ "Key": k, "Value": v }))
        .collect();
    let mut out = json!({
        "ARN": meta.arn,
        "Name": meta.name,
        "Description": meta.description,
        "KmsKeyId": meta.kms_key_id,
        "Tags": tags,
        "CreatedDate": (meta.created_at_ms as f64) / 1000.0,
        "LastChangedDate": (meta.last_changed_ms as f64) / 1000.0,
        "VersionIdsToStages": group_version_stages(&meta.version_stages),
    });
    if let Some(del) = meta.deleted_at_ms {
        out["DeletedDate"] = json!((del as f64) / 1000.0);
    }
    out
}

#[cfg(test)]
mod sealing_tests {
    use super::*;
    use crate::{
        crypto::decode_sealed_envelope,
        kms_crypto::{kms_decode_header, kms_decrypt, kms_encrypt},
    };
    use ring::aead::AES_256_GCM;

    #[test]
    fn string_extraction_borrows_the_request_even_when_binary_is_present() -> Result<()> {
        let body = json!({"SecretString": "文".repeat(32_768), "SecretBinary": "!"});
        let original = body["SecretString"].as_str().unwrap();
        let (plain, binary) = extract_secret_bytes(&body)?;
        assert!(!binary);
        assert_eq!(plain.len(), original.len());
        assert_eq!(plain.as_ptr(), original.as_ptr());
        Ok(())
    }

    #[test]
    fn binary_extraction_and_invalid_input() -> Result<()> {
        let body = json!({"SecretBinary": STANDARD.encode([0, 255, 128])});
        let (plain, binary) = extract_secret_bytes(&body)?;
        assert!(binary);
        assert_eq!(&plain[..], &[0, 255, 128]);
        for invalid in [json!({}), json!({"SecretBinary":"!!!"})] {
            assert!(matches!(
                extract_secret_bytes(&invalid),
                Err(Error::InvalidArgument(_))
            ));
        }
        Ok(())
    }

    #[test]
    fn vault_and_kms_preserve_tag_framing_and_authentication() -> Result<()> {
        let key = [0x42; 32];
        let aad = secret_aad("tenant", "key", 7);
        let ctx = BTreeMap::from([("scope".to_owned(), "tenant".to_owned())]);
        for size in [0, 1, 15, 16, 17, 65_537] {
            let body = json!({"SecretString": "a".repeat(size)});
            let (plain, _) = extract_secret_bytes(&body)?;
            let sealed = seal_aead(&key, &aad, &plain, 7)?;
            let envelope = decode_sealed_envelope(&sealed)?;
            assert_eq!(envelope.key_version, 7);
            assert_eq!(envelope.ciphertext.len(), size + AES_256_GCM.tag_len());
            assert_eq!(&open_aead(&key, &aad, &sealed)?[..], &plain[..]);
            assert!(matches!(
                open_aead(&key, b"wrong", &sealed),
                Err(Error::Unauthorized)
            ));

            let blob = kms_encrypt("key", 7, &key, &plain, &ctx)?;
            let parsed = kms_decode_header(&blob)?;
            assert_eq!(parsed.key_id, "key");
            assert_eq!(parsed.key_version, 7);
            assert_eq!(parsed.ciphertext.len(), size + AES_256_GCM.tag_len());
            assert_eq!(&kms_decrypt(parsed, &key, &ctx)?[..], &plain[..]);
            assert!(matches!(
                kms_decrypt(kms_decode_header(&blob)?, &key, &BTreeMap::new()),
                Err(Error::Unauthorized)
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod history_tests {
    use super::*;
    use contracts::{table::MAX_QUERY_LIMIT, test_support::MemTable};

    fn history() -> Result<VaultStore> {
        let table = Arc::new(MemTable::new());
        let ids = crate::tables::ensure_vault_tables(table.as_ref(), table.as_ref())?;
        let store = VaultStore::new(table, ids);
        let put = |id: String, version_num, created_at_ms| {
            let sk = format!("{SK_VER_PREFIX}{id}");
            let record = SecretVersionRecord {
                version_id: id,
                version_num,
                created_at_ms,
                sealed_b64: String::new(),
                is_binary: false,
            };
            store.put_json(ids.vault_secrets, "p", &sk, &record, |_| {})
        };
        store.put_json(ids.vault_secrets, "p", SK_META, &0, |_| {})?;
        for i in 0..MAX_QUERY_LIMIT {
            // The newest qualifying timestamp need not have the highest number.
            let created_at = if i == 0 { 21 } else { 20 };
            put(format!("a{i:08}"), i as u64 + 2, created_at)?;
        }
        put("x".into(), MAX_QUERY_LIMIT as u64 + 2, 30)?;
        put("y".into(), 1, 10)?;
        put("z".into(), MAX_QUERY_LIMIT as u64 + 3, 40)?;
        Ok(store)
    }

    #[test]
    fn ranks_all_pages_by_number_with_inclusive_cutoff() -> Result<()> {
        let store = history()?;
        assert!(matches!(
            historical_version(&store, "p", 9),
            Err(Error::NotFound)
        ));
        assert_eq!(historical_version(&store, "p", 10)?.version_id, "y");
        assert_eq!(
            historical_version(&store, "p", 21)?.version_num,
            MAX_QUERY_LIMIT as u64 + 1
        );
        assert_eq!(historical_version(&store, "p", 30)?.version_id, "x");
        Ok(())
    }

    #[test]
    fn corrupt_later_page_invalidates_earlier_match() -> Result<()> {
        let store = history()?;
        store.put_json(
            store.ids.vault_secrets,
            "p",
            &format!("{SK_VER_PREFIX}zz"),
            &0,
            |_| {},
        )?;
        assert!(matches!(
            historical_version(&store, "p", 20),
            Err(Error::Corruption(_))
        ));
        Ok(())
    }
}
