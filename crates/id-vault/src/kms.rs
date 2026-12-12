//! AWS KMS (`X-Amz-Target: TrentService.<Op>`, `x-amz-json-1.1`).
//!
//! Supports `SYMMETRIC_DEFAULT`, `ECC_NIST_P256`, `ED25519`, aliases, key rotation,
//! tags, and self-identifying ciphertext envelopes so `KeyId` is optional on `Decrypt`.

use crate::{
    audit::{AuditInput, AuditLog},
    authz_bridge::{IamBridge, VerifiedCaller},
    crypto::{KeyHierarchy, csprng_bytes, open_aead, seal_aead},
    json_fields::req_str,
    kms_crypto::{
        generate_key_material, kms_decode_header, kms_decrypt, kms_encrypt, sign_with_key,
    },
    tables::VaultStore,
};
use base64::{Engine, engine::general_purpose::STANDARD};
use contracts::{iam_actions::kms as kms_act, table::AttributeValue};
use model::{Error, Result, time::now_ms};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{collections::BTreeMap, sync::Arc};
use zeroize::Zeroizing;

pub(crate) const PK_ALIAS_PREFIX: &str = "KMS#ALIAS#";
pub(crate) const SK_META: &str = "META";
const SK_VER_PREFIX: &str = "VER#";

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct KmsKeyMeta {
    pub tenant: String,
    pub key_id: String,
    pub arn: String,
    pub key_spec: String,
    pub key_usage: String,
    pub description: String,
    pub enabled: bool,
    pub rotation_enabled: bool,
    pub active_version: u32,
    pub created_at_ms: u64,
    pub tags: BTreeMap<String, String>,
    pub public_key_spki_b64: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct KmsKeyVersion {
    version: u32,
    material_sealed_b64: String,
    created_at_ms: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct KmsAliasRecord {
    pub tenant: String,
    pub alias_name: String,
    pub alias_arn: String,
    pub target_key_id: String,
    pub created_at_ms: u64,
}

#[derive(Clone)]
pub struct KmsService {
    pub store: VaultStore,
    pub keys: Arc<KeyHierarchy>,
    pub authz: Arc<IamBridge>,
    pub audit: Arc<AuditLog>,
    pub region: String,
}

impl KmsService {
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

    pub fn handle_target(&self, op: &str, body: &Value, caller: &VerifiedCaller) -> Result<Value> {
        match op {
            "CreateKey" => self.create_key(body, caller),
            "CreateAlias" => self.create_or_update_alias(body, caller, true),
            "UpdateAlias" => self.create_or_update_alias(body, caller, false),
            "DeleteAlias" => self.delete_alias(body, caller),
            "ListAliases" => self.list_aliases(body, caller),
            "DescribeKey" => self.describe_key(body, caller),
            "ListKeys" => self.list_keys(body, caller),
            "Encrypt" => self.encrypt(body, caller),
            "Decrypt" => self.decrypt(body, caller),
            "GenerateDataKey" => self.generate_data_key(body, caller, true),
            "GenerateDataKeyWithoutPlaintext" => self.generate_data_key(body, caller, false),
            "ReEncrypt" => self.re_encrypt(body, caller),
            "Sign" => self.sign(body, caller),
            "Verify" => self.verify(body, caller),
            "GetPublicKey" => self.get_public_key(body, caller),
            "EnableKeyRotation" => self.enable_key_rotation(body, caller),
            "GetKeyRotationStatus" => self.get_key_rotation_status(body, caller),
            "TagResource" => self.tag_resource(body, caller),
            "UntagResource" => self.untag_resource(body, caller),
            _ => Err(Error::InvalidArgument(
                format!("unsupported KMS op: {op}").into(),
            )),
        }
    }

    fn create_key(&self, body: &Value, caller: &VerifiedCaller) -> Result<Value> {
        let tenant = caller.principal.namespace();
        let tags = parse_kms_tags(body.get("Tags"))?;
        self.authz
            .authorize_caller(caller, kms_act::CREATE_KEY, "*", &tags)?;
        let key_spec = body
            .get("KeySpec")
            .or_else(|| body.get("CustomerMasterKeySpec"))
            .and_then(Value::as_str)
            .unwrap_or("SYMMETRIC_DEFAULT");
        let key_usage = body.get("KeyUsage").and_then(Value::as_str).unwrap_or(
            if key_spec == "SYMMETRIC_DEFAULT" {
                "ENCRYPT_DECRYPT"
            } else {
                "SIGN_VERIFY"
            },
        );
        let (material, spki) = generate_key_material(key_spec)?;
        let raw_id = csprng_bytes::<16>()?;
        let key_id = format_uuid_like(&raw_id);
        let arn = format!(
            "arn:gamja:kms:{}:{}:key/{key_id}",
            self.region, caller.account_id
        );
        let now = now_ms();
        let meta = KmsKeyMeta {
            tenant: tenant.to_owned(),
            key_id: key_id.clone(),
            arn: arn.clone(),
            key_spec: key_spec.to_owned(),
            key_usage: key_usage.to_owned(),
            description: body
                .get("Description")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned(),
            enabled: true,
            rotation_enabled: false,
            active_version: 1,
            created_at_ms: now,
            tags,
            public_key_spki_b64: (!spki.is_empty()).then(|| STANDARD.encode(&spki)),
        };
        self.store_key_version(tenant, &key_id, 1, &material, now)?;
        self.save_key_meta(&meta)?;
        self.audit.record(AuditInput {
            tenant,
            actor: caller.principal.arn(),
            action: kms_act::CREATE_KEY,
            target: &arn,
            outcome: "ok",
        })?;
        Ok(json!({ "KeyMetadata": key_meta_json(&meta) }))
    }

    fn create_or_update_alias(
        &self,
        body: &Value,
        caller: &VerifiedCaller,
        is_create: bool,
    ) -> Result<Value> {
        let tenant = caller.principal.namespace();
        let alias_name = req_str(body, "AliasName")?;
        if !alias_name.starts_with("alias/") || alias_name.len() < 7 {
            return Err(Error::InvalidArgument(
                "AliasName must start with alias/".into(),
            ));
        }
        let target = req_str(body, "TargetKeyId")?;
        let meta = self.resolve_key(tenant, target)?;
        let alias_arn = format!(
            "arn:gamja:kms:{}:{}:{alias_name}",
            self.region, caller.account_id
        );
        let action = if is_create {
            kms_act::CREATE_ALIAS
        } else {
            kms_act::UPDATE_ALIAS
        };
        self.authz
            .authorize_caller(caller, action, &alias_arn, &BTreeMap::new())?;
        self.authz
            .authorize_caller(caller, action, &meta.arn, &meta.tags)?;
        let apk = alias_pk(tenant, alias_name);
        if is_create
            && self
                .store
                .get_item(self.store.ids.vault_secrets, &apk, SK_META)?
                .is_some()
        {
            return Err(Error::Conflict(
                format!("alias '{alias_name}' exists").into(),
            ));
        }
        let rec = KmsAliasRecord {
            tenant: tenant.to_owned(),
            alias_name: alias_name.to_owned(),
            alias_arn,
            target_key_id: meta.key_id.clone(),
            created_at_ms: now_ms(),
        };
        let gsi_pk = format!("{PK_ALIAS_PREFIX}{tenant}");
        let gsi_sk = alias_name.to_owned();
        self.store
            .put_json(self.store.ids.vault_secrets, &apk, SK_META, &rec, |item| {
                item.insert("gsi_tenant_group_pk".to_owned(), AttributeValue::S(gsi_pk));
                item.insert("gsi_tenant_group_sk".to_owned(), AttributeValue::S(gsi_sk));
            })?;
        self.audit.record(AuditInput {
            tenant,
            actor: caller.principal.arn(),
            action,
            target: alias_name,
            outcome: "ok",
        })?;
        Ok(json!({}))
    }

    fn encrypt(&self, body: &Value, caller: &VerifiedCaller) -> Result<Value> {
        let meta = self.resolve_key(caller.principal.namespace(), req_str(body, "KeyId")?)?;
        self.require_symmetric(&meta)?;
        self.authz
            .authorize_caller(caller, kms_act::ENCRYPT, &meta.arn, &meta.tags)?;
        let plaintext = STANDARD
            .decode(req_str(body, "Plaintext")?)
            .map_err(|_| Error::InvalidArgument("invalid Plaintext base64".into()))?;
        let enc_ctx = parse_enc_ctx(body.get("EncryptionContext"))?;
        let mat = self.load_symmetric_key(&meta, meta.active_version)?;
        let blob = kms_encrypt(
            &meta.key_id,
            meta.active_version,
            &mat,
            &plaintext,
            &enc_ctx,
        )?;
        self.audit.record(AuditInput {
            tenant: &meta.tenant,
            actor: caller.principal.arn(),
            action: kms_act::ENCRYPT,
            target: &meta.arn,
            outcome: "ok",
        })?;
        Ok(json!({
            "CiphertextBlob": STANDARD.encode(blob),
            "KeyId": meta.arn,
            "EncryptionAlgorithm": "SYMMETRIC_DEFAULT",
        }))
    }

    fn decrypt(&self, body: &Value, caller: &VerifiedCaller) -> Result<Value> {
        let blob = STANDARD
            .decode(req_str(body, "CiphertextBlob")?)
            .map_err(|_| Error::InvalidArgument("invalid CiphertextBlob base64".into()))?;
        let parsed = kms_decode_header(&blob)?;
        let tenant = caller.principal.namespace();
        let meta = self.resolve_key(tenant, &parsed.key_id)?;
        if let Some(hint) = body.get("KeyId").and_then(Value::as_str) {
            let hinted = self.resolve_key(tenant, hint)?;
            if hinted.key_id != meta.key_id {
                return Err(Error::InvalidArgument(
                    "KeyId mismatch with ciphertext".into(),
                ));
            }
        }
        self.require_symmetric(&meta)?;
        self.authz
            .authorize_caller(caller, kms_act::DECRYPT, &meta.arn, &meta.tags)?;
        let enc_ctx = parse_enc_ctx(body.get("EncryptionContext"))?;
        let mat = self.load_symmetric_key(&meta, parsed.key_version)?;
        let plain = kms_decrypt(parsed, &mat, &enc_ctx)?;
        self.audit.record(AuditInput {
            tenant: &meta.tenant,
            actor: caller.principal.arn(),
            action: kms_act::DECRYPT,
            target: &meta.arn,
            outcome: "ok",
        })?;
        Ok(json!({
            "KeyId": meta.arn,
            "Plaintext": STANDARD.encode(plain.as_slice()),
            "EncryptionAlgorithm": "SYMMETRIC_DEFAULT",
        }))
    }

    fn generate_data_key(
        &self,
        body: &Value,
        caller: &VerifiedCaller,
        include_plaintext: bool,
    ) -> Result<Value> {
        let meta = self.resolve_key(caller.principal.namespace(), req_str(body, "KeyId")?)?;
        self.require_symmetric(&meta)?;
        let action = if include_plaintext {
            kms_act::GENERATE_DATA_KEY
        } else {
            kms_act::GENERATE_DATA_KEY_WITHOUT_PLAINTEXT
        };
        self.authz
            .authorize_caller(caller, action, &meta.arn, &meta.tags)?;
        let num_bytes = body
            .get("NumberOfBytes")
            .and_then(Value::as_u64)
            .unwrap_or(32);
        if num_bytes != 32 {
            return Err(Error::InvalidArgument(
                "only 32-byte AES_256 DEKs supported".into(),
            ));
        }
        let enc_ctx = parse_enc_ctx(body.get("EncryptionContext"))?;
        let dek_plain = csprng_bytes::<32>()?;
        let mat = self.load_symmetric_key(&meta, meta.active_version)?;
        let wrapped = kms_encrypt(
            &meta.key_id,
            meta.active_version,
            &mat,
            dek_plain.as_ref(),
            &enc_ctx,
        )?;
        self.audit.record(AuditInput {
            tenant: &meta.tenant,
            actor: caller.principal.arn(),
            action,
            target: &meta.arn,
            outcome: "ok",
        })?;
        let mut out = json!({
            "CiphertextBlob": STANDARD.encode(wrapped),
            "KeyId": meta.arn,
        });
        if include_plaintext {
            out["Plaintext"] = Value::String(STANDARD.encode(dek_plain.as_ref()));
        }
        Ok(out)
    }

    fn re_encrypt(&self, body: &Value, caller: &VerifiedCaller) -> Result<Value> {
        let blob = STANDARD
            .decode(req_str(body, "CiphertextBlob")?)
            .map_err(|_| Error::InvalidArgument("invalid CiphertextBlob base64".into()))?;
        let parsed = kms_decode_header(&blob)?;
        let tenant = caller.principal.namespace();
        let src_meta = self.resolve_key(tenant, &parsed.key_id)?;
        let dst_meta = self.resolve_key(tenant, req_str(body, "DestinationKeyId")?)?;
        self.require_symmetric(&src_meta)?;
        self.require_symmetric(&dst_meta)?;
        self.authz.authorize_caller(
            caller,
            kms_act::RE_ENCRYPT_FROM,
            &src_meta.arn,
            &src_meta.tags,
        )?;
        self.authz.authorize_caller(
            caller,
            kms_act::RE_ENCRYPT_TO,
            &dst_meta.arn,
            &dst_meta.tags,
        )?;
        let src_ctx = parse_enc_ctx(body.get("SourceEncryptionContext"))?;
        let dst_ctx = parse_enc_ctx(body.get("DestinationEncryptionContext"))?;
        let src_mat = self.load_symmetric_key(&src_meta, parsed.key_version)?;
        let plain = kms_decrypt(parsed, &src_mat, &src_ctx)?;
        let dst_mat = self.load_symmetric_key(&dst_meta, dst_meta.active_version)?;
        let new_blob = kms_encrypt(
            &dst_meta.key_id,
            dst_meta.active_version,
            &dst_mat,
            plain.as_slice(),
            &dst_ctx,
        )?;
        self.audit.record(AuditInput {
            tenant,
            actor: caller.principal.arn(),
            action: kms_act::RE_ENCRYPT_TO,
            target: &dst_meta.arn,
            outcome: "ok",
        })?;
        Ok(json!({
            "CiphertextBlob": STANDARD.encode(new_blob),
            "SourceKeyId": src_meta.arn,
            "KeyId": dst_meta.arn,
            "SourceEncryptionAlgorithm": "SYMMETRIC_DEFAULT",
            "DestinationEncryptionAlgorithm": "SYMMETRIC_DEFAULT",
        }))
    }

    fn sign(&self, body: &Value, caller: &VerifiedCaller) -> Result<Value> {
        let meta = self.resolve_key(caller.principal.namespace(), req_str(body, "KeyId")?)?;
        if !meta.enabled {
            return Err(Error::Conflict("KMS key disabled".into()));
        }
        self.authz
            .authorize_caller(caller, kms_act::SIGN, &meta.arn, &meta.tags)?;
        let message = STANDARD
            .decode(req_str(body, "Message")?)
            .map_err(|_| Error::InvalidArgument("invalid Message base64".into()))?;
        let msg_type = body
            .get("MessageType")
            .and_then(Value::as_str)
            .unwrap_or("RAW");
        let alg = req_str(body, "SigningAlgorithm")?;
        let priv_bytes = self.load_key_material(&meta, meta.active_version)?;
        let sig = sign_with_key(
            &meta.key_spec,
            priv_bytes.as_slice(),
            &message,
            msg_type,
            alg,
        )?;
        self.audit.record(AuditInput {
            tenant: &meta.tenant,
            actor: caller.principal.arn(),
            action: kms_act::SIGN,
            target: &meta.arn,
            outcome: "ok",
        })?;
        Ok(json!({
            "KeyId": meta.arn,
            "Signature": STANDARD.encode(sig),
            "SigningAlgorithm": alg,
        }))
    }

    pub(crate) fn require_symmetric(&self, meta: &KmsKeyMeta) -> Result<()> {
        if !meta.enabled || meta.key_spec != "SYMMETRIC_DEFAULT" {
            return Err(Error::InvalidArgument(
                "operation requires enabled SYMMETRIC_DEFAULT key".into(),
            ));
        }
        Ok(())
    }

    pub(crate) fn store_key_version(
        &self,
        tenant: &str,
        key_id: &str,
        version: u32,
        material: &[u8],
        now: u64,
    ) -> Result<()> {
        let dek = self.keys.tenant_dek(tenant)?;
        let aad = format!("{tenant}\0kms:{key_id}\0{version}");
        let sealed = seal_aead(&dek, aad.as_bytes(), material, 1)?;
        let rec = KmsKeyVersion {
            version,
            material_sealed_b64: STANDARD.encode(&sealed),
            created_at_ms: now,
        };
        self.store.put_json(
            self.store.ids.vault_secrets,
            &key_pk(tenant, key_id),
            &format!("{SK_VER_PREFIX}{version:08}"),
            &rec,
            |_| {},
        )
    }

    fn load_key_material(&self, meta: &KmsKeyMeta, version: u32) -> Result<Zeroizing<Vec<u8>>> {
        let rec: KmsKeyVersion = self
            .store
            .get_json(
                self.store.ids.vault_secrets,
                &key_pk(&meta.tenant, &meta.key_id),
                &format!("{SK_VER_PREFIX}{version:08}"),
            )?
            .ok_or(Error::NotFound)?;
        let dek = self.keys.tenant_dek(&meta.tenant)?;
        let aad = format!("{}\0kms:{}\0{version}", meta.tenant, meta.key_id);
        let env = STANDARD
            .decode(&rec.material_sealed_b64)
            .map_err(|_| Error::corruption("corrupt KMS material base64"))?;
        open_aead(&dek, aad.as_bytes(), &env)
    }

    fn load_symmetric_key(&self, meta: &KmsKeyMeta, version: u32) -> Result<Zeroizing<[u8; 32]>> {
        let raw = self.load_key_material(meta, version)?;
        let arr: [u8; 32] = raw
            .as_slice()
            .try_into()
            .map_err(|_| Error::corruption("corrupt symmetric key length"))?;
        Ok(Zeroizing::new(arr))
    }

    pub(crate) fn resolve_key(&self, tenant: &str, key_id_or_alias: &str) -> Result<KmsKeyMeta> {
        // A key ARN takes precedence even if the input also contains an alias marker.
        if let Some(key_id) = key_id_or_alias.split(":key/").nth(1) {
            return self.load_key_meta(tenant, key_id);
        }

        let arn_alias = key_id_or_alias
            .split(":alias/")
            .nth(1)
            .map(|name| format!("alias/{name}"));
        let candidate = arn_alias.as_deref().unwrap_or(key_id_or_alias);
        if !candidate.starts_with("alias/") {
            return self.load_key_meta(tenant, candidate);
        }

        let rec: KmsAliasRecord = self
            .store
            .get_json(
                self.store.ids.vault_secrets,
                &alias_pk(tenant, candidate),
                SK_META,
            )?
            .ok_or(Error::NotFound)?;
        self.load_key_meta(tenant, &rec.target_key_id)
    }

    fn load_key_meta(&self, tenant: &str, key_id: &str) -> Result<KmsKeyMeta> {
        self.store
            .get_json(
                self.store.ids.vault_secrets,
                &key_pk(tenant, key_id),
                SK_META,
            )?
            .ok_or(Error::NotFound)
    }

    pub(crate) fn save_key_meta(&self, meta: &KmsKeyMeta) -> Result<()> {
        let gsi_pk = format!("KMS#KEY#{}", meta.tenant);
        let gsi_sk = meta.key_id.clone();
        self.store.put_json(
            self.store.ids.vault_secrets,
            &key_pk(&meta.tenant, &meta.key_id),
            SK_META,
            meta,
            |item| {
                item.insert("gsi_tenant_group_pk".to_owned(), AttributeValue::S(gsi_pk));
                item.insert("gsi_tenant_group_sk".to_owned(), AttributeValue::S(gsi_sk));
            },
        )
    }
}

fn key_pk(tenant: &str, key_id: &str) -> String {
    format!("KMS#KEY#{tenant}#{key_id}")
}

pub(crate) fn alias_pk(tenant: &str, alias_name: &str) -> String {
    format!("{PK_ALIAS_PREFIX}{tenant}#{alias_name}")
}

pub(crate) fn parse_kms_tags(val: Option<&Value>) -> Result<BTreeMap<String, String>> {
    let mut out = BTreeMap::new();
    let Some(arr) = val.and_then(Value::as_array) else {
        return Ok(out);
    };
    for item in arr {
        let k = req_str(item, "TagKey")?;
        let v = item.get("TagValue").and_then(Value::as_str).unwrap_or("");
        out.insert(k.to_owned(), v.to_owned());
    }
    Ok(out)
}

fn parse_enc_ctx(val: Option<&Value>) -> Result<BTreeMap<String, String>> {
    let mut out = BTreeMap::new();
    let Some(obj) = val.and_then(Value::as_object) else {
        return Ok(out);
    };
    for (k, v) in obj {
        let s = v.as_str().ok_or_else(|| {
            Error::InvalidArgument("EncryptionContext values must be strings".into())
        })?;
        out.insert(k.clone(), s.to_owned());
    }
    Ok(out)
}

pub(crate) fn key_meta_json(meta: &KmsKeyMeta) -> Value {
    json!({
        "KeyId": meta.key_id,
        "Arn": meta.arn,
        "KeySpec": meta.key_spec,
        "KeyUsage": meta.key_usage,
        "KeyState": if meta.enabled { "Enabled" } else { "Disabled" },
        "Enabled": meta.enabled,
        "Description": meta.description,
        "CreationDate": (meta.created_at_ms as f64) / 1000.0,
    })
}

fn format_uuid_like(b: &[u8; 16]) -> String {
    let h = model::hex::encode(b);
    format!(
        "{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{crypto::StaticAutoUnseal, tests::open_test_vault};

    #[tokio::test]
    async fn resolve_key_shares_alias_lookup_and_preserves_key_precedence() -> Result<()> {
        let vault = open_test_vault(Arc::new(StaticAutoUnseal::from_bytes([0x22; 32]))).await?;
        let kms = &vault.svc.kms;
        let tenant = "acme";
        let alias = KmsAliasRecord {
            tenant: tenant.into(),
            alias_name: "alias/team/data".into(),
            alias_arn: "arn:gamja:kms:us-east-1:123456789012:alias/team/data".into(),
            target_key_id: "key-1".into(),
            created_at_ms: 1,
        };
        let spellings = [alias.alias_name.as_str(), alias.alias_arn.as_str()];
        for name in spellings {
            assert!(matches!(
                kms.resolve_key(tenant, name),
                Err(Error::NotFound)
            ));
        }

        kms.store.put_json(
            kms.store.ids.vault_secrets,
            &alias_pk(tenant, &alias.alias_name),
            SK_META,
            &alias,
            |_| {},
        )?;
        // The alias exists but its target does not.
        for name in spellings {
            assert!(matches!(
                kms.resolve_key(tenant, name),
                Err(Error::NotFound)
            ));
        }

        let key = KmsKeyMeta {
            tenant: tenant.into(),
            key_id: alias.target_key_id.clone(),
            arn: "arn:gamja:kms:us-east-1:123456789012:key/key-1".into(),
            key_spec: "SYMMETRIC_DEFAULT".into(),
            key_usage: "ENCRYPT_DECRYPT".into(),
            description: String::new(),
            enabled: true,
            rotation_enabled: false,
            active_version: 1,
            created_at_ms: 1,
            tags: BTreeMap::new(),
            public_key_spki_b64: None,
        };
        kms.save_key_meta(&key)?;
        for name in spellings {
            assert_eq!(kms.resolve_key(tenant, name)?.key_id, key.key_id);
            assert!(matches!(
                kms.resolve_key("other", name),
                Err(Error::NotFound)
            ));
        }
        for id in [
            key.key_id.as_str(),
            key.arn.as_str(),
            "arn:gamja:kms:us-east-1:123456789012:alias/missing:key/key-1",
        ] {
            assert_eq!(kms.resolve_key(tenant, id)?.key_id, key.key_id);
        }
        Ok(())
    }
}
