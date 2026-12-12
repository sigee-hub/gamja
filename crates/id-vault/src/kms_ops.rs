//! Secondary AWS KMS operations: asymmetric verify/public-key, rotation, and resource tags.

use crate::{
    audit::AuditInput,
    authz_bridge::VerifiedCaller,
    crypto::csprng_bytes,
    json_fields::req_str,
    kms::{KmsService, PK_ALIAS_PREFIX, SK_META, alias_pk, key_meta_json, parse_kms_tags},
    kms_crypto::verify_with_key,
    tables::{ListRequest, decode_payload},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use contracts::{authz::MAX_PRINCIPAL_TAGS, iam_actions::kms as kms_act, table::AttributeValue};
use model::{Error, Result, time::now_ms};
use serde_json::{Value, json};
use std::collections::BTreeMap;

const KMS_PAGE: (&str, &str, usize) = ("Limit", "Marker", 1000);
fn inventory(field: &str, rows: Vec<Value>, next: Option<String>) -> Value {
    let mut response = json!({"Truncated": next.is_some()});
    response[field] = Value::Array(rows);
    if let Some(marker) = next {
        response["NextMarker"] = Value::String(marker);
    }
    response
}
impl KmsService {
    pub(crate) fn delete_alias(&self, body: &Value, caller: &VerifiedCaller) -> Result<Value> {
        let tenant = caller.principal.namespace();
        let alias_name = req_str(body, "AliasName")?;
        let alias_arn = format!(
            "arn:gamja:kms:{}:{}:{alias_name}",
            self.region, caller.account_id
        );
        self.authz
            .authorize_caller(caller, kms_act::DELETE_ALIAS, &alias_arn, &BTreeMap::new())?;
        self.store.delete_item(
            self.store.ids.vault_secrets,
            &alias_pk(tenant, alias_name),
            SK_META,
        )?;
        self.audit.record(AuditInput {
            tenant,
            actor: caller.principal.arn(),
            action: kms_act::DELETE_ALIAS,
            target: alias_name,
            outcome: "ok",
        })?;
        Ok(json!({}))
    }

    pub(crate) fn list_aliases(&self, body: &Value, caller: &VerifiedCaller) -> Result<Value> {
        let tenant = caller.principal.namespace();
        self.authz
            .authorize_caller(caller, kms_act::LIST_ALIASES, "*", &BTreeMap::new())?;
        let gsi_pk = format!("{PK_ALIAS_PREFIX}{tenant}");
        let page = ListRequest::new(
            &self.keys,
            tenant,
            kms_act::LIST_ALIASES,
            &gsi_pk,
            None,
            body,
            KMS_PAGE,
        )?;
        let target = body
            .get("KeyId")
            .map(|_| {
                self.resolve_key(tenant, req_str(body, "KeyId")?)
                    .map(|key| key.key_id)
            })
            .transpose()?;
        let (out, next) =
            self.store
                .list_page(self.store.tenant_group(&gsi_pk, None), page, |item| {
                    let rec: crate::kms::KmsAliasRecord = decode_payload(&item)?;
                    if rec.tenant == tenant
                        && target.as_ref().is_none_or(|id| id == &rec.target_key_id)
                    {
                        return Ok(Some(json!({
                            "AliasName": rec.alias_name,
                            "AliasArn": rec.alias_arn,
                            "TargetKeyId": rec.target_key_id,
                        })));
                    }

                    Ok(None)
                })?;
        self.audit.record(AuditInput {
            tenant,
            actor: caller.principal.arn(),
            action: kms_act::LIST_ALIASES,
            target: "*",
            outcome: "ok",
        })?;
        Ok(inventory("Aliases", out, next))
    }

    pub(crate) fn describe_key(&self, body: &Value, caller: &VerifiedCaller) -> Result<Value> {
        let meta = self.resolve_key(caller.principal.namespace(), req_str(body, "KeyId")?)?;
        self.authz
            .authorize_caller(caller, kms_act::DESCRIBE_KEY, &meta.arn, &meta.tags)?;
        self.audit.record(AuditInput {
            tenant: &meta.tenant,
            actor: caller.principal.arn(),
            action: kms_act::DESCRIBE_KEY,
            target: &meta.arn,
            outcome: "ok",
        })?;
        Ok(json!({ "KeyMetadata": key_meta_json(&meta) }))
    }

    pub(crate) fn list_keys(&self, body: &Value, caller: &VerifiedCaller) -> Result<Value> {
        let tenant = caller.principal.namespace();
        self.authz
            .authorize_caller(caller, kms_act::LIST_KEYS, "*", &BTreeMap::new())?;
        let gsi_pk = format!("KMS#KEY#{tenant}");
        let page = ListRequest::new(
            &self.keys,
            tenant,
            kms_act::LIST_KEYS,
            &gsi_pk,
            None,
            body,
            KMS_PAGE,
        )?;

        let (out, next) =
            self.store
                .list_page(self.store.tenant_group(&gsi_pk, None), page, |item| {
                    if item.get("sk") == Some(&AttributeValue::S(SK_META.to_owned())) {
                        let meta: crate::kms::KmsKeyMeta = decode_payload(&item)?;
                        if meta.tenant == tenant {
                            return Ok(Some(json!({ "KeyId": meta.key_id, "KeyArn": meta.arn })));
                        }
                    }

                    Ok(None)
                })?;
        self.audit.record(AuditInput {
            tenant,
            actor: caller.principal.arn(),
            action: kms_act::LIST_KEYS,
            target: "*",
            outcome: "ok",
        })?;
        Ok(inventory("Keys", out, next))
    }

    pub(crate) fn verify(&self, body: &Value, caller: &VerifiedCaller) -> Result<Value> {
        let meta = self.resolve_key(caller.principal.namespace(), req_str(body, "KeyId")?)?;
        self.authz
            .authorize_caller(caller, kms_act::VERIFY, &meta.arn, &meta.tags)?;
        let spki_b64 = meta
            .public_key_spki_b64
            .as_deref()
            .ok_or_else(|| Error::InvalidArgument("key has no public key".into()))?;
        let spki = STANDARD
            .decode(spki_b64)
            .map_err(|_| Error::corruption("corrupt SPKI base64"))?;
        let msg = STANDARD
            .decode(req_str(body, "Message")?)
            .map_err(|_| Error::InvalidArgument("invalid Message base64".into()))?;
        let sig = STANDARD
            .decode(req_str(body, "Signature")?)
            .map_err(|_| Error::InvalidArgument("invalid Signature base64".into()))?;
        let alg = req_str(body, "SigningAlgorithm")?;
        let valid = verify_with_key(&meta.key_spec, &spki, &msg, &sig, alg)?;
        self.audit.record(AuditInput {
            tenant: &meta.tenant,
            actor: caller.principal.arn(),
            action: kms_act::VERIFY,
            target: &meta.arn,
            outcome: "ok",
        })?;
        Ok(json!({
            "KeyId": meta.arn,
            "SignatureValid": valid,
            "SigningAlgorithm": alg,
        }))
    }

    pub(crate) fn get_public_key(&self, body: &Value, caller: &VerifiedCaller) -> Result<Value> {
        let meta = self.resolve_key(caller.principal.namespace(), req_str(body, "KeyId")?)?;
        self.authz
            .authorize_caller(caller, kms_act::GET_PUBLIC_KEY, &meta.arn, &meta.tags)?;
        let spki_b64 = meta
            .public_key_spki_b64
            .as_deref()
            .ok_or_else(|| Error::InvalidArgument("key has no public key".into()))?;
        self.audit.record(AuditInput {
            tenant: &meta.tenant,
            actor: caller.principal.arn(),
            action: kms_act::GET_PUBLIC_KEY,
            target: &meta.arn,
            outcome: "ok",
        })?;
        Ok(json!({
            "KeyId": meta.arn,
            "PublicKey": spki_b64,
            "KeySpec": meta.key_spec,
            "KeyUsage": meta.key_usage,
        }))
    }

    pub(crate) fn enable_key_rotation(
        &self,
        body: &Value,
        caller: &VerifiedCaller,
    ) -> Result<Value> {
        let mut meta = self.resolve_key(caller.principal.namespace(), req_str(body, "KeyId")?)?;
        self.require_symmetric(&meta)?;
        self.authz
            .authorize_caller(caller, kms_act::ENABLE_KEY_ROTATION, &meta.arn, &meta.tags)?;
        let next_ver = meta.active_version.saturating_add(1);
        let new_mat = csprng_bytes::<32>()?;
        self.store_key_version(
            &meta.tenant,
            &meta.key_id,
            next_ver,
            new_mat.as_ref(),
            now_ms(),
        )?;
        meta.active_version = next_ver;
        meta.rotation_enabled = true;
        self.save_key_meta(&meta)?;
        self.audit.record(AuditInput {
            tenant: &meta.tenant,
            actor: caller.principal.arn(),
            action: kms_act::ENABLE_KEY_ROTATION,
            target: &meta.arn,
            outcome: "ok",
        })?;
        Ok(json!({}))
    }

    pub(crate) fn get_key_rotation_status(
        &self,
        body: &Value,
        caller: &VerifiedCaller,
    ) -> Result<Value> {
        let meta = self.resolve_key(caller.principal.namespace(), req_str(body, "KeyId")?)?;
        self.authz.authorize_caller(
            caller,
            kms_act::GET_KEY_ROTATION_STATUS,
            &meta.arn,
            &meta.tags,
        )?;
        self.audit.record(AuditInput {
            tenant: &meta.tenant,
            actor: caller.principal.arn(),
            action: kms_act::GET_KEY_ROTATION_STATUS,
            target: &meta.arn,
            outcome: "ok",
        })?;
        Ok(json!({
            "KeyId": meta.arn,
            "KeyRotationEnabled": meta.rotation_enabled,
        }))
    }

    pub(crate) fn tag_resource(&self, body: &Value, caller: &VerifiedCaller) -> Result<Value> {
        let mut meta = self.resolve_key(caller.principal.namespace(), req_str(body, "KeyId")?)?;
        let tags = parse_kms_tags(body.get("Tags"))?;
        self.authz
            .authorize_caller(caller, kms_act::TAG_RESOURCE, &meta.arn, &tags)?;
        for (k, v) in tags {
            meta.tags.insert(k, v);
        }
        if meta.tags.len() > MAX_PRINCIPAL_TAGS {
            return Err(Error::InvalidArgument("too many KMS tags".into()));
        }
        self.save_key_meta(&meta)?;
        self.audit.record(AuditInput {
            tenant: &meta.tenant,
            actor: caller.principal.arn(),
            action: kms_act::TAG_RESOURCE,
            target: &meta.arn,
            outcome: "ok",
        })?;
        Ok(json!({}))
    }

    pub(crate) fn untag_resource(&self, body: &Value, caller: &VerifiedCaller) -> Result<Value> {
        let mut meta = self.resolve_key(caller.principal.namespace(), req_str(body, "KeyId")?)?;
        self.authz
            .authorize_caller(caller, kms_act::UNTAG_RESOURCE, &meta.arn, &meta.tags)?;
        if let Some(arr) = body.get("TagKeys").and_then(Value::as_array) {
            for k in arr.iter().filter_map(Value::as_str) {
                meta.tags.remove(k);
            }
        }
        self.save_key_meta(&meta)?;
        self.audit.record(AuditInput {
            tenant: &meta.tenant,
            actor: caller.principal.arn(),
            action: kms_act::UNTAG_RESOURCE,
            target: &meta.arn,
            outcome: "ok",
        })?;
        Ok(json!({}))
    }
}
