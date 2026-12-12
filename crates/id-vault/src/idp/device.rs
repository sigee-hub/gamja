//! RFC 8628 Device Authorization Grant helpers backed by `_gamja.idp.tokens`.

use crate::{
    idp::{directory::DirectoryService, types::DeviceAuthReply},
    tables::{VaultStore, set_ttl},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use contracts::table::{AttributeValue, ConditionExpr};
use model::{Error, Result, time::now_secs};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

const PK_DEVICE_PREFIX: &str = "OIDC#DEVICE#";
const SK_META: &str = "META";
const STATE_PENDING: &str = "pending";
const STATE_APPROVED: &str = "approved";
const STATE_DENIED: &str = "denied";

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct StoredDeviceCode {
    pub tenant: String,
    pub client_id: String,
    pub user_code: String,
    pub scope: String,
    pub authorized_user_id: Option<String>,
    pub denied: bool,
    pub expires_at_sec: u64,
}

pub(crate) fn start_device_authorization(
    store: &VaultStore,
    dir: &DirectoryService,
    issuer: &str,
    tenant: &str,
    client_id: &str,
    scope: Option<&str>,
) -> Result<DeviceAuthReply> {
    let client = dir
        .get_client(tenant, client_id)?
        .filter(|c| c.enabled)
        .ok_or(Error::Unauthorized)?;
    let mut raw = [0u8; 24];
    getrandom::fill(&mut raw).map_err(|_| Error::backend_message("CSPRNG failure"))?;
    let device_code = URL_SAFE_NO_PAD.encode(&raw[..20]);
    let user_code_num = u32::from_be_bytes([raw[20], raw[21], raw[22], raw[23]]) % 100_000_000;
    let user_code = format!(
        "{:04}-{:04}",
        user_code_num / 10_000,
        user_code_num % 10_000
    );
    let exp = now_secs().saturating_add(600);
    let rec = StoredDeviceCode {
        tenant: tenant.to_owned(),
        client_id: client_id.to_owned(),
        user_code: user_code.clone(),
        scope: client.resolve_scope(
            scope,
            super::OAuthClientRecord::INTERACTIVE_DEFAULT,
            None,
            None,
        )?,
        authorized_user_id: None,
        denied: false,
        expires_at_sec: exp,
    };
    let pk = format!("{PK_DEVICE_PREFIX}{device_code}");
    store.put_json_if_absent(store.ids.idp_tokens, &pk, SK_META, &rec, |item| {
        set_ttl(item, Some(exp));
        item.insert(
            "device_state".to_owned(),
            AttributeValue::S(STATE_PENDING.to_owned()),
        );
        item.insert(
            "client_id".to_owned(),
            AttributeValue::S(client_id.to_owned()),
        );
    })?;
    Ok(DeviceAuthReply {
        device_code,
        user_code: user_code.clone(),
        verification_uri: format!("{issuer}/device"),
        verification_uri_complete: format!("{issuer}/device?user_code={user_code}"),
        expires_in: 600,
        interval: 5,
    })
}

pub(crate) fn approve_device_code(
    store: &VaultStore,
    device_code: &str,
    tenant: &str,
    user_id: &str,
    approve: bool,
) -> Result<()> {
    let pk = format!("{PK_DEVICE_PREFIX}{device_code}");
    let mut rec: StoredDeviceCode = store
        .get_json(store.ids.idp_tokens, &pk, SK_META)?
        .ok_or(Error::NotFound)?;
    if rec.expires_at_sec <= now_secs()
        || rec.tenant != tenant
        || rec.denied
        || rec.authorized_user_id.is_some()
    {
        return Err(Error::Unauthorized);
    }
    let next_state = if approve {
        rec.authorized_user_id = Some(user_id.to_owned());
        STATE_APPROVED
    } else {
        rec.denied = true;
        STATE_DENIED
    };
    let exp = Some(rec.expires_at_sec);
    let cid = rec.client_id.clone();
    let mut expr_attr_values = BTreeMap::new();
    expr_attr_values.insert(
        ":pending".to_owned(),
        AttributeValue::S(STATE_PENDING.to_owned()),
    );
    let cond = ConditionExpr {
        expression: "attribute_exists(pk) AND device_state = :pending".to_owned(),
        expr_attr_names: BTreeMap::new(),
        expr_attr_values,
    };
    store
        .put_json_if(store.ids.idp_tokens, &pk, SK_META, &rec, cond, |item| {
            set_ttl(item, exp);
            item.insert(
                "device_state".to_owned(),
                AttributeValue::S(next_state.to_owned()),
            );
            item.insert("client_id".to_owned(), AttributeValue::S(cid));
        })
        .map_err(|e| match e {
            Error::Conflict(_) => Error::Unauthorized,
            other => other,
        })
}

pub(crate) fn consume_device_code(
    store: &VaultStore,
    device_code: &str,
    client_id: &str,
) -> Result<(String, String, String)> {
    let pk = format!("{PK_DEVICE_PREFIX}{device_code}");
    let mut expr_attr_values = BTreeMap::new();
    expr_attr_values.insert(
        ":approved".to_owned(),
        AttributeValue::S(STATE_APPROVED.to_owned()),
    );
    expr_attr_values.insert(":cid".to_owned(), AttributeValue::S(client_id.to_owned()));
    let cond = ConditionExpr {
        expression: "attribute_exists(pk) AND device_state = :approved AND client_id = :cid"
            .to_owned(),
        expr_attr_names: BTreeMap::new(),
        expr_attr_values,
    };
    match store.delete_item_if_returning_old::<StoredDeviceCode>(
        store.ids.idp_tokens,
        &pk,
        SK_META,
        cond,
    ) {
        Ok(Some(rec)) => {
            if rec.expires_at_sec <= now_secs() || rec.client_id != client_id || rec.denied {
                return Err(Error::Unauthorized);
            }
            let user_id = rec.authorized_user_id.ok_or(Error::Unauthorized)?;
            Ok((rec.tenant, user_id, rec.scope))
        }
        Ok(None) => Err(Error::Unauthorized),
        Err(Error::Conflict(_)) => {
            if let Some(rec) =
                store.get_json::<StoredDeviceCode>(store.ids.idp_tokens, &pk, SK_META)?
                && rec.expires_at_sec > now_secs()
                && rec.client_id == client_id
                && !rec.denied
                && rec.authorized_user_id.is_none()
            {
                return Err(Error::Conflict("authorization_pending".into()));
            }
            Err(Error::Unauthorized)
        }
        Err(other) => Err(other),
    }
}
