//! Directory, OIDC 1.0 / OAuth 2.1, JIT group, PrincipalTag, and EmailDomainPolicy DTOs.

use crate::idp::domain::canonicalize_domain_pattern;
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Validate an AWS/Gamja PrincipalTag key (`^[a-z0-9][a-z0-9_-]{0,62}$`).
pub fn validate_principal_tag_key(key: &str) -> Result<()> {
    let bytes = key.as_bytes();
    if bytes.is_empty()
        || bytes.len() > 63
        || !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        || !bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'))
    {
        return Err(Error::InvalidArgument(
            "principal tag key must match ^[a-z0-9][a-z0-9_-]{0,62}$".into(),
        ));
    }
    Ok(())
}

pub fn validate_principal_tags(tags: &BTreeMap<String, String>) -> Result<()> {
    if tags.len() > contracts::authz::MAX_PRINCIPAL_TAGS {
        return Err(Error::InvalidArgument("principal tags exceed limit".into()));
    }
    for (k, v) in tags {
        validate_principal_tag_key(k)?;
        if v.len() > 256 || v.chars().any(char::is_control) {
            return Err(Error::InvalidArgument("invalid principal tag value".into()));
        }
    }
    Ok(())
}

/// Email domain allowlist policy; empty `allowed_email_domains` allows all valid domains (`*`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmailDomainPolicy {
    #[serde(default)]
    pub allowed_email_domains: Vec<String>,
}

impl EmailDomainPolicy {
    pub fn canonicalize_and_validate(&mut self) -> Result<()> {
        // Keep first-seen order while bounding membership checks to O(log n).
        let mut seen = BTreeSet::new();
        let mut out = Vec::new();
        for pat in &self.allowed_email_domains {
            let canon = canonicalize_domain_pattern(pat)?;
            if seen.insert(canon.clone()) {
                out.push(canon);
            }
        }
        self.allowed_email_domains = out;
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TenantRecord {
    pub tenant: String,
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default)]
    pub email_policy: EmailDomainPolicy,
    pub created_at_ms: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UserStatus {
    Active,
    Suspended,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasskeyCredential {
    pub credential_id_b64: String,
    pub alg: String,
    pub pubkey_b64: String,
    pub sign_count: u32,
    pub rp_id: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserRecord {
    pub tenant: String,
    pub user_id: String,
    #[serde(default)]
    pub email: String,
    #[serde(default)]
    pub email_verified: bool,
    #[serde(default)]
    pub email_verified_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_email: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub totp_sealed_b64: Option<String>,
    #[serde(default)]
    pub passkeys: Vec<PasskeyCredential>,
    #[serde(default)]
    pub principal_tags: BTreeMap<String, String>,
    #[serde(default)]
    pub transitive_tag_keys: Vec<String>,
    pub status: UserStatus,
    #[serde(default)]
    pub created_at_ms: u64,
    #[serde(default)]
    pub updated_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scim_groups: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scim_roles: Vec<String>,
    #[serde(default)]
    pub revocation_gen: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupRecord {
    pub tenant: String,
    pub group_name: String,
    #[serde(default)]
    pub principal_tags: BTreeMap<String, String>,
    #[serde(default)]
    pub created_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_id: Option<String>,
    #[serde(default)]
    pub updated_at_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupMembership {
    pub tenant: String,
    pub user_id: String,
    pub group_name: String,
    /// Optional UNIX seconds expiry for time-bound JIT group memberships (reaped via `TtlSpec`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_sec: Option<u64>,
    pub granted_at_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OAuthClientRecord {
    pub tenant: String,
    pub client_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_secret_hash: Option<String>,
    pub confidential: bool,
    pub redirect_uris: Vec<String>,
    pub allowed_scopes: Vec<String>,
    #[serde(default)]
    pub principal_tags: BTreeMap<String, String>,
    #[serde(default)]
    pub transitive_tag_keys: Vec<String>,
    #[serde(default)]
    pub revocation_webhook_url: Option<String>,
    pub enabled: bool,
    pub created_at_ms: u64,
}

impl OAuthClientRecord {
    pub(super) const INTERACTIVE_DEFAULT: &str = "openid profile email";

    /// Explicit requests are all-or-nothing. Only omitted defaults can be
    /// trimmed to the current registration and the subject's delegation.
    pub(super) fn resolve_scope(
        &self,
        requested: Option<&str>,
        default: &str,
        delegation: Option<&str>,
        source: Option<&Self>,
    ) -> Result<String> {
        let mut allowed: BTreeSet<_> = self.allowed_scopes.iter().map(String::as_str).collect();
        if let Some(granted) = delegation {
            let granted: BTreeSet<_> = granted.split_ascii_whitespace().collect();
            allowed.retain(|token| granted.contains(token));
        }
        if let Some(source) = source {
            let source: BTreeSet<_> = source.allowed_scopes.iter().map(String::as_str).collect();
            allowed.retain(|token| source.contains(token));
        }
        let mut seen = BTreeSet::new();
        let mut scopes = Vec::new();
        for token in requested.unwrap_or(default).split_ascii_whitespace() {
            if !allowed.contains(token)
                || !token
                    .bytes()
                    .all(|b| matches!(b, 0x21 | 0x23..=0x5b | 0x5d..=0x7e))
            {
                if requested.is_some() {
                    return Err(Error::InvalidArgument("invalid_scope".into()));
                }
            } else if seen.insert(token) {
                scopes.push(token);
            }
        }
        Ok(scopes.join(" "))
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TokenResponse {
    pub access_token: String,
    pub token_type: String,
    pub expires_in: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub issued_token_type: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DeviceAuthReply {
    pub device_code: String,
    pub user_code: String,
    pub verification_uri: String,
    pub verification_uri_complete: String,
    pub expires_in: u64,
    pub interval: u64,
}

#[derive(Clone, Debug, Deserialize)]
pub struct SimulateTokenReq {
    pub tenant: String,
    pub user_id: String,
    #[serde(default)]
    pub client_id: Option<String>,
    #[serde(default)]
    pub scopes: Vec<String>,
    #[serde(default)]
    pub session_tags: BTreeMap<String, String>,
    #[serde(default)]
    pub role_arn: Option<String>,
    #[serde(default)]
    pub action: Option<String>,
    #[serde(default)]
    pub resource: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct SimulateTokenResp {
    pub claims: serde_json::Value,
    pub groups: Vec<String>,
    pub email_allowed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub role_trust_allowed: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub action_allowed: Option<bool>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_policy_stays_empty() {
        let mut policy = EmailDomainPolicy::default();
        policy.canonicalize_and_validate().unwrap();
        assert!(policy.allowed_email_domains.is_empty());
    }

    #[test]
    fn canonical_patterns_keep_first_seen_order() {
        let mut policy = EmailDomainPolicy {
            allowed_email_domains: [
                " Z.example ",
                "*.A.example",
                "z.EXAMPLE",
                "a.example",
                "*.a.EXAMPLE ",
            ]
            .map(String::from)
            .into(),
        };
        policy.canonicalize_and_validate().unwrap();
        assert_eq!(
            policy.allowed_email_domains,
            ["z.example", "*.a.example", "a.example"]
        );
    }

    #[test]
    fn late_invalid_pattern_leaves_policy_unchanged() {
        let mut policy = EmailDomainPolicy {
            allowed_email_domains: ["A.example", "a.example", "*.bad..example"]
                .map(String::from)
                .into(),
        };
        let original = policy.clone();
        assert!(matches!(
            policy.canonicalize_and_validate(),
            Err(Error::InvalidArgument(_))
        ));
        assert_eq!(policy, original);
    }

    #[test]
    fn common_prefix_domains_preserve_order_at_scale() {
        for count in [1000, 2000] {
            for mixed in [false, true] {
                let unique = if mixed { count / 2 } else { count };
                let expected: Vec<_> = (0..unique)
                    .rev()
                    .map(|i| format!("common-prefix-{i:04}.example"))
                    .collect();
                let mut policy = EmailDomainPolicy {
                    allowed_email_domains: expected.clone(),
                };
                if mixed {
                    policy
                        .allowed_email_domains
                        .extend(expected.iter().map(|s| s.to_ascii_uppercase()));
                }
                let start = std::time::Instant::now();
                policy.canonicalize_and_validate().unwrap();
                eprintln!(
                    "patterns={count} mixed={mixed} elapsed={:?}",
                    start.elapsed()
                );
                assert_eq!(policy.allowed_email_domains, expected);
            }
        }
    }
}
