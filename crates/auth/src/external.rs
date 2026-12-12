//! Live reloadable external authentication state (OIDC / SAML 2.0 / SCIM 2.0) on `Authority`.

use crate::{
    Authority,
    oidc::{OidcConfig, algorithm_name},
    saml::{SamlConfig, SamlCore, xml},
    scim::ScimConfig,
};
use base64::{Engine, engine::general_purpose::STANDARD};
use contracts::{authz::MAX_PRINCIPAL_TAGS, events::mask_secret, ops::OidcDiscoveryTestResp};
use model::{Error, Result};
use serde::Serialize;
use std::sync::Arc;

/// Maximum number of arbitrary JWT claims captured into `Principal.claims` (`${gamja:claim/<name>}`).
pub const MAX_CLAIM_CAPTURE: usize = 16;

/// Snapshot of live external authentication providers held by [`Authority`].
#[derive(Clone, Default)]
pub struct ExternalAuthState {
    pub oidc: Option<OidcConfig>,
    pub saml: Option<SamlConfig>,
    pub scim: ScimConfig,
}

/// Exhaustively projected, secret-redacted view of [`OidcConfig`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct RedactedOidcSnapshot {
    pub issuer: String,
    pub client_id: String,
    pub client_secret_masked: Option<String>,
    pub client_secret_post: bool,
    pub scopes: Vec<String>,
    pub allowed_algorithms: Vec<String>,
    pub approved_endpoint_origins: Vec<String>,
    pub cache_ttl_secs: u64,
    pub refresh_cooldown_secs: u64,
}

/// Exhaustively projected, secret-redacted view of [`SamlConfig`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct RedactedSamlSnapshot {
    pub core: SamlCore,
    pub idp_certificate_configured: bool,
    pub clock_skew_secs: u64,
}

/// Exhaustively projected, secret-redacted view of [`ScimConfig`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct RedactedScimSnapshot {
    pub enabled: bool,
    pub static_bearer_token_masked: Option<String>,
    pub max_users: u64,
    pub max_groups: u64,
    pub max_tokens: u64,
}

/// Exhaustively projected, secret-redacted snapshot of [`ExternalAuthState`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct RedactedSnapshot {
    pub oidc: Option<RedactedOidcSnapshot>,
    pub saml: Option<RedactedSamlSnapshot>,
    pub scim: RedactedScimSnapshot,
}

fn redact_oidc(cfg: &OidcConfig) -> RedactedOidcSnapshot {
    let OidcConfig {
        issuer,
        client_id,
        client_secret,
        client_secret_post,
        scopes,
        allowed_algorithms,
        approved_endpoint_origins,
        cache_ttl,
        refresh_cooldown,
    } = cfg;
    RedactedOidcSnapshot {
        issuer: issuer.clone(),
        client_id: client_id.clone(),
        client_secret_masked: client_secret.as_deref().map(|s| mask_secret(s)),
        client_secret_post: *client_secret_post,
        scopes: scopes.clone(),
        allowed_algorithms: allowed_algorithms
            .iter()
            .filter_map(|alg| algorithm_name(*alg).map(str::to_owned))
            .collect(),
        approved_endpoint_origins: approved_endpoint_origins.clone(),
        cache_ttl_secs: cache_ttl.as_secs(),
        refresh_cooldown_secs: refresh_cooldown.as_secs(),
    }
}

fn redact_saml(cfg: &SamlConfig) -> RedactedSamlSnapshot {
    let SamlConfig {
        core,
        idp_certificate_pem,
        clock_skew_secs,
    } = cfg;
    let SamlCore {
        entity_id,
        sso_url,
        sp_entity_id,
        groups_attribute,
        roles_attribute,
        email_attribute,
        name_attribute,
        label,
    } = core;
    RedactedSamlSnapshot {
        core: SamlCore {
            entity_id: entity_id.clone(),
            sso_url: sso_url.clone(),
            sp_entity_id: sp_entity_id.clone(),
            groups_attribute: groups_attribute.clone(),
            roles_attribute: roles_attribute.clone(),
            email_attribute: email_attribute.clone(),
            name_attribute: name_attribute.clone(),
            label: label.clone(),
        },
        idp_certificate_configured: !idp_certificate_pem.trim().is_empty(),
        clock_skew_secs: *clock_skew_secs,
    }
}

fn redact_scim(cfg: &ScimConfig) -> RedactedScimSnapshot {
    let ScimConfig {
        enabled,
        static_bearer_token,
        max_users,
        max_groups,
        max_tokens,
    } = cfg;
    RedactedScimSnapshot {
        enabled: *enabled,
        static_bearer_token_masked: static_bearer_token.as_deref().map(|s| mask_secret(s)),
        max_users: *max_users,
        max_groups: *max_groups,
        max_tokens: *max_tokens,
    }
}

impl ExternalAuthState {
    /// Produce an exhaustive secret-redacted projection without exposing raw secret fields.
    pub fn redacted_snapshot(&self) -> RedactedSnapshot {
        let Self { oidc, saml, scim } = self;
        RedactedSnapshot {
            oidc: oidc.as_ref().map(redact_oidc),
            saml: saml.as_ref().map(redact_saml),
            scim: redact_scim(scim),
        }
    }
    /// Validate borrowed OIDC, SAML, and SCIM provider configurations once without cloning.
    pub(crate) fn validate_providers(
        oidc: Option<&OidcConfig>,
        saml: Option<&SamlConfig>,
        scim: &ScimConfig,
        allow_insecure_loopback: bool,
    ) -> Result<()> {
        if let Some(oidc) = oidc {
            oidc.validate(allow_insecure_loopback)?;
        }
        if let Some(saml) = saml {
            saml.validate(allow_insecure_loopback)?;
        }
        scim.validate()?;
        Ok(())
    }

    pub fn validate(&self, allow_insecure_loopback: bool) -> Result<()> {
        Self::validate_providers(
            self.oidc.as_ref(),
            self.saml.as_ref(),
            &self.scim,
            allow_insecure_loopback,
        )
    }

    pub fn validate_claim_mappings(
        claim_to_tag: &std::collections::BTreeMap<String, String>,
        claim_capture: &[String],
    ) -> Result<()> {
        if claim_capture.len() > MAX_CLAIM_CAPTURE
            || claim_capture
                .iter()
                .any(|c| c.trim().is_empty() || c.len() > 128 || c.chars().any(char::is_control))
        {
            return Err(Error::InvalidArgument(
                "external_auth.claim_capture exceeds 16 entries or contains invalid key".into(),
            ));
        }
        if claim_to_tag.len() > MAX_PRINCIPAL_TAGS
            || claim_to_tag.iter().any(|(k, v)| {
                k.trim().is_empty()
                    || k.len() > 128
                    || k.chars().any(char::is_control)
                    || v.trim().is_empty()
                    || v.len() > 128
                    || v.chars().any(char::is_control)
            })
        {
            return Err(Error::InvalidArgument(
                "external_auth.claim_to_tag contains invalid mapping".into(),
            ));
        }
        Ok(())
    }
}

impl Authority {
    /// Borrow the active external auth configuration without incrementing its `Arc` refcount.
    pub fn with_external_auth<R>(&self, f: impl FnOnce(&ExternalAuthState) -> R) -> R {
        let guard = self.external_auth.load();
        f(guard.as_ref())
    }

    /// Return a wait-free clone of the current external auth configuration.
    pub fn active_external_auth(&self) -> Arc<ExternalAuthState> {
        self.external_auth.load_full()
    }

    /// Return an exhaustive secret-redacted snapshot of the active external auth configuration.
    pub fn redacted_snapshot(&self) -> RedactedSnapshot {
        self.with_external_auth(ExternalAuthState::redacted_snapshot)
    }

    /// Validate and atomically swap live OIDC/SAML/SCIM configuration without restarting.
    pub async fn reload_external_auth(&self, next: ExternalAuthState) -> Result<()> {
        next.validate(self.config.network.allow_insecure_loopback)?;
        self.oidc_client.clear_caches().await;
        self.external_auth.store(Arc::new(next));
        Ok(())
    }

    /// Safely fetch and validate `{issuer_url}/.well-known/openid-configuration`.
    pub async fn test_oidc_discovery(&self, issuer_url: &str) -> OidcDiscoveryTestResp {
        match self
            .oidc_client
            .probe_discovery(issuer_url, self.config.network.allow_insecure_loopback)
            .await
        {
            Ok(doc) => OidcDiscoveryTestResp {
                ok: true,
                issuer: Some(doc.issuer),
                authorization_endpoint: doc.authorization_endpoint,
                token_endpoint: doc.token_endpoint,
                jwks_uri: Some(doc.jwks_uri),
                error: None,
            },
            Err(err) => OidcDiscoveryTestResp {
                ok: false,
                issuer: None,
                authorization_endpoint: None,
                token_endpoint: None,
                jwks_uri: None,
                error: Some(err),
            },
        }
    }

    /// Fetch and parse a remote SAML IdP metadata XML URL using bounded HTTP client checks.
    pub async fn fetch_saml_metadata(
        &self,
        metadata_url: &str,
        sp_entity_id: Option<String>,
    ) -> Result<SamlConfig> {
        let xml_body = self
            .oidc_client
            .fetch_bounded_text(
                metadata_url,
                self.config.network.allow_insecure_loopback,
                64 * 1024,
            )
            .await?;
        parse_saml_idp_metadata_xml(
            &xml_body,
            sp_entity_id,
            self.config.network.allow_insecure_loopback,
        )
    }
}

/// Parse bounded SAML 2.0 IdP Metadata XML (`EntityDescriptor`) into a validated [`SamlConfig`].
pub fn parse_saml_idp_metadata_xml(
    raw_xml: &str,
    sp_entity_id: Option<String>,
    allow_http: bool,
) -> Result<SamlConfig> {
    let root = xml::parse_xml(raw_xml)?;
    let entity_desc = if root.local == "EntityDescriptor" {
        &root
    } else {
        find_descendant_local(&root, "EntityDescriptor").ok_or(Error::InvalidArgument(
            "SAML metadata missing EntityDescriptor".into(),
        ))?
    };
    let entity_id = entity_desc
        .attr("entityID")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or(Error::InvalidArgument(
            "SAML metadata missing entityID".into(),
        ))?
        .to_owned();
    let idp_sso = find_descendant_local(entity_desc, "IDPSSODescriptor").ok_or(
        Error::InvalidArgument("SAML metadata missing IDPSSODescriptor".into()),
    )?;

    let mut sso_url: Option<String> = None;
    for el in idp_sso.children_elements() {
        if el.local == "SingleSignOnService"
            && let Some(loc) = el.attr("Location").map(str::trim).filter(|s| !s.is_empty())
        {
            let binding = el.attr("Binding").unwrap_or("");
            if binding.contains("HTTP-Redirect") || sso_url.is_none() {
                sso_url = Some(loc.to_owned());
                if binding.contains("HTTP-Redirect") {
                    break;
                }
            }
        }
    }
    let sso_url = sso_url.ok_or(Error::InvalidArgument(
        "SAML metadata missing SingleSignOnService Location".into(),
    ))?;

    let cert_b64 = STANDARD.encode(signing_certificate(idp_sso)?);
    let mut pem = String::from("-----BEGIN CERTIFICATE-----\n");
    for chunk in cert_b64.as_bytes().chunks(64) {
        if let Ok(line) = std::str::from_utf8(chunk) {
            pem.push_str(line);
            pem.push('\n');
        }
    }
    pem.push_str("-----END CERTIFICATE-----\n");

    let mut core = crate::SamlCore::new(entity_id, sso_url);
    core.sp_entity_id = sp_entity_id.filter(|s| !s.trim().is_empty());
    let cfg = SamlConfig {
        core,
        idp_certificate_pem: pem,
        clock_skew_secs: 60,
    };
    cfg.validate(allow_http)?;
    Ok(cfg)
}

/// Explicit signing descriptors take precedence even when their material is invalid.
fn signing_certificate(idp: &xml::Element) -> Result<Vec<u8>> {
    const METADATA: &str = "urn:oasis:names:tc:SAML:2.0:metadata";
    let descriptors = || {
        idp.children_elements()
            .filter(|el| el.local == "KeyDescriptor")
    };
    let mut priority = None;
    for key in descriptors() {
        let mut uses = key.attrs.iter().filter(|attr| attr.local == "use");
        let usage = uses.next();
        if key.ns != METADATA
            || usage.is_some_and(|attr| attr.raw_name != "use")
            || uses.next().is_some()
        {
            return Err(Error::InvalidArgument(
                "invalid SAML KeyDescriptor namespace or use attribute".into(),
            ));
        }
        match usage.map(|attr| attr.value.as_str()) {
            Some("signing") => priority = Some("signing"),
            Some("encryption") | None => (),
            _ => {
                return Err(Error::InvalidArgument(
                    "unsupported SAML KeyDescriptor use".into(),
                ));
            }
        }
    }

    const DSIG: &str = "http://www.w3.org/2000/09/xmldsig#";
    let mut selected = None;
    for key in descriptors().filter(|key| key.attr("use") == priority) {
        let mut count = 0;
        for cert in key
            .children_elements()
            .filter(|el| el.ns == DSIG && el.local == "KeyInfo")
            .flat_map(xml::Element::children_elements)
            .filter(|el| el.ns == DSIG && el.local == "X509Data")
            .flat_map(xml::Element::children_elements)
            .filter(|el| el.ns == DSIG && el.local == "X509Certificate")
        {
            if cert.children_elements().next().is_some() {
                return Err(Error::InvalidArgument(
                    "invalid SAML X509Certificate content".into(),
                ));
            }
            let mut encoded = cert.text();
            encoded.retain(|c| !c.is_ascii_whitespace());
            let der = STANDARD.decode(encoded).map_err(|_| {
                Error::InvalidArgument("invalid SAML X509Certificate base64".into())
            })?;
            let (trailing, _) = model::binary::der::read_der_tlv(&der, 0x30)?;
            if !trailing.is_empty() {
                return Err(Error::InvalidArgument(
                    "trailing SAML certificate data".into(),
                ));
            }
            if selected.as_ref().is_some_and(|previous| previous != &der) {
                return Err(Error::InvalidArgument(
                    "multiple distinct SAML signing certificates; configure one explicitly".into(),
                ));
            }
            selected = Some(der);
            count += 1;
        }
        if count == 0 || count != key.count_descendants_local("X509Certificate") {
            return Err(Error::InvalidArgument(
                "missing or misplaced SAML signing X509Certificate".into(),
            ));
        }
    }
    selected
        .ok_or_else(|| Error::InvalidArgument("SAML metadata missing signing KeyDescriptor".into()))
}

fn find_descendant_local<'a>(root: &'a xml::Element, local: &str) -> Option<&'a xml::Element> {
    for child in root.children_elements() {
        if child.local == local {
            return Some(child);
        }
        if let Some(found) = find_descendant_local(child, local) {
            return Some(found);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{loopback_cfg, mem_tables};
    use std::sync::atomic::{AtomicBool, Ordering};

    #[tokio::test]
    async fn waitfree_external_auth_concurrent_swap_consistency() -> Result<()> {
        let authority = Authority::new(mem_tables(), loopback_cfg()).await?;

        let stop = Arc::new(AtomicBool::new(false));
        let (auth_ref, stop_ref) = (authority.clone(), stop.clone());
        let readers = std::thread::spawn(move || {
            std::thread::scope(|s| {
                for _ in 0..4 {
                    s.spawn(|| {
                        let mut seen = 0usize;
                        while !stop_ref.load(Ordering::Acquire) {
                            auth_ref.with_external_auth(|ext| {
                                if let Some(oidc) = &ext.oidc {
                                    assert!(oidc.issuer.starts_with("https://"));
                                    seen += 1;
                                }
                            });
                        }
                        assert!(seen > 0);
                    });
                }
            });
        });

        for rev in 0..16 {
            authority
                .reload_external_auth(ExternalAuthState {
                    oidc: Some(OidcConfig::new(
                        &format!("https://idp-{rev}.example.test"),
                        "console",
                    )),
                    ..ExternalAuthState::default()
                })
                .await?;
            std::thread::yield_now();
        }
        stop.store(true, Ordering::Release);
        let _ = readers.join();
        assert_eq!(
            authority.with_external_auth(|e| e.oidc.as_ref().map(|o| o.issuer.clone())),
            Some("https://idp-15.example.test".into())
        );
        Ok(())
    }

    #[test]
    fn redacted_snapshot_masks_secrets_and_preserves_metadata() -> Result<()> {
        let oidc_secret = "super-secret-oidc-client-credential-9876";
        let scim_token = "scim-bearer-secret-token-value-123456";
        let saml_cert = "-----BEGIN CERTIFICATE-----\nFAKECERTDATA\n-----END CERTIFICATE-----\n";

        let mut oidc = OidcConfig::new("https://idp.example.test", "console-client");
        oidc.client_secret = Some(zeroize::Zeroizing::new(oidc_secret.to_owned()));
        oidc.scopes = vec!["openid".into(), "email".into()];

        let mut scim = crate::ScimConfig::new();
        scim.enabled = true;
        scim.static_bearer_token = Some(zeroize::Zeroizing::new(scim_token.to_owned()));

        let mut saml_core = crate::SamlCore::new(
            "https://idp.example.test/saml",
            "https://idp.example.test/sso",
        );
        saml_core.sp_entity_id = Some("https://console.example.test/sp".into());
        let saml = SamlConfig {
            core: saml_core,
            idp_certificate_pem: saml_cert.to_owned(),
            clock_skew_secs: 90,
        };

        let state = ExternalAuthState {
            oidc: Some(oidc),
            saml: Some(saml),
            scim,
        };

        let snap = state.redacted_snapshot();
        let json = serde_json::to_string(&snap).map_err(Error::backend)?;
        assert!(!json.contains(oidc_secret));
        assert!(!json.contains(scim_token));
        assert!(!json.contains("FAKECERTDATA"));

        let oidc_snap = snap.oidc.as_ref().expect("oidc snapshot present");
        assert_eq!(oidc_snap.issuer, "https://idp.example.test");
        assert_eq!(oidc_snap.client_id, "console-client");
        assert_eq!(oidc_snap.client_secret_masked.as_deref(), Some("****9876"));
        assert!(snap.scim.enabled);
        assert_eq!(
            snap.scim.static_bearer_token_masked.as_deref(),
            Some("****3456")
        );
        let saml_snap = snap.saml.as_ref().expect("saml snapshot present");
        assert!(saml_snap.idp_certificate_configured);
        assert_eq!(saml_snap.clock_skew_secs, 90);
        Ok(())
    }

    #[test]
    fn external_auth_state_default_validates_without_workarounds() {
        let state = ExternalAuthState::default();
        assert!(state.oidc.is_none());
        assert!(state.saml.is_none());
        let expected_scim = ScimConfig::new();
        assert_eq!(state.scim.enabled, expected_scim.enabled);
        assert_eq!(state.scim.max_users, expected_scim.max_users);
        assert_eq!(state.scim.max_groups, expected_scim.max_groups);
        assert_eq!(state.scim.max_tokens, expected_scim.max_tokens);
        assert_eq!(
            state.scim.static_bearer_token.as_deref(),
            expected_scim.static_bearer_token.as_deref()
        );
        assert!(state.validate(false).is_ok());
        assert!(state.validate(true).is_ok());

        let custom = ExternalAuthState {
            scim: ScimConfig {
                max_users: 1000,
                max_groups: 200,
                max_tokens: 32,
                ..ScimConfig::default()
            },
            ..ExternalAuthState::default()
        };
        assert_eq!(custom.scim.max_users, 1000);
        assert_eq!(custom.scim.max_groups, 200);
        assert_eq!(custom.scim.max_tokens, 32);
        assert!(custom.validate(false).is_ok());

        let invalid = ExternalAuthState {
            scim: ScimConfig {
                max_users: 0,
                ..ScimConfig::default()
            },
            ..ExternalAuthState::default()
        };
        assert!(matches!(
            invalid.validate(false),
            Err(Error::InvalidArgument(_))
        ));
    }
}
