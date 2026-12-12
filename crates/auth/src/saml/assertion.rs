//! SAML 2.0 Assertion condition/subject validation and identity/attribute extraction.

use super::{SamlConfig, xml};
use crate::{
    Authority,
    identity::{Identity, IdentityProvider},
};
use model::{Error, Result};
use std::collections::BTreeMap;

impl Authority {
    pub(super) fn validate_saml_conditions_and_subject(
        &self,
        config: &SamlConfig,
        assertion: &xml::Element,
        in_response_to: &str,
    ) -> Result<String> {
        let now = crate::now()?;
        Self::validate_saml_at(
            assertion,
            in_response_to,
            &config.resolved_sp_entity_id(&self.config.network.public_origin),
            self.saml_acs_url()?.as_str(),
            now,
            config.clock_skew_secs,
        )
    }

    fn validate_saml_at(
        assertion: &xml::Element,
        in_response_to: &str,
        sp_id: &str,
        acs_url: &str,
        now: u64,
        skew: u64,
    ) -> Result<String> {
        let conditions = assertion
            .find_local("Conditions")
            .ok_or(Error::Unauthorized)?;
        if let Some(not_before) = conditions.attr("NotBefore") {
            let nb = saml_utc_seconds(not_before)?;
            if now.saturating_add(skew) < nb {
                return Err(Error::Unauthorized);
            }
        }
        let not_on_or_after = conditions.attr("NotOnOrAfter").ok_or(Error::Unauthorized)?;
        let noa = saml_utc_seconds(not_on_or_after)?;
        if now >= noa.saturating_add(skew) {
            return Err(Error::Unauthorized);
        }
        let audience_ok = conditions
            .children_elements()
            .filter(|el| el.local == "AudienceRestriction")
            .any(|ar| {
                ar.children_elements()
                    .filter(|el| el.local == "Audience")
                    .any(|a| a.text().trim() == sp_id)
            });
        if !audience_ok {
            return Err(Error::Unauthorized);
        }

        let subject_el = assertion.find_local("Subject").ok_or(Error::Unauthorized)?;
        let subject = subject_el
            .find_local("NameID")
            .map(|el| el.text().trim().to_owned())
            .filter(|s| !s.is_empty())
            .ok_or(Error::Unauthorized)?;
        if subject_el.count_children_local("SubjectConfirmation") != 1 {
            return Err(Error::Unauthorized);
        }
        let sc = subject_el
            .find_local("SubjectConfirmation")
            .ok_or(Error::Unauthorized)?;
        if sc.count_children_local("SubjectConfirmationData") != 1 {
            return Err(Error::Unauthorized);
        }
        let scd = sc
            .find_local("SubjectConfirmationData")
            .ok_or(Error::Unauthorized)?;
        let irt = scd.attr("InResponseTo").ok_or(Error::Unauthorized)?;
        if irt != in_response_to {
            return Err(Error::Unauthorized);
        }
        let recipient = scd.attr("Recipient").ok_or(Error::Unauthorized)?;
        if recipient != acs_url {
            return Err(Error::Unauthorized);
        }
        let noa_s = scd.attr("NotOnOrAfter").ok_or(Error::Unauthorized)?;
        if now >= saml_utc_seconds(noa_s)?.saturating_add(skew) {
            return Err(Error::Unauthorized);
        }
        Ok(subject)
    }

    pub(super) fn build_saml_identity(
        &self,
        config: &SamlConfig,
        assertion: &xml::Element,
        issuer: String,
        subject: String,
    ) -> Result<Identity> {
        let attrs = extract_saml_attributes(assertion);
        let groups = attrs
            .get(&config.core.groups_attribute)
            .cloned()
            .unwrap_or_default();
        let roles = attrs
            .get(&config.core.roles_attribute)
            .cloned()
            .unwrap_or_default();
        let email = attrs
            .get(&config.core.email_attribute)
            .and_then(|v| v.first().cloned());
        let display_name = attrs
            .get(&config.core.name_attribute)
            .and_then(|v| v.first().cloned());

        let mut claims = BTreeMap::new();
        for key in &self.config.providers.claim_capture {
            if matches!(key.as_str(), "groups" | "roles" | "sub") {
                continue;
            }
            if let Some(values) = attrs.get(key) {
                claims.insert(key.clone(), values.clone());
            } else if key == "email"
                && let Some(em) = &email
            {
                claims.insert(key.clone(), vec![em.clone()]);
            }
        }

        let identity = Identity {
            provider: IdentityProvider::Saml,
            issuer,
            subject,
            email,
            display_name,
            groups,
            roles,
            claims,
            ..Identity::default()
        };
        identity.validate()?;
        Ok(identity)
    }
}

fn extract_saml_attributes(assertion: &xml::Element) -> BTreeMap<String, Vec<String>> {
    let mut attrs: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let Some(stmt) = assertion.find_local("AttributeStatement") else {
        return attrs;
    };
    for attr in stmt
        .children_elements()
        .filter(|el| el.local == "Attribute")
    {
        let Some(name) = attr.attr("Name") else {
            continue;
        };
        if name.is_empty() || name.len() > 128 {
            continue;
        }
        let values: Vec<String> = attr
            .children_elements()
            .filter(|v| v.local == "AttributeValue")
            .map(|v| v.text().trim().to_owned())
            .filter(|v| !v.is_empty() && v.len() <= 256)
            .take(64)
            .collect();
        if !values.is_empty() {
            attrs.insert(name.to_owned(), values);
        }
    }
    attrs
}

/// SAML accepts surrounding whitespace and either Z or +00:00 for UTC.
/// The shared parser validates the entire timestamp and returns whole seconds.
fn saml_utc_seconds(raw: &str) -> Result<u64> {
    let trimmed = raw.trim();
    let normalized;
    let utc = if let Some(stem) = trimmed.strip_suffix("+00:00") {
        normalized = format!("{stem}Z");
        &normalized
    } else {
        trimmed
    };
    model::time::parse_rfc3339_utc(utc).map_err(|_| Error::Unauthorized)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utc_suffixes_and_fractions_preserve_whole_seconds() {
        for suffix in ["Z", "+00:00"] {
            for (stamp, seconds) in [
                ("1970-01-01T00:00:00", 0),
                ("2000-02-29T00:00:00", 951_782_400),
                ("9999-12-31T23:59:59", 253_402_300_799),
            ] {
                for len in 0..=9 {
                    let fraction = if len == 0 { "" } else { &".987654321"[..=len] };
                    let raw = format!("  {stamp}{fraction}{suffix}\n");
                    assert_eq!(saml_utc_seconds(&raw).unwrap(), seconds, "{raw}");
                }
            }
        }
    }

    #[test]
    fn malformed_timestamps_are_unauthorized() {
        for raw in [
            "",
            "1969-12-31T23:59:59.999999999Z",
            "2100-02-29T00:00:00Z",
            "2024-04-31T00:00:00+00:00",
            "2024-2-29T00:00:00Z",
            "2024-02-29T1:00:00Z",
            "2024-02-29T24:00:00Z",
            "2024-02-29T00:00:60Z",
            "2024-02-29T00:00:00",
            "2024-02-29T00:00:00z",
            "2024-02-29T00:00:00-00:00",
            "2024-02-29T00:00:00+01:00",
            "2024-02-29T00:00:00Z+00:00",
            "2024-02-29T00:00:00.Z",
            "2024-02-29T00:00:00.1a+00:00",
            "2024-02-29T00:00:00.1234567890Z",
        ] {
            assert!(
                matches!(saml_utc_seconds(raw), Err(Error::Unauthorized)),
                "{raw}"
            );
        }
    }

    #[test]
    fn skew_includes_not_before_and_excludes_both_expiries() {
        let validate = |now, assertion_end, subject_end| {
            let assertion = xml::parse_xml(&format!(r#"<Assertion>
                <Conditions NotBefore="1970-01-01T00:00:10Z" NotOnOrAfter="1970-01-01T00:00:{assertion_end}.99+00:00">
                    <AudienceRestriction><Audience>urn:orchard:sp</Audience></AudienceRestriction>
                </Conditions>
                <Subject><NameID>hazel-47</NameID><SubjectConfirmation>
                    <SubjectConfirmationData InResponseTo="req-37" Recipient="https://orchard.test/acs"
                        NotOnOrAfter="1970-01-01T00:00:{subject_end}.1Z"/>
                </SubjectConfirmation></Subject>
            </Assertion>"#)).unwrap();
            Authority::validate_saml_at(
                &assertion,
                "req-37",
                "urn:orchard:sp",
                "https://orchard.test/acs",
                now,
                3,
            )
        };
        assert!(matches!(validate(6, 20, 30), Err(Error::Unauthorized)));
        assert_eq!(validate(7, 20, 30).unwrap(), "hazel-47");
        for (assertion_end, subject_end) in [(20, 30), (30, 20)] {
            assert_eq!(
                validate(22, assertion_end, subject_end).unwrap(),
                "hazel-47"
            );
            assert!(matches!(
                validate(23, assertion_end, subject_end),
                Err(Error::Unauthorized)
            ));
        }
    }
}
