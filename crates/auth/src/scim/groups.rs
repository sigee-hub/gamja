use super::{
    SCIM_SCHEMA_GROUP, SCIM_SCHEMA_LIST, SCIM_SCHEMA_PATCH,
    http::{
        ScimError, parse_scim_eq_filter, scim_empty, scim_json, validate_scim_id,
        validate_scim_text,
    },
    types::{ScimGroupInput, ScimGroupMember, ScimGroupRecord, ScimPatchRequest},
};
use crate::Authority;
use bytes::Bytes;
use http_body_util::Full;
use hyper::Response;
use model::{Error, Result};
use std::sync::Arc;

impl Authority {
    pub(super) async fn scim_list_groups(&self, query: &str) -> Result<Response<Full<Bytes>>> {
        let mut groups = self.load_all_scim_groups().await?;
        let params = crate::http::form(query.as_bytes())?;
        if let Some(filter) = params.get("filter")
            && let Some((field, val)) = parse_scim_eq_filter(filter)
        {
            groups.retain(|g| match field {
                "displayName" => g.display_name == val,
                "externalId" => g.external_id.as_deref() == Some(val),
                _ => false,
            });
        }
        let resources: Vec<_> = groups.iter().map(group_to_scim).collect();
        scim_json(
            200,
            &serde_json::json!({
                "schemas": [SCIM_SCHEMA_LIST],
                "totalResults": resources.len(),
                "startIndex": 1,
                "itemsPerPage": resources.len(),
                "Resources": resources,
            }),
        )
    }

    pub(super) async fn scim_get_group(&self, id: &str) -> Result<Response<Full<Bytes>>> {
        validate_scim_id(id)?;
        let id_owned = id.to_owned();
        let store = Arc::clone(&self.idp_directory);
        let (group, _) = tokio::task::spawn_blocking(move || store.get_group(&id_owned))
            .await
            .map_err(|_| Error::ResourceExhausted("idp directory worker failed".into()))??
            .ok_or(Error::NotFound)?;
        scim_json(200, &group_to_scim(&group))
    }

    pub(super) async fn scim_create_group(
        &self,
        body_bytes: &[u8],
    ) -> Result<Response<Full<Bytes>>> {
        let input: ScimGroupInput = serde_json::from_slice(body_bytes)
            .map_err(|_| Error::InvalidArgument("invalid SCIM Group JSON".into()))?;
        validate_scim_text(&input.display_name, 128)?;
        if input.members.len() > 256 {
            return Err(Error::InvalidArgument("too many group members".into()));
        }
        let id = format!("grp_{}", &crate::random(12)?[..12]);
        let record = ScimGroupRecord {
            id,
            external_id: input.external_id,
            display_name: input.display_name,
            members: input.members,
            updated_at: crate::now()?,
        };
        let max_groups = self.with_external_auth(|ext| ext.scim.max_groups);
        let store = Arc::clone(&self.idp_directory);
        let to_store = record.clone();
        if !tokio::task::spawn_blocking(move || store.create_group(&to_store, max_groups))
            .await
            .map_err(|_| Error::ResourceExhausted("idp directory worker failed".into()))??
        {
            return Ok(ScimError::DuplicateGroup.response());
        }
        self.invalidate_scim_cache();
        self.bump_revocation_epoch_async().await?;
        scim_json(201, &group_to_scim(&record))
    }

    pub(super) async fn scim_replace_group(
        &self,
        id: &str,
        body_bytes: &[u8],
    ) -> Result<Response<Full<Bytes>>> {
        validate_scim_id(id)?;
        let id_owned = id.to_owned();
        let store = Arc::clone(&self.idp_directory);
        let (_, rev) = tokio::task::spawn_blocking(move || store.get_group(&id_owned))
            .await
            .map_err(|_| Error::ResourceExhausted("idp directory worker failed".into()))??
            .ok_or(Error::NotFound)?;
        let input: ScimGroupInput = serde_json::from_slice(body_bytes)
            .map_err(|_| Error::InvalidArgument("invalid SCIM Group JSON".into()))?;
        validate_scim_text(&input.display_name, 128)?;
        if input.members.len() > 256 {
            return Err(Error::InvalidArgument("too many group members".into()));
        }
        let record = ScimGroupRecord {
            id: id.to_owned(),
            external_id: input.external_id,
            display_name: input.display_name,
            members: input.members,
            updated_at: crate::now()?,
        };
        let store = Arc::clone(&self.idp_directory);
        let to_store = record.clone();
        tokio::task::spawn_blocking(move || store.update_group(&to_store, rev.as_deref()))
            .await
            .map_err(|_| Error::ResourceExhausted("idp directory worker failed".into()))??;
        self.invalidate_scim_cache();
        self.bump_revocation_epoch_async().await?;
        scim_json(200, &group_to_scim(&record))
    }

    pub(super) async fn scim_patch_group(
        &self,
        id: &str,
        body_bytes: &[u8],
    ) -> Result<Response<Full<Bytes>>> {
        validate_scim_id(id)?;
        let id_owned = id.to_owned();
        let store = Arc::clone(&self.idp_directory);
        let (mut record, rev) = tokio::task::spawn_blocking(move || store.get_group(&id_owned))
            .await
            .map_err(|_| Error::ResourceExhausted("idp directory worker failed".into()))??
            .ok_or(Error::NotFound)?;
        let patch: ScimPatchRequest = serde_json::from_slice(body_bytes)
            .map_err(|_| Error::InvalidArgument("invalid SCIM PatchOp JSON".into()))?;
        apply_scim_group_patch(&mut record, patch)?;
        record.updated_at = crate::now()?;
        let store = Arc::clone(&self.idp_directory);
        let to_store = record.clone();
        tokio::task::spawn_blocking(move || store.update_group(&to_store, rev.as_deref()))
            .await
            .map_err(|_| Error::ResourceExhausted("idp directory worker failed".into()))??;
        self.invalidate_scim_cache();
        self.bump_revocation_epoch_async().await?;
        scim_json(200, &group_to_scim(&record))
    }

    pub(super) async fn scim_delete_group(&self, id: &str) -> Result<Response<Full<Bytes>>> {
        validate_scim_id(id)?;
        let id_owned = id.to_owned();
        let store = Arc::clone(&self.idp_directory);
        tokio::task::spawn_blocking(move || {
            let (_, rev) = store.get_group(&id_owned)?.ok_or(Error::NotFound)?;
            store.delete_group(&id_owned, rev.as_deref())
        })
        .await
        .map_err(|_| Error::ResourceExhausted("idp directory worker failed".into()))??;
        self.invalidate_scim_cache();
        self.bump_revocation_epoch_async().await?;
        Ok(scim_empty(204))
    }
}

fn apply_scim_group_patch(record: &mut ScimGroupRecord, patch: ScimPatchRequest) -> Result<()> {
    if !patch.schemas.is_empty() && !patch.schemas.iter().any(|s| s == SCIM_SCHEMA_PATCH) {
        return Err(Error::InvalidArgument("invalid SCIM PatchOp schema".into()));
    }
    for op in patch.operations {
        let kind = op.op.to_ascii_lowercase();
        let path = op.path.as_deref().unwrap_or("");
        if path == "displayName" && matches!(kind.as_str(), "replace" | "add") {
            let s = op
                .value
                .as_str()
                .ok_or(Error::InvalidArgument("invalid displayName".into()))?;
            validate_scim_text(s, 128)?;
            record.display_name = s.to_owned();
            continue;
        }
        if path == "members" || path.is_empty() {
            let members_val = if path == "members" {
                &op.value
            } else if let Some(m) = op.value.get("members") {
                m
            } else {
                return Err(Error::InvalidArgument(
                    "unsupported SCIM group patch".into(),
                ));
            };
            match kind.as_str() {
                "replace" => {
                    let parsed: Vec<ScimGroupMember> = serde_json::from_value(members_val.clone())
                        .map_err(|_| Error::InvalidArgument("invalid SCIM members".into()))?;
                    if parsed.len() > 256 {
                        return Err(Error::InvalidArgument("too many group members".into()));
                    }
                    record.members = parsed;
                }
                "add" => {
                    let parsed: Vec<ScimGroupMember> = serde_json::from_value(members_val.clone())
                        .map_err(|_| Error::InvalidArgument("invalid SCIM members".into()))?;
                    for m in parsed {
                        if !record.members.iter().any(|e| e.value == m.value)
                            && record.members.len() < 256
                        {
                            record.members.push(m);
                        }
                    }
                }
                "remove" => {
                    if let Some(arr) = members_val.as_array() {
                        let ids: Vec<_> = arr
                            .iter()
                            .filter_map(|v| v.get("value").and_then(|x| x.as_str()))
                            .collect();
                        record.members.retain(|m| !ids.contains(&m.value.as_str()));
                    } else {
                        record.members.clear();
                    }
                }
                _ => return Err(Error::InvalidArgument("unsupported SCIM group op".into())),
            }
            continue;
        }
        if kind == "remove"
            && let Some(inner) = path
                .strip_prefix("members[value eq \"")
                .and_then(|s| s.strip_suffix("\"]"))
        {
            record.members.retain(|m| m.value != inner);
            continue;
        }
        return Err(Error::InvalidArgument(
            "unsupported SCIM group patch path".into(),
        ));
    }
    Ok(())
}

fn group_to_scim(group: &ScimGroupRecord) -> serde_json::Value {
    serde_json::json!({
        "schemas": [SCIM_SCHEMA_GROUP],
        "id": group.id,
        "externalId": group.external_id,
        "displayName": group.display_name,
        "members": group.members,
        "meta": { "resourceType": "Group" }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn sample_group() -> ScimGroupRecord {
        ScimGroupRecord {
            id: "grp_123456789012".into(),
            external_id: None,
            display_name: "engineering".into(),
            members: vec![
                ScimGroupMember {
                    value: "usr_alice".into(),
                    display: Some("Alice".into()),
                },
                ScimGroupMember {
                    value: "usr_bob".into(),
                    display: Some("Bob".into()),
                },
            ],
            updated_at: 100,
        }
    }

    fn parse_patch(val: serde_json::Value) -> ScimPatchRequest {
        serde_json::from_value(val).expect("valid patch request json")
    }

    #[test]
    fn filtered_member_remove_uses_outer_branch() {
        let mut group = sample_group();
        let patch = parse_patch(json!({
            "schemas": [SCIM_SCHEMA_PATCH],
            "Operations": [
                { "op": "REMOVE", "path": "members[value eq \"usr_alice\"]" }
            ]
        }));
        apply_scim_group_patch(&mut group, patch).expect("filtered remove should succeed");
        let ids: Vec<&str> = group.members.iter().map(|m| m.value.as_str()).collect();
        assert_eq!(ids, vec!["usr_bob"]);
    }

    #[test]
    fn members_and_empty_path_operations_preserve_behavior() {
        let mut group = sample_group();
        let patch = parse_patch(json!({
            "schemas": [SCIM_SCHEMA_PATCH],
            "Operations": [
                { "op": "replace", "path": "displayName", "value": "platform" },
                { "op": "add", "path": "members", "value": [
                    { "value": "usr_bob", "display": "Bob" },
                    { "value": "usr_carol", "display": "Carol" }
                ]},
                { "op": "remove", "value": { "members": [{ "value": "usr_alice" }] } }
            ]
        }));
        apply_scim_group_patch(&mut group, patch).expect("patch should succeed");
        assert_eq!(group.display_name, "platform");
        let ids: Vec<&str> = group.members.iter().map(|m| m.value.as_str()).collect();
        assert_eq!(ids, vec!["usr_bob", "usr_carol"]);

        let replace_patch = parse_patch(json!({
            "Operations": [
                { "op": "replace", "value": { "members": [{ "value": "usr_dave" }] } }
            ]
        }));
        apply_scim_group_patch(&mut group, replace_patch).expect("empty-path replace should work");
        let ids: Vec<&str> = group.members.iter().map(|m| m.value.as_str()).collect();
        assert_eq!(ids, vec!["usr_dave"]);

        let clear_patch = parse_patch(json!({
            "Operations": [
                { "op": "remove", "path": "members" }
            ]
        }));
        apply_scim_group_patch(&mut group, clear_patch).expect("remove without array clears");
        assert!(group.members.is_empty());
    }

    #[test]
    fn unsupported_patch_paths_and_empty_path_without_members_fail_closed() {
        let mut group = sample_group();
        for (payload, expected) in [
            (
                json!({
                    "Operations": [{ "op": "remove", "value": { "other": [] } }]
                }),
                "unsupported SCIM group patch",
            ),
            (
                json!({
                    "Operations": [{ "op": "add", "path": "members[value eq \"usr_alice\"]", "value": [] }]
                }),
                "unsupported SCIM group patch path",
            ),
            (
                json!({
                    "Operations": [{ "op": "remove", "path": "members[value eq usr_alice]" }]
                }),
                "unsupported SCIM group patch path",
            ),
            (
                json!({
                    "Operations": [{ "op": "remove", "path": "displayName" }]
                }),
                "unsupported SCIM group patch path",
            ),
            (
                json!({
                    "Operations": [{ "op": "upsert", "path": "members", "value": [] }]
                }),
                "unsupported SCIM group op",
            ),
        ] {
            let err = apply_scim_group_patch(&mut group, parse_patch(payload))
                .expect_err("unsupported patch must fail");
            assert!(
                matches!(&err, Error::InvalidArgument(msg) if msg == expected),
                "unexpected error: {err:?}, expected {expected}"
            );
        }
        assert_eq!(group.members.len(), 2);
    }
}
