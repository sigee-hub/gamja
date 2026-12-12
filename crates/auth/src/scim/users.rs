use super::{
    SCIM_SCHEMA_LIST, SCIM_SCHEMA_PATCH, SCIM_SCHEMA_USER,
    http::{
        ScimError, parse_scim_eq_filter, scim_empty, scim_json, validate_scim_id,
        validate_scim_text,
    },
    types::{ScimGroupRecord, ScimPatchRequest, ScimUserInput, ScimUserRecord},
};
use crate::Authority;
use bytes::Bytes;
use http_body_util::Full;
use hyper::Response;
use model::{Error, Result};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

impl Authority {
    pub(super) async fn scim_list_users(&self, query: &str) -> Result<Response<Full<Bytes>>> {
        let mut users = self.load_all_scim_users().await?;
        let params = crate::http::form(query.as_bytes())?;
        if let Some(filter) = params.get("filter")
            && let Some((field, val)) = parse_scim_eq_filter(filter)
        {
            users.retain(|u| match field {
                "userName" => u.user_name == val,
                "externalId" => u.external_id.as_deref() == Some(val),
                _ => false,
            });
        }
        let groups = self.load_all_scim_groups().await?;
        let resources = users_to_scim(&users, &groups);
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

    pub(super) async fn scim_get_user(&self, id: &str) -> Result<Response<Full<Bytes>>> {
        validate_scim_id(id)?;
        let id_owned = id.to_owned();
        let store = Arc::clone(&self.idp_directory);
        let (user, _) = tokio::task::spawn_blocking(move || store.get_user(&id_owned))
            .await
            .map_err(|_| Error::ResourceExhausted("idp directory worker failed".into()))??
            .ok_or(Error::NotFound)?;
        let groups = self.load_all_scim_groups().await?;
        scim_json(200, &single_user_to_scim(&user, &groups))
    }

    pub(super) async fn scim_create_user(
        &self,
        body_bytes: &[u8],
    ) -> Result<Response<Full<Bytes>>> {
        let input: ScimUserInput = serde_json::from_slice(body_bytes)
            .map_err(|_| Error::InvalidArgument("invalid SCIM User JSON".into()))?;
        validate_scim_text(&input.user_name, 256)?;
        if let Some(ext) = &input.external_id {
            validate_scim_text(ext, 256)?;
        }
        let max_users = self.with_external_auth(|ext| ext.scim.max_users);
        let store = Arc::clone(&self.idp_directory);
        let Some(record) = tokio::task::spawn_blocking(move || {
            let user_name = input.user_name.clone();
            store.create_user(&user_name, max_users, || {
                let id = format!("usr_{}", &crate::random(12)?[..12]);
                input_to_user_record(id, input, crate::now()?)
            })
        })
        .await
        .map_err(|_| Error::ResourceExhausted("idp directory worker failed".into()))??
        else {
            return Ok(ScimError::DuplicateUser.response());
        };
        self.invalidate_scim_cache();
        self.bump_revocation_epoch_async().await?;
        // Even a new user with no explicit groups may be referenced by userName in a group.
        let groups = self.load_all_scim_groups().await?;
        scim_json(201, &single_user_to_scim(&record, &groups))
    }

    pub(super) async fn scim_replace_user(
        &self,
        id: &str,
        body_bytes: &[u8],
    ) -> Result<Response<Full<Bytes>>> {
        validate_scim_id(id)?;
        let id_owned = id.to_owned();
        let store = Arc::clone(&self.idp_directory);
        let (_, rev) = tokio::task::spawn_blocking(move || store.get_user(&id_owned))
            .await
            .map_err(|_| Error::ResourceExhausted("idp directory worker failed".into()))??
            .ok_or(Error::NotFound)?;
        let input: ScimUserInput = serde_json::from_slice(body_bytes)
            .map_err(|_| Error::InvalidArgument("invalid SCIM User JSON".into()))?;
        validate_scim_text(&input.user_name, 256)?;
        let record = input_to_user_record(id.to_owned(), input, crate::now()?)?;
        let store = Arc::clone(&self.idp_directory);
        let to_store = record.clone();
        tokio::task::spawn_blocking(move || store.update_user(&to_store, &rev))
            .await
            .map_err(|_| Error::ResourceExhausted("idp directory worker failed".into()))??;
        self.invalidate_scim_cache();
        self.bump_revocation_epoch_async().await?;
        let groups = self.load_all_scim_groups().await?;
        scim_json(200, &single_user_to_scim(&record, &groups))
    }

    pub(super) async fn scim_patch_user(
        &self,
        id: &str,
        body_bytes: &[u8],
    ) -> Result<Response<Full<Bytes>>> {
        validate_scim_id(id)?;
        let id_owned = id.to_owned();
        let store = Arc::clone(&self.idp_directory);
        let (mut record, rev) = tokio::task::spawn_blocking(move || store.get_user(&id_owned))
            .await
            .map_err(|_| Error::ResourceExhausted("idp directory worker failed".into()))??
            .ok_or(Error::NotFound)?;
        let patch: ScimPatchRequest = serde_json::from_slice(body_bytes)
            .map_err(|_| Error::InvalidArgument("invalid SCIM PatchOp JSON".into()))?;
        if !patch.schemas.is_empty() && !patch.schemas.iter().any(|s| s == SCIM_SCHEMA_PATCH) {
            return Err(Error::InvalidArgument("invalid SCIM PatchOp schema".into()));
        }
        for op in patch.operations {
            let kind = op.op.to_ascii_lowercase();
            let path = op.path.as_deref().unwrap_or("");
            match (kind.as_str(), path) {
                ("replace" | "add", "") if op.value.is_object() => {
                    if let Some(active) = op.value.get("active").and_then(|v| v.as_bool()) {
                        record.active = active;
                    }
                    if let Some(dn) = op.value.get("displayName").and_then(|v| v.as_str()) {
                        validate_scim_text(dn, 256)?;
                        record.display_name = Some(dn.to_owned());
                    }
                    if let Some(em) = op.value.get("emails").and_then(|v| v.as_array())
                        && let Some(first) = em
                            .first()
                            .and_then(|x| x.get("value"))
                            .and_then(|v| v.as_str())
                    {
                        validate_scim_text(first, 256)?;
                        record.email = Some(first.to_owned());
                    }
                    if let Some(roles) = op.value.get("roles").and_then(|v| v.as_array()) {
                        record.roles = roles
                            .iter()
                            .filter_map(|r| {
                                r.get("value").and_then(|v| v.as_str()).map(str::to_owned)
                            })
                            .take(64)
                            .collect();
                    }
                }
                ("replace" | "add", "active") => {
                    record.active = op
                        .value
                        .as_bool()
                        .ok_or(Error::InvalidArgument("active must be boolean".into()))?;
                }
                ("replace" | "add", "displayName") => {
                    let s = op
                        .value
                        .as_str()
                        .ok_or(Error::InvalidArgument("invalid displayName".into()))?;
                    validate_scim_text(s, 256)?;
                    record.display_name = Some(s.to_owned());
                }
                ("replace" | "add", "roles") => {
                    if let Some(arr) = op.value.as_array() {
                        let next: Vec<String> = arr
                            .iter()
                            .filter_map(|v| {
                                v.as_str()
                                    .or_else(|| v.get("value").and_then(|x| x.as_str()))
                                    .map(str::to_owned)
                            })
                            .take(64)
                            .collect();
                        if kind == "replace" {
                            record.roles = next;
                        } else {
                            for r in next {
                                if !record.roles.contains(&r) && record.roles.len() < 64 {
                                    record.roles.push(r);
                                }
                            }
                        }
                    }
                }
                ("remove", "displayName") => record.display_name = None,
                ("remove", "roles") => record.roles.clear(),
                _ => {
                    return Err(Error::InvalidArgument(
                        "unsupported SCIM user patch operation".into(),
                    ));
                }
            }
        }
        record.updated_at = crate::now()?;
        let store = Arc::clone(&self.idp_directory);
        let to_store = record.clone();
        tokio::task::spawn_blocking(move || store.update_user(&to_store, &rev))
            .await
            .map_err(|_| Error::ResourceExhausted("idp directory worker failed".into()))??;
        self.invalidate_scim_cache();
        self.bump_revocation_epoch_async().await?;
        let groups = self.load_all_scim_groups().await?;
        scim_json(200, &single_user_to_scim(&record, &groups))
    }

    pub(super) async fn scim_delete_user(&self, id: &str) -> Result<Response<Full<Bytes>>> {
        validate_scim_id(id)?;
        let id_owned = id.to_owned();
        let store = Arc::clone(&self.idp_directory);
        let user = tokio::task::spawn_blocking(move || {
            let (user, rev) = store.get_user(&id_owned)?.ok_or(Error::NotFound)?;
            store.delete_user(&id_owned, &rev)?;
            Ok::<_, Error>(user)
        })
        .await
        .map_err(|_| Error::ResourceExhausted("idp directory worker failed".into()))??;
        self.invalidate_scim_cache();
        self.revoke_sts_for_scim_user(&user).await?;
        self.revoke_static_keys_for_scim_user(&user).await?;
        self.bump_revocation_epoch_async().await?;
        Ok(scim_empty(204))
    }
}

fn input_to_user_record(
    id: String,
    input: ScimUserInput,
    updated_at: u64,
) -> Result<ScimUserRecord> {
    let email = input
        .emails
        .iter()
        .find(|e| e.primary)
        .or_else(|| input.emails.first())
        .map(|e| e.value.clone());
    if let Some(em) = &email {
        validate_scim_text(em, 256)?;
    }
    if let Some(dn) = &input.display_name {
        validate_scim_text(dn, 256)?;
    }
    let groups = input
        .groups
        .into_iter()
        .filter_map(|g| g.display.or(Some(g.value)))
        .filter(|s| !s.is_empty() && s.len() <= 128)
        .take(64)
        .collect();
    let roles = input
        .roles
        .into_iter()
        .map(|r| r.value)
        .filter(|s| !s.is_empty() && s.len() <= 128)
        .take(64)
        .collect();
    Ok(ScimUserRecord {
        id,
        external_id: input.external_id,
        user_name: input.user_name,
        display_name: input.display_name,
        email,
        active: input.active,
        groups,
        roles,
        revocation_gen: 0,
        updated_at,
    })
}

fn project_group_memberships<'a>(
    users: &[ScimUserRecord],
    groups: &'a [ScimGroupRecord],
) -> Vec<Vec<&'a ScimGroupRecord>> {
    // Either a user ID or a userName can match a member value. Keep every matching
    // user position, including when one user's name equals another user's ID.
    let mut users_by_member = HashMap::<&str, Vec<usize>>::new();
    for (index, user) in users.iter().enumerate() {
        users_by_member.entry(&user.id).or_default().push(index);
        if user.user_name != user.id {
            users_by_member
                .entry(&user.user_name)
                .or_default()
                .push(index);
        }
    }
    let mut memberships: Vec<Vec<&ScimGroupRecord>> = vec![Vec::new(); users.len()];
    if users.is_empty() {
        return memberships;
    }
    let mut seen_members = HashSet::new();
    for group in groups {
        seen_members.clear();
        for member in &group.members {
            if let Some(indices) = users_by_member.get(member.value.as_str())
                && seen_members.insert(member.value.as_str())
            {
                for &index in indices {
                    let projected = &mut memberships[index];
                    // Group traversal order is preserved, and a match by both
                    // ID and name emits this group record only once per user.
                    if !projected
                        .last()
                        .is_some_and(|last| std::ptr::eq(*last, group))
                    {
                        projected.push(group);
                    }
                }
            }
        }
    }
    memberships
}

fn users_to_scim(users: &[ScimUserRecord], groups: &[ScimGroupRecord]) -> Vec<Value> {
    let memberships = project_group_memberships(users, groups);
    users
        .iter()
        .zip(memberships)
        .map(|(user, groups)| user_to_scim(user, &groups))
        .collect()
}

fn single_user_to_scim(user: &ScimUserRecord, groups: &[ScimGroupRecord]) -> Value {
    let memberships = project_group_memberships(std::slice::from_ref(user), groups);
    user_to_scim(user, &memberships[0])
}

fn user_to_scim(user: &ScimUserRecord, groups: &[&ScimGroupRecord]) -> Value {
    let mut member_of: Vec<_> = user
        .groups
        .iter()
        .map(|g| serde_json::json!({"display": g, "value": g}))
        .collect();
    for g in groups {
        if !user.groups.contains(&g.display_name) {
            member_of.push(serde_json::json!({"value": g.id, "display": g.display_name}));
        }
    }
    serde_json::json!({
        "schemas": [SCIM_SCHEMA_USER],
        "id": user.id,
        "externalId": user.external_id,
        "userName": user.user_name,
        "displayName": user.display_name,
        "active": user.active,
        "emails": user.email.as_ref().map(|e| vec![serde_json::json!({"value": e, "primary": true})]).unwrap_or_default(),
        "roles": user.roles.iter().map(|r| serde_json::json!({"value": r})).collect::<Vec<_>>(),
        "groups": member_of,
        "meta": { "resourceType": "User" }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scim::ScimGroupMember;
    use serde_json::json;

    fn user(id: &str, name: &str, groups: &[&str]) -> ScimUserRecord {
        ScimUserRecord {
            id: id.into(),
            user_name: name.into(),
            external_id: Some(format!("external-{id}")),
            display_name: Some(name.into()),
            email: Some(format!("{name}@example.com")),
            active: true,
            groups: groups.iter().map(|g| (*g).into()).collect(),
            roles: vec!["reader".into()],
            revocation_gen: 0,
            updated_at: 0,
        }
    }

    fn group(id: &str, display: &str, members: &[&str]) -> ScimGroupRecord {
        ScimGroupRecord {
            id: id.into(),
            display_name: display.into(),
            external_id: None,
            members: members
                .iter()
                .map(|value| ScimGroupMember {
                    value: (*value).into(),
                    // Member display is not an identity alias.
                    display: Some("nomember".into()),
                })
                .collect(),
            updated_at: 0,
        }
    }

    #[test]
    fn list_membership_projection_preserves_order_and_deduplication() {
        let users = [
            user("usr_alice", "alice", &["Explicit", "direct", "Explicit"]),
            user("usr_bob", "usr_alice", &[]),
            user("same", "same", &[]),
            user("nomember", "nomember", &[]),
        ];
        let groups = [
            group(
                "g_z",
                "Zed",
                &["alice", "alice", "usr_alice", "usr_bob", "same", "stale"],
            ),
            group("g_empty", "Empty", &[]),
            group("g_a", "Alpha", &["usr_bob", "alice"]),
            group("g_direct", "Explicit", &["alice", "usr_bob"]),
            group("g_reused", "Alpha", &["usr_alice"]),
            group("g_alice_only", "Alice only", &["alice"]),
            group("g_bob_only", "Bob only", &["usr_bob"]),
            group("g_unknown", "Unknown", &["external-nomember", "stale"]),
        ];

        let projected = project_group_memberships(&users, &groups);
        let projected_ids: Vec<Vec<&str>> = projected
            .iter()
            .map(|groups| groups.iter().map(|g| g.id.as_str()).collect())
            .collect();
        assert_eq!(
            projected_ids,
            vec![
                vec!["g_z", "g_a", "g_direct", "g_reused", "g_alice_only"],
                vec!["g_z", "g_a", "g_direct", "g_reused", "g_bob_only"],
                vec!["g_z"],
                vec![],
            ]
        );

        let resources = users_to_scim(&users, &groups);
        assert_eq!(resources.len(), users.len());
        assert_eq!(
            resources[0]["groups"],
            json!([
                {"value": "Explicit", "display": "Explicit"},
                {"value": "direct", "display": "direct"},
                {"value": "Explicit", "display": "Explicit"},
                {"value": "g_z", "display": "Zed"},
                {"value": "g_a", "display": "Alpha"},
                {"value": "g_reused", "display": "Alpha"},
                {"value": "g_alice_only", "display": "Alice only"},
            ]),
        );
        assert_eq!(
            resources[1]["groups"],
            json!([
                {"value": "g_z", "display": "Zed"},
                {"value": "g_a", "display": "Alpha"},
                {"value": "g_direct", "display": "Explicit"},
                {"value": "g_reused", "display": "Alpha"},
                {"value": "g_bob_only", "display": "Bob only"},
            ]),
        );
        assert_eq!(
            resources[2]["groups"],
            json!([{"value": "g_z", "display": "Zed"}])
        );
        assert_eq!(resources[3]["groups"], json!([]));

        for (index, record) in users.iter().enumerate() {
            assert_eq!(resources[index], single_user_to_scim(record, &groups));
        }
        // Filtering the user list before projection cannot change membership
        // ordering or omit a match through a shared ID/name alias.
        assert_eq!(users_to_scim(&users[1..2], &groups), resources[1..2]);
    }

    #[test]
    fn empty_projection_preserves_explicit_memberships() {
        let groups = [group("g", "Group", &["stale"])];
        assert!(project_group_memberships(&[], &groups).is_empty());
        assert!(users_to_scim(&[], &groups).is_empty());

        let users = [
            user("usr", "name", &["direct"]),
            user("other", "other", &[]),
        ];
        let projected = project_group_memberships(&users, &[]);
        assert_eq!(projected.len(), users.len());
        assert!(projected.iter().all(Vec::is_empty));
        let resources = users_to_scim(&users, &[]);
        assert_eq!(
            resources[0]["groups"],
            json!([{"display": "direct", "value": "direct"}])
        );
        assert_eq!(resources[1]["groups"], json!([]));
        assert_eq!(resources[0], single_user_to_scim(&users[0], &groups));
    }
}
