#[cfg(any(feature = "scim-admin", test))]
use super::{SCIM_SCHEMA_GROUP, SCIM_SCHEMA_LIST, SCIM_SCHEMA_USER};
#[cfg(any(feature = "scim-admin", test))]
use crate::http::wire::bytes_response;
#[cfg(any(feature = "scim-admin", test))]
use bytes::Bytes;
#[cfg(any(feature = "scim-admin", test))]
use http_body_util::Full;
#[cfg(any(feature = "scim-admin", test))]
use hyper::Response;
use model::{Error, Result};
#[cfg(any(feature = "scim-admin", test))]
use serde::Serialize;

#[cfg(any(feature = "scim-admin", test))]
const SCIM_CONTENT_TYPE: &str = "application/scim+json; charset=utf-8";

#[cfg(any(feature = "scim-admin", test))]
pub(super) fn service_provider_config() -> Result<Response<Full<Bytes>>> {
    scim_json(
        200,
        &serde_json::json!({
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"],
            "patch": { "supported": true },
            "bulk": { "supported": false, "maxOperations": 0, "maxPayloadSize": 0 },
            "filter": { "supported": true, "maxResults": 128 },
            "changePassword": { "supported": false },
            "sort": { "supported": false },
            "etag": { "supported": false },
            "authenticationSchemes": [{
                "type": "oauthbearertoken",
                "name": "OAuth Bearer Token",
                "description": "Bearer token authentication for SCIM 2.0 provisioning"
            }]
        }),
    )
}

#[cfg(any(feature = "scim-admin", test))]
pub(super) fn resource_types() -> Result<Response<Full<Bytes>>> {
    scim_json(
        200,
        &serde_json::json!({
            "schemas": [SCIM_SCHEMA_LIST],
            "totalResults": 2,
            "Resources": [
                {
                    "schemas": ["urn:ietf:params:scim:schemas:core:2.0:ResourceType"],
                    "id": "User",
                    "name": "User",
                    "endpoint": "/Users",
                    "schema": SCIM_SCHEMA_USER
                },
                {
                    "schemas": ["urn:ietf:params:scim:schemas:core:2.0:ResourceType"],
                    "id": "Group",
                    "name": "Group",
                    "endpoint": "/Groups",
                    "schema": SCIM_SCHEMA_GROUP
                }
            ]
        }),
    )
}

#[cfg(any(feature = "scim-admin", test))]
pub(super) fn schemas() -> Result<Response<Full<Bytes>>> {
    scim_json(
        200,
        &serde_json::json!({
            "schemas": [SCIM_SCHEMA_LIST],
            "totalResults": 2,
            "Resources": [
                { "id": SCIM_SCHEMA_USER, "name": "User" },
                { "id": SCIM_SCHEMA_GROUP, "name": "Group" }
            ]
        }),
    )
}

#[cfg(any(feature = "scim-admin", test))]
pub(super) fn parse_scim_eq_filter(filter: &str) -> Option<(&str, &str)> {
    let (lhs, rhs) = filter.split_once(" eq ")?;
    let val = rhs.trim().strip_prefix('"')?.strip_suffix('"')?;
    Some((lhs.trim(), val))
}

pub(super) fn validate_scim_id(id: &str) -> Result<()> {
    if id.is_empty()
        || id.len() > 64
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(Error::InvalidArgument("invalid SCIM resource id".into()));
    }
    Ok(())
}

#[cfg(any(feature = "scim-admin", test))]
pub(super) fn validate_scim_text(value: &str, max: usize) -> Result<()> {
    if value.is_empty() || value.len() > max || value.chars().any(char::is_control) {
        return Err(Error::InvalidArgument("invalid SCIM string field".into()));
    }
    Ok(())
}

#[cfg(any(feature = "scim-admin", test))]
pub(super) fn scim_empty(status: u16) -> Response<Full<Bytes>> {
    bytes_response(status, None, Bytes::new())
}

#[cfg(any(feature = "scim-admin", test))]
pub(super) fn scim_json(status: u16, value: &impl Serialize) -> Result<Response<Full<Bytes>>> {
    let encoded = serde_json::to_vec(value).map_err(Error::backend)?;
    Ok(bytes_response(
        status,
        Some(SCIM_CONTENT_TYPE),
        Bytes::from(encoded),
    ))
}

#[cfg(any(feature = "scim-admin", test))]
pub(super) enum ScimError {
    DuplicateUser,
    DuplicateGroup,
    #[cfg(feature = "scim-admin")]
    Denial(u16, &'static str),
}

#[cfg(feature = "scim-admin")]
impl crate::Authority {
    pub(crate) fn scim_denial(status: u16, detail: &'static str) -> Response<Full<Bytes>> {
        ScimError::Denial(status, detail).response()
    }
}

#[cfg(any(feature = "scim-admin", test))]
impl ScimError {
    pub(super) fn response(self) -> Response<Full<Bytes>> {
        let (status, detail, scim_type) = match self {
            Self::DuplicateUser => (409, "userName already provisioned", Some("uniqueness")),
            Self::DuplicateGroup => (409, "displayName already provisioned", Some("uniqueness")),
            #[cfg(feature = "scim-admin")]
            Self::Denial(status, detail) => (status, detail, None),
        };
        let mut body = serde_json::json!({
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:Error"],
            "detail": detail,
            "status": status.to_string(),
        });
        if let Some(kind) = scim_type {
            body["scimType"] = kind.into();
        }
        bytes_response(
            status,
            Some(SCIM_CONTENT_TYPE),
            Bytes::from(body.to_string()),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::BodyExt;
    use serde::ser;

    async fn read_body(response: Response<Full<Bytes>>) -> Bytes {
        response
            .into_body()
            .collect()
            .await
            .expect("collect full body")
            .to_bytes()
    }

    fn assert_security_headers(headers: &http::HeaderMap) {
        assert_eq!(
            headers.get(http::header::CACHE_CONTROL),
            Some(&http::HeaderValue::from_static("no-store"))
        );
        assert_eq!(
            headers.get(http::header::X_CONTENT_TYPE_OPTIONS),
            Some(&http::HeaderValue::from_static("nosniff"))
        );
    }

    #[tokio::test]
    async fn scim_json_preserves_status_mime_security_headers_and_payload() {
        let response = resource_types().expect("resource types response");
        assert_eq!(response.status(), http::StatusCode::OK);
        assert_eq!(
            response.headers().get(http::header::CONTENT_TYPE),
            Some(&http::HeaderValue::from_static(SCIM_CONTENT_TYPE))
        );
        assert_security_headers(response.headers());

        let body = read_body(response).await;
        let parsed: serde_json::Value = serde_json::from_slice(&body).expect("valid SCIM JSON");
        assert_eq!(parsed["schemas"], serde_json::json!([SCIM_SCHEMA_LIST]));
        assert_eq!(parsed["totalResults"], 2);
        assert_eq!(parsed["Resources"].as_array().map(Vec::len), Some(2));
    }

    #[tokio::test]
    async fn scim_error_and_created_statuses_use_scim_mime_and_wire_headers() {
        let created = scim_json(201, &serde_json::json!({ "id": "u-1" })).expect("201 response");
        assert_eq!(created.status(), http::StatusCode::CREATED);
        assert_eq!(
            created.headers().get(http::header::CONTENT_TYPE),
            Some(&http::HeaderValue::from_static(SCIM_CONTENT_TYPE))
        );
        assert_security_headers(created.headers());
        let created_body: serde_json::Value =
            serde_json::from_slice(&read_body(created).await).expect("valid created JSON");
        assert_eq!(created_body["id"], "u-1");

        let err = ScimError::DuplicateUser.response();
        assert_eq!(err.status(), http::StatusCode::CONFLICT);
        assert_eq!(
            err.headers().get(http::header::CONTENT_TYPE),
            Some(&http::HeaderValue::from_static(SCIM_CONTENT_TYPE))
        );
        assert_security_headers(err.headers());
        let err_body: serde_json::Value =
            serde_json::from_slice(&read_body(err).await).expect("valid error JSON");
        assert_eq!(err_body["status"], "409");
        assert_eq!(err_body["scimType"], "uniqueness");
        assert_eq!(err_body["detail"], "userName already provisioned");
    }

    #[tokio::test]
    async fn scim_empty_preserves_no_content_without_content_type_header() {
        let response = scim_empty(204);
        assert_eq!(response.status(), http::StatusCode::NO_CONTENT);
        assert!(response.headers().get(http::header::CONTENT_TYPE).is_none());
        assert_security_headers(response.headers());
        assert!(read_body(response).await.is_empty());
    }

    #[tokio::test]
    async fn invalid_status_fails_closed_via_wire_bytes_response() {
        let empty = scim_empty(0);
        assert_eq!(empty.status(), http::StatusCode::INTERNAL_SERVER_ERROR);
        assert!(empty.headers().get(http::header::CONTENT_TYPE).is_none());
        assert_security_headers(empty.headers());
        assert!(read_body(empty).await.is_empty());

        let json_resp = scim_json(1000, &serde_json::json!({ "ok": false })).expect("1000 status");
        assert_eq!(json_resp.status(), http::StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(
            json_resp.headers().get(http::header::CONTENT_TYPE),
            Some(&http::HeaderValue::from_static(SCIM_CONTENT_TYPE))
        );
        assert_security_headers(json_resp.headers());
    }

    #[test]
    fn scim_json_propagates_serialization_failure() {
        struct FailingSerialize;

        impl Serialize for FailingSerialize {
            fn serialize<S>(&self, _serializer: S) -> std::result::Result<S::Ok, S::Error>
            where
                S: serde::Serializer,
            {
                Err(ser::Error::custom("intentional serialization failure"))
            }
        }

        let err = scim_json(200, &FailingSerialize).expect_err("serialization error must fail");
        assert!(
            matches!(err, Error::Backend(_)),
            "expected Backend error, got {err:?}"
        );
    }
    #[cfg(feature = "scim-admin")]
    mod dispatcher {
        use super::*;
        use crate::{
            Authority, ScimConfig,
            http::front_door::FrontDoorTransport,
            test_support::{CountingMemTable, loopback_cfg},
        };
        use hyper::{Method, Request};
        use serde_json::{Value, json};
        use std::{
            net::{IpAddr, Ipv4Addr},
            sync::{Arc, atomic::Ordering},
        };

        const TOKEN: &str = "fixture-provisioner-secret";
        const LOCAL: FrontDoorTransport =
            FrontDoorTransport::direct_plaintext(IpAddr::V4(Ipv4Addr::LOCALHOST));

        async fn fixture() -> (Arc<Authority>, Arc<CountingMemTable>) {
            let table = Arc::new(CountingMemTable::default());
            let mut cfg = loopback_cfg();
            cfg.providers.scim = ScimConfig {
                enabled: true,
                static_bearer_token: Some(zeroize::Zeroizing::new(TOKEN.into())),
                ..ScimConfig::new()
            };
            let auth = Authority::new(table.into_client(), cfg)
                .await
                .expect("authority");
            (auth, table)
        }

        fn request(method: Method, path: &str, body: impl Into<Bytes>) -> Request<Full<Bytes>> {
            Request::builder()
                .method(method)
                .uri(path)
                .header("authorization", format!("Bearer {TOKEN}"))
                .body(Full::new(body.into()))
                .expect("request")
        }

        async fn check(response: Response<Full<Bytes>>, status: u16, detail: &str) {
            assert_eq!(response.status().as_u16(), status);
            assert_security_headers(response.headers());
            assert_eq!(
                response.headers()["content-type"],
                "application/scim+json; charset=utf-8"
            );
            assert!(!response.headers().contains_key("www-authenticate"));
            assert!(!response.headers().contains_key("retry-after"));
            let mut expected = json!({
                "schemas": ["urn:ietf:params:scim:api:messages:2.0:Error"],
                "status": status.to_string(),
                "detail": detail,
            });
            if status == 409 {
                expected["scimType"] = json!("uniqueness");
            }
            let actual: Value =
                serde_json::from_slice(&read_body(response).await).expect("error JSON");
            assert_eq!(actual, expected);
        }

        #[tokio::test]
        async fn guard_order_and_non_scim_framing() {
            let (auth, _) = fixture().await;
            for path in ["/scim/v2/Users", "/scim/v2/Groups"] {
                let oversized = || request(Method::POST, path, vec![0; 65537]);
                let slots = auth
                    .http_slots
                    .try_acquire_many(auth.http_slots.available_permits() as u32)
                    .expect("reserve admission");
                check(
                    auth.handle_buffered_http_request(oversized(), FrontDoorTransport::default())
                        .await,
                    503,
                    "busy",
                )
                .await;
                drop(slots);
                check(
                    auth.handle_buffered_http_request(oversized(), FrontDoorTransport::default())
                        .await,
                    403,
                    "untrusted transport",
                )
                .await;
                check(
                    auth.handle_buffered_http_request(oversized(), LOCAL).await,
                    400,
                    "request denied",
                )
                .await;
                let mut denied = request(Method::POST, path, "private malformed input");
                denied.headers_mut().remove("authorization");
                check(
                    auth.handle_buffered_http_request(denied, LOCAL).await,
                    401,
                    "request denied",
                )
                .await;
            }
            let control = request(Method::GET, "/auth/v1/static-keys", "");
            let response = auth
                .handle_buffered_http_request(control, FrontDoorTransport::default())
                .await;
            assert_eq!(response.status(), 403);
            assert!(!response.headers().contains_key("content-type"));
            assert_eq!(read_body(response).await, "untrusted transport");
        }

        #[tokio::test]
        async fn resources_preserve_success_and_redact_failures() {
            let (auth, table) = fixture().await;
            let send = async |method, path: &str, body: &str| {
                auth.handle_buffered_http_request(request(method, path, body.to_owned()), LOCAL)
                    .await
            };
            for (path, field) in [
                ("/scim/v2/Users", "userName"),
                ("/scim/v2/Groups", "displayName"),
            ] {
                check(
                    send(Method::GET, &format!("{path}?a=1&a=2"), "").await,
                    400,
                    "request denied",
                )
                .await;
                check(
                    send(Method::POST, path, "private payload").await,
                    400,
                    "request denied",
                )
                .await;
                check(
                    send(Method::GET, &format!("{path}/missing"), "").await,
                    404,
                    "request denied",
                )
                .await;
                let name = "custom-larch-7402";
                let body = json!({(field): name}).to_string();
                table.fail_next_write.store(true, Ordering::Release);
                check(
                    send(Method::POST, path, &body).await,
                    503,
                    "service unavailable",
                )
                .await;
                let created = send(Method::POST, path, &body).await;
                assert_eq!(created.status(), 201);
                assert_eq!(created.headers()["content-type"], SCIM_CONTENT_TYPE);
                let resource: Value =
                    serde_json::from_slice(&read_body(created).await).expect("created resource");
                assert_eq!(resource[field], name);
                let id = resource["id"].as_str().expect("resource id");
                check(
                    send(Method::POST, path, &body).await,
                    409,
                    &format!("{field} already provisioned"),
                )
                .await;
                check(
                    send(
                        Method::PATCH,
                        &format!("{path}/{id}"),
                        r#"{"schemas":["private"],"Operations":[]}"#,
                    )
                    .await,
                    400,
                    "request denied",
                )
                .await;
            }
        }
    }
}
