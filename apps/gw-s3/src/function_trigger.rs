//! HTTP adapter for [`s3::notification::FunctionEventDispatcher`] targeting `gw-function`
//! exclusively for `PutBucketNotificationConfiguration` destination validation (`DryRun`).
//!
//! Runtime S3 -> Function event delivery is owned by `gamja-agent`'s durable commit-time
//! outbox dispatcher (`\x82s3evt/`).

use async_trait::async_trait;
use auth::{
    Authority,
    authz::{ServiceInvocationClaims, sign_service_invocation_headers},
};
use bytes::Bytes;
use gateway_kit::http::{ClusterHttpClient, ClusterHttpClientConfig, ClusterTlsSlot};
use http::{
    HeaderMap, HeaderName, HeaderValue, Method,
    header::{CONTENT_TYPE, HOST},
};
use model::{Error, Result, encoding::uri_encode, time::now_secs};
use s3::notification::FunctionEventDispatcher;
use std::{sync::Arc, time::Duration};
use transport::http_client::{HttpRequest, ParsedUrl, parse_http_url};

const S3_SERVICE_PRINCIPAL: &str = "s3.amazonaws.com";
const X_AMZ_INVOCATION_TYPE: &str = "x-amz-invocation-type";
const DEFAULT_VALIDATE_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_RESPONSE_BYTES: usize = 64 * 1024;

struct ValidateClient {
    endpoint: ParsedUrl,
    client: ClusterHttpClient,
    authority: Arc<Authority>,
    validate_timeout: Duration,
}

/// Validation-only HTTP adapter calling `gw-function` with `X-Amz-Invocation-Type: DryRun`
/// signed as service principal `s3.amazonaws.com` on `PutBucketNotificationConfiguration`.
#[derive(Clone)]
pub struct HttpFunctionEventDispatcher {
    inner: Arc<ValidateClient>,
}

impl HttpFunctionEventDispatcher {
    pub fn new(
        endpoint_url: &str,
        authority: Arc<Authority>,
        tls: Option<ClusterTlsSlot>,
    ) -> Result<Self> {
        let trimmed = endpoint_url.trim().trim_end_matches('/');
        let endpoint = parse_http_url(trimmed).map_err(|e| {
            Error::InvalidArgument(format!("invalid function_endpoint: {e}").into())
        })?;
        let client = ClusterHttpClient::new(tls, ClusterHttpClientConfig::default());
        let probe: http::Uri = format!("{}/", endpoint.origin)
            .parse()
            .map_err(|_| Error::InvalidArgument("invalid function_endpoint".into()))?;
        client.check_endpoint(&probe)?;
        Ok(Self {
            inner: Arc::new(ValidateClient {
                endpoint,
                client,
                authority,
                validate_timeout: DEFAULT_VALIDATE_TIMEOUT,
            }),
        })
    }
}

impl ValidateClient {
    fn build_request(
        &self,
        function_arn: &str,
        invocation_type: &str,
        source_bucket_arn: &str,
        source_namespace: &str,
        body: Bytes,
        timeout: Duration,
    ) -> std::result::Result<HttpRequest, String> {
        let encoded_arn = uri_encode(function_arn.as_bytes());
        let path = format!("/2015-03-31/functions/{encoded_arn}/invocations");
        let url = format!("{}{}", self.endpoint.origin, path);
        let claims = ServiceInvocationClaims {
            service_principal: S3_SERVICE_PRINCIPAL.to_owned(),
            source_arn: source_bucket_arn.to_owned(),
            source_account: source_namespace.to_owned(),
        };
        let signed = sign_service_invocation_headers(
            &self.authority,
            "POST",
            &path,
            invocation_type,
            &claims,
            &body,
            now_secs(),
        )
        .map_err(|e| e.to_string())?;

        let mut headers = HeaderMap::new();
        headers.insert(
            HOST,
            HeaderValue::from_str(&self.endpoint.authority).map_err(|e| e.to_string())?,
        );
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        headers.insert(
            HeaderName::from_static(X_AMZ_INVOCATION_TYPE),
            HeaderValue::from_str(invocation_type).map_err(|e| e.to_string())?,
        );
        for (name, val) in signed {
            headers.insert(
                HeaderName::from_static(name),
                HeaderValue::from_str(&val).map_err(|e| e.to_string())?,
            );
        }
        Ok(HttpRequest {
            method: Method::POST,
            url,
            headers,
            body,
            timeout: Some(timeout),
            max_response_bytes: Some(MAX_RESPONSE_BYTES),
        })
    }
}

#[async_trait]
impl FunctionEventDispatcher for HttpFunctionEventDispatcher {
    async fn validate_s3_trigger(
        &self,
        function_arn: &str,
        source_bucket_arn: &str,
        source_namespace: &str,
    ) -> std::result::Result<(), String> {
        let req = self.inner.build_request(
            function_arn,
            "DryRun",
            source_bucket_arn,
            source_namespace,
            Bytes::from_static(b"{}"),
            self.inner.validate_timeout,
        )?;
        let resp = self
            .inner
            .client
            .send_signed(req)
            .await
            .map_err(|e| format!("failed to contact gw-function for validation: {e}"))?;
        if resp.status.is_success() {
            Ok(())
        } else {
            Err(format!(
                "gw-function rejected S3 trigger validation with HTTP {}",
                resp.status.as_u16()
            ))
        }
    }
}

#[cfg(test)]
mod tests;
