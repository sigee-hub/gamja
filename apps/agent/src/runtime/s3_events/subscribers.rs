//! Deliver committed object events to the Function gateway over peer mTLS.

pub use contracts::s3_events::FunctionS3EventInvocation as FunctionInvocation;

use arc_swap::ArcSwapOption;
use bytes::Bytes;
use contracts::s3_events::FUNCTION_S3_EVENT_INVOKE_PATH;
use gateway_kit::http::{ClusterHttpClient, ClusterHttpClientConfig, ClusterTlsSlot};
use http::{Method, Request, StatusCode, Uri, header::CONTENT_TYPE};
use http_body_util::Full;
use model::{Error, Result};
use std::{sync::Arc, time::Duration};
use transport::http_client::parse_http_url;

/// Returning an error leaves the durable cursor unadvanced so delivery can retry.
pub trait FunctionEventInvoker: Send + Sync {
    fn invoke(&self, invocation: FunctionInvocation) -> Result<()>;
}

pub struct HttpFunctionEventInvoker {
    endpoint: Uri,
    client: ClusterHttpClient,
    tokio_rt: ArcSwapOption<tokio::runtime::Handle>,
}

impl HttpFunctionEventInvoker {
    pub fn new(endpoint_url: &str, tls: Option<ClusterTlsSlot>) -> Result<Self> {
        let endpoint = parse_http_url(endpoint_url.trim().trim_end_matches('/'))
            .map_err(|error| Error::invalid_input("invalid s3_function_endpoint", error))?;
        let uri = format!("{}{}", endpoint.origin, FUNCTION_S3_EVENT_INVOKE_PATH)
            .parse()
            .map_err(|_| Error::InvalidArgument("invalid s3_function_endpoint".into()))?;
        let client = ClusterHttpClient::new(
            tls,
            ClusterHttpClientConfig {
                request_timeout: Duration::from_secs(5),
                max_response_bytes: 64 * 1024,
                ..Default::default()
            },
        );
        if !client.is_mtls() {
            return Err(Error::Unauthorized);
        }
        client.check_endpoint(&uri)?;
        Ok(Self {
            endpoint: uri,
            client,
            tokio_rt: ArcSwapOption::empty(),
        })
    }

    pub fn attach_tokio_handle(&self, handle: tokio::runtime::Handle) {
        self.tokio_rt.store(Some(Arc::new(handle)));
    }
}

impl FunctionEventInvoker for HttpFunctionEventInvoker {
    fn invoke(&self, invocation: FunctionInvocation) -> Result<()> {
        let body = serde_json::to_vec(&invocation).map_err(Error::backend)?;
        let req = Request::builder()
            .method(Method::POST)
            .uri(self.endpoint.clone())
            .header(CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from(body)))
            .map_err(Error::backend)?;
        let handle = self.tokio_rt.load_full().ok_or_else(|| {
            Error::Conflict("agent Tokio runtime handle not attached for Function dispatch".into())
        })?;
        let response = handle.block_on(self.client.send(req))?;
        if response.status() != StatusCode::ACCEPTED {
            return Err(Error::backend_message(format!(
                "Function rejected S3 event invocation with HTTP {}",
                response.status().as_u16()
            )));
        }
        Ok(())
    }
}
