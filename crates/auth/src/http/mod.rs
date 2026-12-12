//! Bounded HTTP/1 management, OIDC/SAML/SCIM, static-key, STS, and WebDAV endpoint.
//! Embedding gateways resolve the client [`front_door::FrontDoorTransport`] (forwarded headers are
//! trusted only from verified `PeerRole::Edge` mTLS peers via `gateway_kit::http::forwarded`);
//! the standalone [`Authority::serve`] listener is loopback-only plaintext.
//!
//! All `/console/*` and `/console/api/*` Console UI & user-storage handlers live in `apps/console`
//! so stateless gateways (`gw-s3`, `gw-table`, `gw-sqs`, `gw-rdb`, `gw-registry`, `gw-webdav`,
//! `id-vault`) never compile or link Console UI/storage routing code.

mod denial;
pub mod front_door;
#[cfg(test)]
mod proxy_tests;
pub mod role_session;
mod routes;
#[cfg(feature = "scim-admin")]
pub use routes::scim_admin::{SCIM_TOKENS_PATH, SCIM_TOKENS_REVOKE_PATH, SCIM_USERS_STATUS_PATH};
mod webdav;
pub mod wire;

pub use contracts::console;
pub use denial::{QUARANTINE_STATUS, gateway_denial, quarantine_denial};
#[cfg(any(feature = "scim-admin", test))]
pub(crate) use wire::form;
pub(crate) use wire::iso8601;
pub use wire::text_plain_response;

use crate::Authority;
use bytes::Bytes;
use front_door::FrontDoorTransport;
use http_body_util::{BodyExt, Full, combinators::UnsyncBoxBody};
use hyper::{Request, Response, body::Incoming, service::service_fn};
use hyper_util::rt::TokioIo;
use model::{Error, Result};
use std::{
    convert::Infallible,
    io,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::{
    net::TcpListener,
    sync::{Semaphore, watch},
    task::JoinHandle,
};
#[cfg(feature = "scim-admin")]
use wire::body;
use wire::{json, request_cookie, text};

/// Boxed streaming HTTP response body returned by [`Authority::handle_http_request`].
pub type HttpReply = Response<UnsyncBoxBody<Bytes, io::Error>>;

/// Convert a buffered `Response<Full<Bytes>>` into a boxed [`HttpReply`].
pub fn boxed_reply(response: Response<Full<Bytes>>) -> HttpReply {
    response.map(|b| b.map_err(|never| match never {}).boxed_unsync())
}

/// Matches the WebDAV mount and its descendants on a URI path.
pub fn is_dav_path(path: &str) -> bool {
    path == "/dav" || path.starts_with("/dav/")
}

pub struct RunningServer {
    address: SocketAddr,
    stop: watch::Sender<bool>,
    task: JoinHandle<Result<()>>,
}
impl RunningServer {
    pub fn local_addr(&self) -> SocketAddr {
        self.address
    }
    pub async fn shutdown(self) -> Result<()> {
        let _ = self.stop.send(true);
        self.task
            .await
            .map_err(|_| Error::ResourceExhausted("authority listener failed".into()))?
    }
}
#[derive(Clone, Copy)]
enum BufferedRoute {
    Auth,
    #[cfg(feature = "scim-admin")]
    Scim,
}

impl BufferedRoute {
    fn classify(_path: &str) -> Self {
        #[cfg(feature = "scim-admin")]
        if _path.starts_with("/scim/v2/") {
            return Self::Scim;
        }
        Self::Auth
    }

    fn denial(self, status: u16, detail: &'static str) -> Response<Full<Bytes>> {
        match self {
            Self::Auth => text(status, detail),
            #[cfg(feature = "scim-admin")]
            Self::Scim => Authority::scim_denial(status, detail),
        }
    }
}

impl Authority {
    pub async fn serve(self: Arc<Self>, address: SocketAddr) -> Result<RunningServer> {
        self.serve_with_shutdown_timeout(address, Duration::from_secs(10))
            .await
    }
    pub async fn serve_with_shutdown_timeout(
        self: Arc<Self>,
        address: SocketAddr,
        shutdown_timeout: Duration,
    ) -> Result<RunningServer> {
        if !address.ip().is_loopback() {
            return Err(Error::InvalidArgument(
                "standalone authority listener is loopback-only; serve it behind gamja-edge mTLS"
                    .into(),
            ));
        }
        let listener = TcpListener::bind(address).await.map_err(Error::backend)?;
        let address = listener.local_addr().map_err(Error::backend)?;
        let (stop, mut stopping) = watch::channel(false);
        let slots = Arc::new(Semaphore::new(32));
        let task = tokio::spawn(async move {
            let mut tasks = tokio::task::JoinSet::new();
            loop {
                tokio::select! {
                    _ = transport::wait_for_shutdown_signal(&mut stopping) => break,
                    (stream, peer) = streaming::net::accept_resilient(&listener), if tasks.len() < 32 => {
                        let Ok(permit) = slots.clone().try_acquire_owned() else { continue };
                        let authority = self.clone();
                        let mut connection_stop = stopping.clone();
                        tasks.spawn(async move {
                            let _permit = permit;
                            let service = service_fn(move |request| {
                                let authority = authority.clone();
                                async move {
                                    Ok::<_, Infallible>(
                                        authority
                                            .handle_http_request(
                                                request,
                                                FrontDoorTransport::direct_plaintext(peer.ip()),
                                            )
                                            .await,
                                    )
                                }
                            });
                            let builder = transport::hardened_http1_api_builder();
                            let connection = builder.serve_connection(TokioIo::new(stream), service);
                            tokio::pin!(connection);
                            tokio::select! {
                                _ = tokio::time::sleep(Duration::from_secs(600)) => {},
                                _ = connection.as_mut() => {},
                                _ = transport::wait_for_shutdown_signal(&mut connection_stop) => {
                                    connection.as_mut().graceful_shutdown();
                                    let _ = tokio::time::timeout(shutdown_timeout, connection.as_mut()).await;
                                },
                            }
                        });
                    },
                    Some(_) = tasks.join_next(), if !tasks.is_empty() => {},
                }
            }
            while tasks.join_next().await.is_some() {}
            Ok(())
        });
        Ok(RunningServer {
            address,
            stop,
            task,
        })
    }
    fn request_timeout(path: &str) -> Duration {
        if is_dav_path(path) {
            Duration::from_secs(600)
        } else {
            Duration::from_secs(10)
        }
    }

    /// Dispatch a single HTTP/1.1 request in-process with identical transport, admission,
    /// per-route deadline, CSRF, Origin, IAM, and security-header semantics as [`Self::serve`].
    /// `transport` is the caller-resolved client transport; it must be HTTPS or loopback.
    pub async fn handle_http_request(
        &self,
        request: Request<Incoming>,
        transport: FrontDoorTransport,
    ) -> HttpReply {
        if is_dav_path(request.uri().path()) {
            return self.handle_dav_request(request, transport).await;
        }
        boxed_reply(self.handle_buffered(request, transport).await)
    }

    /// Serve one WebDAV protocol request (`/dav` and descendants) for an embedding WebDAV gateway:
    /// `dav1_` credential or console-session cookie verification, then the mounted
    /// [`crate::webdav::Service`]. Never dispatches an auth front-door route; every other path
    /// fails closed with `404` so the gateway cannot be used as an auth HTTP front door.
    pub async fn handle_dav_request(
        &self,
        request: Request<Incoming>,
        transport: FrontDoorTransport,
    ) -> HttpReply {
        if !is_dav_path(request.uri().path()) {
            return boxed_reply(text(404, "not found"));
        }
        let timeout = Self::request_timeout(request.uri().path());
        tokio::time::timeout(timeout, self.dav_response(request, transport))
            .await
            .unwrap_or_else(|_| boxed_reply(text(503, "request deadline exceeded")))
    }

    /// Dispatch a buffered in-process HTTP request directly through [`Authority`].
    pub async fn handle_buffered_http_request(
        &self,
        request: Request<Full<Bytes>>,
        transport: FrontDoorTransport,
    ) -> Response<Full<Bytes>> {
        self.handle_buffered(request, transport).await
    }

    async fn handle_buffered<B>(
        &self,
        request: Request<B>,
        transport: FrontDoorTransport,
    ) -> Response<Full<Bytes>>
    where
        B: BodyExt<Data = Bytes> + Send + Sync + Unpin + 'static,
        B::Error: std::error::Error + Send + Sync + 'static,
    {
        let path = request.uri().path();
        let route = BufferedRoute::classify(path);
        tokio::time::timeout(
            Self::request_timeout(path),
            self.dispatch_buffered(request, transport, route),
        )
        .await
        .unwrap_or_else(|_| route.denial(503, "request deadline exceeded"))
    }

    async fn dispatch_buffered<B>(
        &self,
        request: Request<B>,
        transport: FrontDoorTransport,
        route: BufferedRoute,
    ) -> Response<Full<Bytes>>
    where
        B: BodyExt<Data = Bytes> + Send + Sync + Unpin + 'static,
        B::Error: std::error::Error + Send + Sync + 'static,
    {
        let Ok(_permit) = self.http_slots.clone().try_acquire_owned() else {
            return route.denial(503, "busy");
        };
        let Ok(transport) = transport.require_https_or_loopback(true) else {
            return route.denial(403, "untrusted transport");
        };
        let peer = transport
            .source_ip
            .unwrap_or(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED));
        let result = match route {
            BufferedRoute::Auth => self.route(request, peer).await,
            #[cfg(feature = "scim-admin")]
            BufferedRoute::Scim => self.handle_scim_http(request).await,
        };
        match result {
            Ok(response) => response,
            Err(error) => {
                let (status, message) = gateway_denial(&error);
                route.denial(status, message)
            }
        }
    }

    async fn route<B>(&self, request: Request<B>, peer: IpAddr) -> Result<Response<Full<Bytes>>>
    where
        B: BodyExt<Data = Bytes> + Send + Sync + Unpin + 'static,
        B::Error: std::error::Error + Send + Sync + 'static,
    {
        let method = request.method().clone();
        let path = request.uri().path().to_owned();
        let cookie = request_cookie(&request, contracts::headers::CONSOLE_SESSION_COOKIE)
            .unwrap_or_default();
        let pending = request_cookie(&request, "gamja_oidc_pending").unwrap_or_default();
        let saml_pending = request_cookie(&request, "gamja_saml_pending").unwrap_or_default();
        let csrf = front_door::single_header(request.headers(), "x-csrf-token")
            .unwrap_or("")
            .to_owned();
        let query = request.uri().query().unwrap_or("").to_owned();
        let console_navigation = self.config.network.console_redirect_enabled
            && front_door::single_header(request.headers(), "accept")
                .is_some_and(|v| v.contains("text/html"));
        validate_http_route_request(&method, &path, &query, &request, &self.config)?;

        if method == http::Method::POST && path == "/auth/dav/credentials" {
            return self.dav_credentials_response(request, &cookie, &csrf).await;
        }
        if path == "/auth/v1/static-keys" || path.starts_with("/auth/v1/static-keys/") {
            return self
                .handle_static_key_route(&method, &path, &cookie, &csrf, request)
                .await;
        }
        self.handle_auth_route(
            request,
            routes::AuthRouteContext {
                peer,
                method: &method,
                path: &path,
                query: &query,
                cookie: &cookie,
                pending: &pending,
                saml_pending: &saml_pending,
                csrf: &csrf,
                console_navigation,
            },
        )
        .await
    }

    #[cfg(feature = "scim-admin")]
    async fn handle_scim_http<B>(&self, request: Request<B>) -> Result<Response<Full<Bytes>>>
    where
        B: BodyExt<Data = Bytes> + Send + Sync + Unpin + 'static,
        B::Error: std::error::Error + Send + Sync + 'static,
    {
        let method = request.method().clone();
        let path = request.uri().path().to_owned();
        let auth_header =
            front_door::single_header(request.headers(), "authorization").map(str::to_owned);
        let query = request.uri().query().unwrap_or("").to_owned();
        let body_bytes = if matches!(
            method,
            http::Method::POST | http::Method::PUT | http::Method::PATCH
        ) {
            body(request).await?
        } else {
            Bytes::new()
        };
        self.handle_scim(&method, &path, &query, auth_header.as_deref(), &body_bytes)
            .await
    }
}

fn validate_http_route_request<B>(
    method: &http::Method,
    path: &str,
    query: &str,
    request: &Request<B>,
    config: &crate::Config,
) -> Result<()> {
    if query.len() > 8192 {
        return Err(Error::InvalidArgument("query too long".into()));
    }
    let static_key_mutation = matches!(*method, http::Method::PATCH | http::Method::DELETE)
        && (path == "/auth/v1/static-keys" || path.starts_with("/auth/v1/static-keys/"));
    let authz_mutation = matches!(
        *method,
        http::Method::POST | http::Method::PUT | http::Method::PATCH | http::Method::DELETE
    ) && path.starts_with("/auth/v1/authz/")
        && !request.headers().contains_key("authorization");
    if ((*method == http::Method::POST && !path.starts_with("/auth/v1/authz/"))
        || static_key_mutation
        || authz_mutation)
        && path != "/auth/saml/acs"
        && !(path == "/auth/dav/credentials" && request.headers().contains_key("authorization"))
        && path.starts_with("/auth/")
    {
        let origin_guard = front_door::CsrfOriginGuard::new(
            &config.network.public_origin.origin().ascii_serialization(),
        )?;
        origin_guard.verify_origin(request.headers())?;
    }
    Ok(())
}
