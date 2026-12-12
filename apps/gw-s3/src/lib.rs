#![forbid(unsafe_code)]
//! Stateless `gamja-gw-s3` S3 HTTP gateway (`:9000` HTTP + `:9090` probes/metrics).
//!
//! Connects remotely to `gamja-agent:7000` via `transport::bootstrap` (`GAMJA_CONTROLLER`+
//! `GAMJA_JOIN_TOKEN` or direct `GAMJA_AGENT`), with ZERO `pool`/`volume`/`kv`/`filesystem` deps.

mod branch;
pub mod config;
pub mod function_trigger;
mod gateway;
pub mod kms;
mod notification;
mod shield_auth;

pub use config::S3GatewayConfig;
pub use gateway::S3GatewayNode;

use gateway_kit::{AsyncGateway, CliSpec, GatewayConfig, GatewayRuntime};
use model::Result;
use std::{ffi::OsString, net::SocketAddr, path::Path, pin::Pin};

impl GatewayConfig for S3GatewayConfig {
    fn read(path: &Path) -> Result<Self> {
        Self::read(path)
    }

    fn from_env() -> Result<Self> {
        Self::from_env()
    }

    fn validate(&self) -> Result<()> {
        self.validate()
    }
}

const CLI_SPEC: CliSpec = CliSpec::new(
    "gamja-gw-s3",
    "usage: gamja-gw-s3 <serve [config.toml] | check-config [config.toml] | probe <url>>",
)
.with_subcommand_usages(
    "usage: gamja-gw-s3 serve [config.toml]",
    "usage: gamja-gw-s3 check-config [config.toml]",
    "usage: gamja-gw-s3 probe <http://127.0.0.1:9090/readyz|livez>",
);

/// Execute the `gamja-gw-s3` CLI (`serve [config.toml]` | `check-config [config.toml]` | `probe <url>`).
pub fn run(args: &[OsString]) -> Result<()> {
    gateway_kit::run_cli(
        &CLI_SPEC,
        args,
        gateway_kit::serve_async_gateway::<S3GatewayNode>,
    )
}

impl AsyncGateway for S3GatewayNode {
    type Config = S3GatewayConfig;
    const SERVICE_NAME: &'static str = "gamja-gw-s3";
    const ENDPOINT_LABEL: &'static str = "s3";

    fn runtime(config: &S3GatewayConfig) -> GatewayRuntime {
        config.runtime.into_runtime()
    }

    fn start(config: S3GatewayConfig) -> impl std::future::Future<Output = Result<Self>> + Send {
        Self::start(config)
    }

    fn endpoint_addr(&self) -> SocketAddr {
        self.s3_addr()
    }

    fn metrics_addr(&self) -> Option<SocketAddr> {
        self.metrics_addr()
    }

    fn exit_future(&mut self) -> Pin<Box<dyn std::future::Future<Output = Result<()>> + Send>> {
        self.exit_future()
    }

    fn shutdown(self) -> impl std::future::Future<Output = Result<()>> + Send {
        self.shutdown()
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::disallowed_methods,
    clippy::disallowed_types
)]
#[path = "../tests/suite/mod.rs"]
mod integration_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runtime_for_config_selects_multithread() {
        for (override_n, check) in [(None, 1usize), (Some(5), 5)] {
            let mut cfg = S3GatewayConfig::default();
            cfg.runtime.io_worker_threads = override_n;
            assert!(matches!(
                S3GatewayNode::runtime(&cfg),
                GatewayRuntime::MultiThread { worker_threads, max_blocking_workers: Some(_), .. }
                    if override_n.map_or(worker_threads >= check, |_| worker_threads == check)
            ));
        }
    }
}
