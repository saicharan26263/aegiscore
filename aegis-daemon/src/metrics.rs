//! Metrics Server - Prometheus metrics endpoint

use axum::{
    routing::get,
    Router,
};
use metrics_exporter_prometheus::{PrometheusBuilder, PrometheusHandle};
use std::net::SocketAddr;
use tokio::task::JoinHandle;
use tracing::{info, warn};

pub struct MetricsServer {
    handle: PrometheusHandle,
    server_handle: Option<JoinHandle<()>>,
}

impl MetricsServer {
    pub async fn new(addr: SocketAddr) -> anyhow::Result<Self> {
        let builder = PrometheusBuilder::new();
        let handle = builder
            .install_recorder()
            .map_err(|e| anyhow::anyhow!("Failed to install Prometheus recorder: {}", e))?;

        let h = handle.clone();
        let app = Router::new().route("/metrics", get(move || async move { h.render() }));

        let server_handle = match tokio::net::TcpListener::bind(addr).await {
            Ok(listener) => {
                info!("Metrics server listening on {}", addr);
                Some(tokio::spawn(async move {
                    if let Err(e) = axum::serve(listener, app).await {
                        warn!("Metrics server exited: {}", e);
                    }
                }))
            }
            Err(e) => {
                warn!("Metrics server failed to bind on {}: {}; continuing without dedicated metrics listener", addr, e);
                None
            }
        };

        Ok(Self {
            handle,
            server_handle,
        })
    }

    pub fn handle(&self) -> PrometheusHandle {
        self.handle.clone()
    }

    pub fn render(&self) -> String {
        self.handle.render()
    }

    pub async fn shutdown(&mut self) -> anyhow::Result<()> {
        if let Some(handle) = self.server_handle.take() {
            handle.abort();
        }
        Ok(())
    }
}