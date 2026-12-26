//! WAF Integration Module for AegisCore Daemon

use serde::{Deserialize, Serialize};

use aegis_common::{Decision, DecisionTarget, DecisionScope, DecisionSource, SecurityEvent, EventCategory};
use aegis_waf::WafEngine;
use anyhow::Result;
use std::sync::Arc;
use tokio::sync::mpsc;
use uuid::Uuid;

/// WAF Manager that integrates with the detection engine
pub struct WafManager {
    engine: WafEngine,
    decision_tx: mpsc::Sender<Decision>,
    stats: Arc<WafStats>,
}

#[derive(Debug, Default)]
pub struct WafStats {
    pub requests_inspected: std::sync::atomic::AtomicU64,
    pub requests_blocked: std::sync::atomic::AtomicU64,
    pub rules_triggered: std::sync::atomic::AtomicU64,
}

impl WafManager {
    pub fn new(decision_tx: mpsc::Sender<Decision>) -> Self {
        Self {
            engine: WafEngine::new(),
            decision_tx,
            stats: Arc::new(WafStats::default()),
        }
    }

    pub async fn start(&self) -> Result<()> {
        tracing::info!("WAF manager started");
        Ok(())
    }

    /// Inspect an HTTP security event and return a WAF match if malicious
    pub fn inspect_http_event(&self, event: &SecurityEvent) -> Option<aegis_waf::WafMatch> {
        self.stats.requests_inspected.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let m = self.engine.inspect_request(event);
        if m.is_some() {
            self.stats.rules_triggered.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            self.stats.requests_blocked.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        m
    }

    /// Process an HTTP security event through WAF rules
    pub async fn process_http_event(&self, event: &SecurityEvent) -> Result<()> {
        if !matches!(event.category, EventCategory::WebAttack) {
            return Ok(());
        }

        if let Some(waf_match) = self.inspect_http_event(event) {
            // Create decision based on WAF match
            let target = event.extracted.source_ip
                .map(|ip| DecisionTarget::Ip { ip })
                .unwrap_or_else(|| DecisionTarget::Ip { ip: "0.0.0.0".parse().unwrap() });

            let mut metadata = std::collections::HashMap::new();
            if let aegis_common::EventPayload::HttpRequest(req) = &event.payload {
                let site = req.host.clone().unwrap_or_else(|| "waf".to_string());
                metadata.insert("site".to_string(), site);
                metadata.insert("log_path".to_string(), "inline-waf".to_string());
                metadata.insert(
                    "sample_requests".to_string(),
                    serde_json::to_string(&vec![format!("{} {}", req.method, req.uri)])
                        .unwrap_or_default(),
                );
            }

            let decision = Decision {
                id: Uuid::new_v4(),
                alert_id: Uuid::new_v4(),
                created_at: chrono::Utc::now(),
                expires_at: Some(chrono::Utc::now() + chrono::Duration::seconds(3600)),
                action: waf_match.action,
                scope: DecisionScope::Ip,
                target,
                reason: format!("WAF: {} - {}", waf_match.rule_name, waf_match.rule_id),
                rule_id: waf_match.rule_id,
                source: DecisionSource::Local,
                enforced: false,
                enforcement_results: std::collections::HashMap::new(),
                metadata,
            };

            if let Err(e) = self.decision_tx.try_send(decision) {
                tracing::warn!("Failed to send WAF decision: {}", e);
            }
        }

        Ok(())
    }

    pub fn stats(&self) -> WafStatsSnapshot {
        WafStatsSnapshot {
            requests_inspected: self.stats.requests_inspected.load(std::sync::atomic::Ordering::Relaxed),
            requests_blocked: self.stats.requests_blocked.load(std::sync::atomic::Ordering::Relaxed),
            rules_triggered: self.stats.rules_triggered.load(std::sync::atomic::Ordering::Relaxed),
        }
    }

    pub async fn shutdown(&self) -> Result<()> {
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WafStatsSnapshot {
    pub requests_inspected: u64,
    pub requests_blocked: u64,
    pub rules_triggered: u64,
}