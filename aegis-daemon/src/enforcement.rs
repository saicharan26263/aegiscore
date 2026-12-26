//! Enforcement Manager - Handles decision enforcement via eBPF and fallback backends

use crate::storage::StateStore;
use aegis_common::{BouncerType, Decision, DecisionAction, DecisionTarget, EnforcementResult};
use aegis_ebpf::FallbackManager;
use anyhow::Result;
use dashmap::DashMap;
use ipnet::IpNet;
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::mpsc;
use tokio::time::interval;
use tracing::{error, info, warn};

pub struct EnforcementManager {
    #[allow(dead_code)]
    config: aegis_common::EnforcementConfig,
    allowlist: Arc<Vec<IpNet>>,
    decision_rx: Arc<tokio::sync::Mutex<mpsc::Receiver<Decision>>>,
    remove_tx: mpsc::Sender<Decision>,
    remove_rx: Arc<tokio::sync::Mutex<mpsc::Receiver<Decision>>>,
    active_decisions: Arc<DashMap<uuid::Uuid, Decision>>,
    fallback_manager: Arc<FallbackManager>,
    state_store: Option<Arc<StateStore>>,
    shutdown_tx: tokio::sync::broadcast::Sender<()>,
}

impl EnforcementManager {
    pub async fn new(
        config: aegis_common::EnforcementConfig,
        decision_rx: Arc<tokio::sync::Mutex<mpsc::Receiver<Decision>>>,
    ) -> Result<Self> {
        let fallback_backends = config.fallback_order.clone();
        let fallback_manager = Arc::new(FallbackManager::new(fallback_backends)?);
        let (shutdown_tx, _) = tokio::sync::broadcast::channel(1);
        let (remove_tx, remove_rx) = mpsc::channel(1000);
        let allowlist = config
            .allowlist
            .iter()
            .filter_map(|entry| {
                entry.parse::<IpNet>().ok().or_else(|| {
                    entry.parse::<std::net::IpAddr>().ok().map(IpNet::from)
                })
            })
            .collect();

        Ok(Self {
            config,
            allowlist: Arc::new(allowlist),
            decision_rx,
            remove_tx,
            remove_rx: Arc::new(tokio::sync::Mutex::new(remove_rx)),
            active_decisions: Arc::new(DashMap::new()),
            fallback_manager,
            state_store: None,
            shutdown_tx,
        })
    }

    /// Attach a persistent redb store for decision lifecycle updates.
    pub fn with_state_store(mut self, store: Option<Arc<StateStore>>) -> Self {
        self.state_store = store;
        self
    }

    pub fn active_decisions(&self) -> Arc<DashMap<uuid::Uuid, Decision>> {
        self.active_decisions.clone()
    }

    pub fn removal_sender(&self) -> mpsc::Sender<Decision> {
        self.remove_tx.clone()
    }

    pub async fn start(&self) -> Result<()> {
        let decision_rx = self.decision_rx.clone();
        let remove_rx = self.remove_rx.clone();
        let active_decisions = self.active_decisions.clone();
        let fallback_manager = self.fallback_manager.clone();
        let allowlist = self.allowlist.clone();
        let state_store = self.state_store.clone();
        let shutdown_rx = self.shutdown_tx.subscribe();

        tokio::spawn(async move {
            let mut shutdown_rx = shutdown_rx;
            let mut decision_rx = decision_rx.lock().await;
            let mut remove_rx = remove_rx.lock().await;
            loop {
                tokio::select! {
                    Some(decision) = decision_rx.recv() => {
                        if let Err(e) = Self::enforce_decision(&decision, &active_decisions, &fallback_manager, &allowlist, state_store.as_deref()).await {
                            error!("Failed to enforce decision: {}", e);
                        }
                    }
                    Some(decision) = remove_rx.recv() => {
                        active_decisions.remove(&decision.id);
                        if let Some(store) = &state_store {
                            if let Err(e) = store.remove_decision(decision.id) {
                                warn!("Failed to remove decision {} from state store: {}", decision.id, e);
                            }
                        }
                        if matches!(decision.action, DecisionAction::Allow | DecisionAction::Alert) {
                            continue;
                        }
                        let still_enforced = active_decisions.iter().any(|entry| {
                            entry.value().target == decision.target
                                && !matches!(entry.value().action, DecisionAction::Allow | DecisionAction::Alert)
                        });
                        if !still_enforced {
                            info!("Removing enforcement for decision {} ({:?})", decision.id, decision.target);
                            let _ = fallback_manager.remove_decision(&decision).await;
                        }
                    }
                    _ = shutdown_rx.recv() => break,
                }
            }
        });

        // Start expiration checker
        self.start_expiration_checker().await;

        info!("Enforcement manager started");
        Ok(())
    }

    fn is_allowlisted(target: &DecisionTarget, allowlist: &[IpNet]) -> bool {
        match target {
            DecisionTarget::Ip { ip } => {
                ip.is_loopback() || allowlist.iter().any(|net| net.contains(ip))
            }
            DecisionTarget::Cidr { cidr } => cidr
                .parse::<IpNet>()
                .map(|net| {
                    net.addr().is_loopback()
                        || allowlist
                            .iter()
                            .any(|allowed| allowed.contains(&net) || net.contains(allowed))
                })
                .unwrap_or(false),
            _ => false,
        }
    }

    async fn enforce_decision(
        decision: &Decision,
        active_decisions: &DashMap<uuid::Uuid, Decision>,
        fallback_manager: &FallbackManager,
        allowlist: &[IpNet],
        state_store: Option<&StateStore>,
    ) -> Result<()> {
        if !matches!(decision.action, DecisionAction::Allow | DecisionAction::Alert)
            && Self::is_allowlisted(&decision.target, allowlist)
        {
            info!("Skipping enforcement for allowlisted target {:?}", decision.target);
            let mut skipped = decision.clone();
            skipped.enforced = false;
            skipped.enforcement_results.insert(
                "allowlist".to_string(),
                EnforcementResult {
                    bouncer_id: "allowlist".to_string(),
                    bouncer_type: BouncerType::Custom,
                    success: true,
                    applied_at: chrono::Utc::now(),
                    error: None,
                    details: HashMap::from([("skipped".to_string(), "allowlisted".to_string())]),
                },
            );
            return Ok(());
        }

        info!("Enforcing decision {}: {:?} -> {:?}", decision.id, decision.action, decision.target);

        let mut decision = decision.clone();
        match fallback_manager.process_decision(&decision).await {
            Ok(result) => {
                decision.enforced = result.success;
                decision.enforcement_results.insert(
                    result.bouncer_id.clone(),
                    result,
                );
            }
            Err(e) => {
                warn!("Fallback enforcement failed for decision {}: {}", decision.id, e);
                decision.enforced = false;
            }
        }

        active_decisions.insert(decision.id, decision.clone());
        if let Some(store) = state_store {
            if !matches!(decision.action, DecisionAction::Allow) {
                if let Err(e) = store.save_decision(&decision) {
                    warn!("Failed to persist enforced decision {}: {}", decision.id, e);
                }
            }
        }

        Ok(())
    }

    async fn start_expiration_checker(&self) {
        let active_decisions = self.active_decisions.clone();
        let fallback_manager = self.fallback_manager.clone();
        let state_store = self.state_store.clone();
        let shutdown_rx = self.shutdown_tx.subscribe();

        tokio::spawn(async move {
            let mut interval = interval(std::time::Duration::from_secs(60));
            let mut shutdown_rx = shutdown_rx;

            loop {
                tokio::select! {
                    _ = interval.tick() => {
                        let now = chrono::Utc::now();
                        let expired: Vec<uuid::Uuid> = active_decisions
                            .iter()
                            .filter_map(|entry| {
                                let decision = entry.value();
                                if let Some(expires) = decision.expires_at {
                                    if expires <= now {
                                        Some(*entry.key())
                                    } else {
                                        None
                                    }
                                } else {
                                    None
                                }
                            })
                            .collect();

                        for id in expired {
                            if let Some((_, decision)) = active_decisions.remove(&id) {
                                info!("Decision {} expired, removing enforcement", id);
                                let _ = fallback_manager.remove_decision(&decision).await;
                            }
                            if let Some(store) = &state_store {
                                let _ = store.remove_decision(id);
                            }
                        }
                    }
                    _ = shutdown_rx.recv() => break,
                }
            }
        });
    }

    pub async fn list_decisions(&self) -> Vec<Decision> {
        self.active_decisions.iter().map(|e| e.value().clone()).collect()
    }

    pub async fn remove_decision(&self, id: uuid::Uuid) -> Result<()> {
        if let Some((_, decision)) = self.active_decisions.remove(&id) {
            self.fallback_manager.remove_decision(&decision).await?;
        }
        if let Some(store) = &self.state_store {
            let _ = store.remove_decision(id);
        }
        Ok(())
    }

    pub async fn shutdown(&self) -> Result<()> {
        let _ = self.shutdown_tx.send(());

        // Remove all active decisions
        let decisions: Vec<Decision> = self.active_decisions.iter().map(|e| e.value().clone()).collect();
        for decision in decisions {
            let _ = self.fallback_manager.remove_decision(&decision).await;
        }

        Ok(())
    }
}