//! AegisCore Daemon - Main entry point
#![recursion_limit = "4096"]

use aegis_common::{Alert, DaemonConfig, DaemonMode, Decision, DecisionAction, DecisionSource, SecurityEvent};
use aegis_daemon::api::{ApiServer, ApiState, ApiStats, RuntimeConfig};
use aegis_daemon::detection::{AnomalyConfig, AnomalyEngine, DetectionEngine, EngineConfig};
use aegis_daemon::enforcement::EnforcementManager;
use aegis_daemon::ingestion::IngestionManager;
use aegis_daemon::metrics::MetricsServer;
use aegis_daemon::rules;
use aegis_daemon::storage::StateStore;
use aegis_daemon::threat_feeds::{default_feeds, ThreatFeedIngestor};
use aegis_daemon::waf::WafManager;
#[cfg(feature = "ebpf")]
use aegis_ebpf::EbpfManager;
#[cfg(feature = "p2p")]
use aegis_p2p::{P2pConfig as LibP2pConfig, P2pManager};
use anyhow::Result;
use clap::Parser;
use figment::{providers::Format, Figment};
use std::path::PathBuf;
use std::sync::Arc;
use tokio::signal;
use tokio::sync::{mpsc, RwLock};
use tracing::{info, warn};

#[derive(Parser, Debug)]
#[command(name = "aegiscore", version, about = "AegisCore - Next-gen IDS/IPS/WAF/EDR")]
struct Args {
    /// Configuration file path
    #[arg(short, long, default_value = "/etc/aegiscore/aegiscore.toml")]
    config: PathBuf,

    /// Daemon mode
    #[arg(short, long, value_enum, default_value = "standalone")]
    mode: CliMode,

    /// Enable debug logging
    #[arg(short, long)]
    debug: bool,

    /// Print configuration and exit
    #[arg(long)]
    print_config: bool,

    /// Validate configuration and exit
    #[arg(long)]
    validate_config: bool,
}

#[derive(Debug, Clone, clap::ValueEnum)]
enum CliMode {
    Standalone,
    Sensor,
    Brain,
    Bouncer,
}

impl From<CliMode> for DaemonMode {
    fn from(m: CliMode) -> Self {
        match m {
            CliMode::Standalone => DaemonMode::Standalone,
            CliMode::Sensor => DaemonMode::Sensor,
            CliMode::Brain => DaemonMode::Brain,
            CliMode::Bouncer => DaemonMode::Bouncer,
        }
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();

    // Initialize logging
    init_logging(args.debug)?;

    // Load configuration
    let mut config: DaemonConfig = load_config(&args.config).await?;
    config.mode = args.mode.into();

    if args.print_config {
        println!("{}", toml::to_string_pretty(&config)?);
        return Ok(());
    }

    if args.validate_config {
        validate_config(&config)?;
        println!("Configuration valid");
        return Ok(());
    }

    info!("Starting AegisCore in {:?} mode", config.mode);

    // Create daemon
    let mut daemon = Daemon::new(config, &args.config).await?;

    // Run daemon
    daemon.run().await?;

    Ok(())
}

fn init_logging(debug: bool) -> Result<()> {
    use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt, EnvFilter};

    let filter = if debug {
        EnvFilter::new("debug,aegiscore=trace")
    } else {
        EnvFilter::new("info,aegiscore=debug")
    };

    tracing_subscriber::registry()
        .with(filter)
        .with(tracing_subscriber::fmt::layer().json())
        .init();

    Ok(())
}

async fn load_config(path: &PathBuf) -> Result<DaemonConfig> {
    let config: DaemonConfig = Figment::new()
        .merge(figment::providers::Toml::file(path))
        .extract()?;

    Ok(config)
}

fn validate_config(config: &DaemonConfig) -> Result<()> {
    // Validate API config
    if config.api.listen_addr.is_empty() {
        anyhow::bail!("API listen address cannot be empty");
    }

    // Validate detection config
    if config.detection.rules_dir.is_empty() {
        anyhow::bail!("Rules directory cannot be empty");
    }

    // Validate enforcement config
    if config.enforcement.fallback_order.is_empty() && config.enforcement.ebpf_enabled {
        warn!("eBPF enabled but no fallback backends configured");
    }

    Ok(())
}

struct Daemon {
    config: DaemonConfig,
    detection_engine: Arc<DetectionEngine>,
    anomaly_engine: Arc<AnomalyEngine>,
    waf_manager: Arc<WafManager>,
    ingestion_manager: IngestionManager,
    enforcement_manager: EnforcementManager,
    api_server: Option<ApiServer>,
    api_stats: Arc<ApiStats>,
    metrics_server: Option<MetricsServer>,
    #[cfg(feature = "ebpf")]
    ebpf_manager: Option<EbpfManager>,
    #[cfg(feature = "p2p")]
    p2p_manager: Option<Arc<P2pManager>>,
    threat_feed_ingestor: Option<ThreatFeedIngestor>,
    event_rx: Option<mpsc::Receiver<SecurityEvent>>,
    alert_rx: Option<mpsc::Receiver<Alert>>,
    decision_rx: Option<mpsc::Receiver<Decision>>,
    enforcement_tx: mpsc::Sender<Decision>,
    ebpf_tx: Option<mpsc::Sender<Decision>>,
    alerts: Arc<RwLock<Vec<Alert>>>,
    state_store: Option<Arc<StateStore>>,
    restored_decisions: Vec<Decision>,
    shutdown_tx: tokio::sync::broadcast::Sender<()>,
}

fn resolve_state_db_path(config: &DaemonConfig, config_path: &std::path::Path) -> Option<PathBuf> {
    if let Some(storage) = &config.storage {
        if !storage.enabled {
            return None;
        }
        if let Some(custom) = &storage.path {
            let trimmed = custom.trim();
            if !trimmed.is_empty() {
                return Some(PathBuf::from(trimmed));
            }
        }
    }

    let tmp_prefix = std::env::temp_dir();
    if config_path.starts_with(&tmp_prefix) || config_path.starts_with("/tmp") {
        if let Some(parent) = config_path.parent() {
            return Some(parent.join("state.redb"));
        }
    }
    if let Some(log_file) = &config.logging.file {
        let log_path = std::path::Path::new(log_file);
        if (log_path.starts_with(&tmp_prefix) || log_path.starts_with("/tmp"))
            && log_path.parent().is_some()
        {
            return log_path.parent().map(|p| p.join("state.redb"));
        }
    }

    Some(PathBuf::from("/var/lib/aegiscore/state.redb"))
}

impl Daemon {
    async fn new(config: DaemonConfig, config_path: &std::path::Path) -> Result<Self> {
        let (shutdown_tx, _) = tokio::sync::broadcast::channel(1);
        let (alert_tx, alert_rx) = mpsc::channel(1000);
        let (decision_tx, decision_rx) = mpsc::channel(1000);
        let (enforcement_tx, enforcement_rx) = mpsc::channel(1000);
        let (event_tx, event_rx) = mpsc::channel(1000);

        let max_persisted_alerts = config
            .storage
            .as_ref()
            .map(|s| s.max_alerts.max(1))
            .unwrap_or(5000);

        let state_store = match resolve_state_db_path(&config, config_path) {
            Some(db_path) => match StateStore::open(&db_path, max_persisted_alerts) {
                Ok(store) => {
                    info!("Opened persistent state store at {}", store.path().display());
                    Some(Arc::new(store))
                }
                Err(e) => {
                    warn!(
                        "Could not open persistent state store at {}: {}; continuing in memory-only mode",
                        db_path.display(),
                        e
                    );
                    None
                }
            },
            None => {
                info!("Persistent state storage disabled via configuration");
                None
            }
        };

        let mut initial_alerts = Vec::new();
        let mut restored_decisions = Vec::new();
        if let Some(store) = &state_store {
            match store.load_alerts() {
                Ok(loaded) => {
                    info!("Restored {} persisted alerts from state store", loaded.len());
                    initial_alerts = loaded;
                }
                Err(e) => warn!("Failed to load persisted alerts: {}", e),
            }
            match store.load_active_decisions(chrono::Utc::now()) {
                Ok(loaded) => {
                    info!(
                        "Restored {} active decisions from state store",
                        loaded.len()
                    );
                    restored_decisions = loaded;
                }
                Err(e) => warn!("Failed to load persisted decisions: {}", e),
            }
        }
        let alerts = Arc::new(RwLock::new(initial_alerts));

        // Create detection engine
        let detection_config = EngineConfig {
            max_buckets: config.detection.max_buckets,
            bucket_ttl: config.detection.bucket_ttl,
            cleanup_interval: 300,
            enable_lru_eviction: true,
            max_events_per_bucket: 10000,
        };
        let detection_engine = Arc::new(DetectionEngine::new(
            detection_config,
            alert_tx.clone(),
            decision_tx.clone(),
        ));

        let anomaly_engine = Arc::new(AnomalyEngine::new(
            AnomalyConfig {
                window_size: config.detection.anomaly_window as usize,
                enabled: config.detection.enable_anomaly,
                ..Default::default()
            },
            alert_tx.clone(),
        ));

        let waf_manager = Arc::new(WafManager::new(decision_tx.clone()));

        // Load rules
        rules::load_rules(&config.detection.rules_dir, &detection_engine).await?;

        // Create ingestion manager - event_tx sends SecurityEvent to detection engine
        let ingestion_manager = IngestionManager::new(
            config.ingestion.clone(),
            event_tx,
            alert_tx.clone(),
        )
        .await?;

        // Create enforcement manager
        let enforcement_manager = EnforcementManager::new(
            config.enforcement.clone(),
            Arc::new(tokio::sync::Mutex::new(enforcement_rx)),
        )
        .await?
        .with_state_store(state_store.clone());

        if !restored_decisions.is_empty() {
            let shared = enforcement_manager.active_decisions();
            for d in &restored_decisions {
                shared.insert(d.id, d.clone());
            }
        }

        // Create eBPF manager if enabled
        #[cfg(feature = "ebpf")]
        let (ebpf_manager, ebpf_tx) =
            if config.enforcement.ebpf_enabled && aegis_ebpf::is_ebpf_supported() {
                let interface = config
                    .enforcement
                    .ebpf_interface
                    .clone()
                    .unwrap_or_else(|| "eth0".to_string());
                let (ebpf_tx, ebpf_rx) = mpsc::channel(1000);
                // Fallback firewall backends are already executed by EnforcementManager
                let manager = EbpfManager::new(
                    interface,
                    Vec::new(),
                    Arc::new(tokio::sync::Mutex::new(ebpf_rx)),
                )?;
                (Some(manager), Some(ebpf_tx))
            } else {
                (None, None)
            };
        #[cfg(not(feature = "ebpf"))]
        let ebpf_tx: Option<mpsc::Sender<Decision>> = None;

        // Create threat feed ingestor wired into the active decision_tx
        let threat_feed_ingestor = if config.threat_feeds.is_some() {
            let feeds = config.threat_feeds.clone().unwrap_or_else(default_feeds);
            if !feeds.is_empty() {
                Some(ThreatFeedIngestor::new(feeds, decision_tx.clone())?)
            } else {
                None
            }
        } else {
            None
        };

        // Create P2P manager if configured
        #[cfg(feature = "p2p")]
        let p2p_manager = if let Some(p2p_cfg) = &config.p2p {
            let build_p2p_cfg = |key_file: Option<String>| LibP2pConfig {
                listen_addr: p2p_cfg.listen_addr.clone(),
                bootstrap_peers: p2p_cfg.bootstrap_peers.clone(),
                enable_mdns: p2p_cfg.enable_mdns,
                enable_kad: p2p_cfg.enable_kad,
                topic: p2p_cfg.topic.clone(),
                private_key: p2p_cfg.private_key.clone(),
                trusted_peers: p2p_cfg.trusted_peers.clone(),
                key_file,
                verification_timeout_secs: 300,
            };
            let manager = if p2p_cfg.key_file.is_some() || p2p_cfg.private_key.is_some() {
                P2pManager::new(build_p2p_cfg(p2p_cfg.key_file.clone()), decision_tx.clone()).await?
            } else if std::path::Path::new("/var/lib/aegiscore").is_dir() {
                match P2pManager::new(
                    build_p2p_cfg(Some("/var/lib/aegiscore/p2p.key".to_string())),
                    decision_tx.clone(),
                )
                .await
                {
                    Ok(m) => m,
                    Err(e) => {
                        warn!(
                            "Could not persist default P2P key in /var/lib/aegiscore/p2p.key ({}); using ephemeral identity",
                            e
                        );
                        P2pManager::new(build_p2p_cfg(None), decision_tx.clone()).await?
                    }
                }
            } else {
                P2pManager::new(build_p2p_cfg(None), decision_tx.clone()).await?
            };
            Some(Arc::new(manager))
        } else {
            None
        };

        // Create metrics server
        let metrics_server = Some(MetricsServer::new("0.0.0.0:9090".parse()?).await?);

        // Create API server sharing decisions, alerts, rules, WAF, and enforcement removal
        let api_stats = Arc::new(ApiStats::default());
        let api_server = if matches!(config.mode, DaemonMode::Standalone | DaemonMode::Brain) {
            let runtime_config = Arc::new(RwLock::new(RuntimeConfig {
                mode: format!("{:?}", config.mode).to_lowercase(),
                listen_addr: config.api.listen_addr.clone(),
                ebpf_enabled: config.enforcement.ebpf_enabled,
                p2p_enabled: config.p2p.is_some(),
            }));
            let api_state = ApiState {
                config: config.api.clone(),
                daemon_mode: config.mode,
                ebpf_enabled: config.enforcement.ebpf_enabled,
                p2p_enabled: config.p2p.is_some(),
                runtime_config,
                decisions: enforcement_manager.active_decisions(),
                alerts: alerts.clone(),
                detection_engine: detection_engine.clone(),
                anomaly_engine: anomaly_engine.clone(),
                waf_manager: waf_manager.clone(),
                stats: api_stats.clone(),
                alert_tx: alert_tx.clone(),
                decision_tx: decision_tx.clone(),
                remove_decision_tx: enforcement_manager.removal_sender(),
                metrics_handle: metrics_server.as_ref().map(|m| m.handle()),
                #[cfg(feature = "p2p")]
                p2p_manager: p2p_manager.clone(),
                state_store: state_store.clone(),
            };
            Some(ApiServer::new(api_state).await?)
        } else {
            None
        };

        Ok(Self {
            config,
            detection_engine,
            anomaly_engine,
            waf_manager,
            ingestion_manager,
            enforcement_manager,
            api_server,
            api_stats,
            metrics_server,
            #[cfg(feature = "ebpf")]
            ebpf_manager,
            #[cfg(feature = "p2p")]
            p2p_manager,
            threat_feed_ingestor,
            event_rx: Some(event_rx),
            alert_rx: Some(alert_rx),
            decision_rx: Some(decision_rx),
            enforcement_tx,
            ebpf_tx,
            alerts,
            state_store,
            restored_decisions,
            shutdown_tx,
        })
    }

    async fn run(&mut self) -> Result<()> {
        // Wire ingested SecurityEvent stream -> DetectionEngine & WafManager
        let events_in_sec = Arc::new(std::sync::atomic::AtomicU64::new(0));
        if let Some(mut event_rx) = self.event_rx.take() {
            let detection_engine = self.detection_engine.clone();
            let anomaly_engine = self.anomaly_engine.clone();
            let waf_manager = self.waf_manager.clone();
            let events_in_sec_counter = events_in_sec.clone();
            let mut shutdown_rx = self.shutdown_tx.subscribe();
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        Some(event) = event_rx.recv() => {
                            events_in_sec_counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            tracing::debug!("Event loop received event {} ({:?})", event.id, event.category);
                            if let Err(e) = detection_engine.process_event(&event).await {
                                warn!("Detection engine failed to process event {}: {}", event.id, e);
                            }
                            tracing::debug!("Event loop processed detection for {}", event.id);
                            if let Err(e) = waf_manager.process_http_event(&event).await {
                                warn!("WAF failed to process HTTP event {}: {}", event.id, e);
                            }
                            let _ = anomaly_engine.record_metric("events_ingested", 1.0);
                        }
                        _ = shutdown_rx.recv() => break,
                    }
                }
            });
        }

        // Sample per-second event throughput for live UI stats and anomaly detection
        {
            let events_in_sec_ticker = events_in_sec;
            let api_stats_ticker = self.api_stats.clone();
            let anomaly_engine_ticker = self.anomaly_engine.clone();
            let mut shutdown_rx = self.shutdown_tx.subscribe();
            tokio::spawn(async move {
                let mut tick = tokio::time::interval(std::time::Duration::from_secs(1));
                tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                loop {
                    tokio::select! {
                        _ = tick.tick() => {
                            let count = events_in_sec_ticker.swap(0, std::sync::atomic::Ordering::Relaxed);
                            api_stats_ticker.events_per_sec_x100.store(
                                count.saturating_mul(100),
                                std::sync::atomic::Ordering::Relaxed,
                            );
                            let _ = anomaly_engine_ticker.record_metric("events_per_sec", count as f64);
                        }
                        _ = shutdown_rx.recv() => break,
                    }
                }
            });
        }

        // Wire alert stream -> shared alert store & persistent redb storage
        if let Some(mut alert_rx) = self.alert_rx.take() {
            let alerts = self.alerts.clone();
            let state_store = self.state_store.clone();
            let max_alerts = self
                .config
                .storage
                .as_ref()
                .map(|s| s.max_alerts.max(1))
                .unwrap_or(5000);
            let mut shutdown_rx = self.shutdown_tx.subscribe();
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        Some(alert) = alert_rx.recv() => {
                            if let Some(store) = &state_store {
                                if let Err(e) = store.save_alert(&alert) {
                                    warn!("Failed to persist alert {}: {}", alert.id, e);
                                }
                            }
                            let mut guard = alerts.write().await;
                            guard.push(alert);
                            if guard.len() > max_alerts {
                                let overflow = guard.len() - max_alerts;
                                guard.drain(0..overflow);
                            }
                        }
                        _ = shutdown_rx.recv() => break,
                    }
                }
            });
        }

        // Wire central decision stream -> shared store, enforcement, eBPF, and P2P
        if let Some(mut decision_rx) = self.decision_rx.take() {
            let shared_decisions = self.enforcement_manager.active_decisions();
            let state_store = self.state_store.clone();
            let enforcement_tx = self.enforcement_tx.clone();
            let ebpf_tx = self.ebpf_tx.clone();
            #[cfg(feature = "p2p")]
            let p2p_manager = self.p2p_manager.clone();
            let mut shutdown_rx = self.shutdown_tx.subscribe();
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        Some(decision) = decision_rx.recv() => {
                            if !matches!(decision.action, DecisionAction::Allow) {
                                shared_decisions.insert(decision.id, decision.clone());
                                if let Some(store) = &state_store {
                                    if let Err(e) = store.save_decision(&decision) {
                                        warn!("Failed to persist decision {}: {}", decision.id, e);
                                    }
                                }
                            }
                            let _ = enforcement_tx.send(decision.clone()).await;
                            if let Some(tx) = &ebpf_tx {
                                let _ = tx.send(decision.clone()).await;
                            }
                            #[cfg(feature = "p2p")]
                            if let Some(p2p) = &p2p_manager {
                                if decision.source != DecisionSource::Peer {
                                    let _ = p2p.publish_decision(decision).await;
                                }
                            }
                        }
                        _ = shutdown_rx.recv() => break,
                    }
                }
            });
        }

        // Start all components
        self.detection_engine.start().await?;
        self.anomaly_engine.start().await?;
        self.waf_manager.start().await?;
        self.ingestion_manager.start().await?;
        self.enforcement_manager.start().await?;

        #[cfg(feature = "ebpf")]
        if let Some(ebpf) = &mut self.ebpf_manager {
            ebpf.start().await?;
        }

        // Re-apply restored active blocking decisions into firewall/eBPF backends without P2P rebroadcast
        if !self.restored_decisions.is_empty() {
            let to_replay = std::mem::take(&mut self.restored_decisions);
            let mut reapplied = 0usize;
            for decision in to_replay {
                if !matches!(decision.action, DecisionAction::Alert | DecisionAction::Allow) {
                    let _ = self.enforcement_tx.send(decision.clone()).await;
                    if let Some(tx) = &self.ebpf_tx {
                        let _ = tx.send(decision).await;
                    }
                    reapplied += 1;
                }
            }
            if reapplied > 0 {
                info!("Re-applied {} persisted active firewall decisions", reapplied);
            }
        }

        #[cfg(feature = "p2p")]
        if let Some(p2p) = &self.p2p_manager {
            p2p.start().await?;
        }

        if let Some(threat_feeds) = &mut self.threat_feed_ingestor {
            threat_feeds.start().await?;
        }

        if let Some(api) = &mut self.api_server {
            api.start().await?;
        }

        if let Some(metrics) = &self.metrics_server {
            info!(
                "Metrics collector initialized ({} bytes rendered)",
                metrics.render().len()
            );
        }

        info!(
            "All components started in {:?} mode, waiting for shutdown signal",
            self.config.mode
        );

        // Wait for shutdown signal (SIGINT or SIGTERM)
        #[cfg(unix)]
        {
            let mut sigterm = signal::unix::signal(signal::unix::SignalKind::terminate())?;
            tokio::select! {
                res = signal::ctrl_c() => {
                    match res {
                        Ok(()) => info!("Received Ctrl+C, shutting down..."),
                        Err(e) => warn!("Error waiting for signal: {}", e),
                    }
                }
                _ = sigterm.recv() => {
                    info!("Received SIGTERM, shutting down...");
                }
            }
        }
        #[cfg(not(unix))]
        match signal::ctrl_c().await {
            Ok(()) => info!("Received Ctrl+C, shutting down..."),
            Err(e) => warn!("Error waiting for signal: {}", e),
        }

        // Shutdown all components
        self.shutdown().await?;

        info!("AegisCore stopped");
        Ok(())
    }

    async fn shutdown(&mut self) -> Result<()> {
        let _ = self.shutdown_tx.send(());

        self.detection_engine.shutdown().await?;
        self.anomaly_engine.shutdown().await?;
        self.waf_manager.shutdown().await?;
        self.ingestion_manager.shutdown().await?;
        self.enforcement_manager.shutdown().await?;

        #[cfg(feature = "ebpf")]
        if let Some(ebpf) = &mut self.ebpf_manager {
            ebpf.shutdown().await?;
        }

        #[cfg(feature = "p2p")]
        if let Some(p2p) = &self.p2p_manager {
            p2p.shutdown().await?;
        }

        if let Some(threat_feeds) = &mut self.threat_feed_ingestor {
            threat_feeds.shutdown().await?;
        }

        if let Some(api) = &mut self.api_server {
            api.shutdown().await?;
        }

        if let Some(metrics) = &mut self.metrics_server {
            metrics.shutdown().await?;
        }

        Ok(())
    }
}