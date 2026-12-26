//! Threat Intelligence Feed Ingestor (FireHOL, Spamhaus DROP/EDROP, Tor Exits, Plain IPs/CIDRs)

use std::collections::HashMap;
use std::net::IpAddr;
use std::str::FromStr;
use std::time::Duration;

use anyhow::Result;
use chrono::{Duration as ChronoDuration, Utc};
use ipnet::IpNet;
use reqwest::Client;
use tokio::sync::{mpsc, watch, Mutex};
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};
use uuid::Uuid;

pub use aegis_common::{default_feeds, FeedConfig, FeedFormat, TrustLevel};
use aegis_common::{Decision, DecisionAction, DecisionScope, DecisionSource, DecisionTarget};

pub struct ThreatFeedIngestor {
    feeds: Vec<FeedConfig>,
    decision_tx: mpsc::Sender<Decision>,
    client: Client,
    shutdown_tx: watch::Sender<bool>,
    shutdown_rx: watch::Receiver<bool>,
    tasks: Mutex<Vec<JoinHandle<()>>>,
}

impl ThreatFeedIngestor {
    pub fn new(feeds: Vec<FeedConfig>, decision_tx: mpsc::Sender<Decision>) -> Result<Self> {
        let client = Client::builder()
            .timeout(Duration::from_secs(30))
            .user_agent("AegisCore-ThreatFeedIngestor/0.1")
            .build()?;

        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        Ok(Self {
            feeds,
            decision_tx,
            client,
            shutdown_tx,
            shutdown_rx,
            tasks: Mutex::new(Vec::new()),
        })
    }

    pub async fn start(&self) -> Result<()> {
        let mut tasks = self.tasks.lock().await;

        for feed in self.feeds.iter().filter(|f| f.enabled).cloned() {
            let client = self.client.clone();
            let tx = self.decision_tx.clone();
            let mut shutdown = self.shutdown_rx.clone();

            let handle = tokio::spawn(async move {
                let interval_secs = feed.refresh_interval_secs.max(60);
                let mut ticker = tokio::time::interval(Duration::from_secs(interval_secs));

                loop {
                    tokio::select! {
                        _ = ticker.tick() => {
                            if let Err(err) = Self::fetch_and_ingest(&client, &feed, &tx).await {
                                warn!(feed = %feed.name, error = %err, "Failed to refresh threat feed");
                            }
                        }
                        _ = shutdown.changed() => {
                            if *shutdown.borrow() {
                                debug!(feed = %feed.name, "Shutting down threat feed worker");
                                break;
                            }
                        }
                    }
                }
            });

            tasks.push(handle);
        }

        info!(active_feeds = tasks.len(), "ThreatFeedIngestor started");
        Ok(())
    }

    pub async fn shutdown(&self) -> Result<()> {
        let _ = self.shutdown_tx.send(true);
        let mut tasks = self.tasks.lock().await;
        for handle in tasks.drain(..) {
            let _ = handle.await;
        }
        info!("ThreatFeedIngestor stopped");
        Ok(())
    }

    async fn fetch_and_ingest(
        client: &Client,
        feed: &FeedConfig,
        tx: &mpsc::Sender<Decision>,
    ) -> Result<()> {
        let body = client.get(&feed.url).send().await?.error_for_status()?.text().await?;
        let targets = Self::parse_feed(&body, &feed.format);
        let count = targets.len();

        let ttl = ChronoDuration::seconds((feed.refresh_interval_secs.max(300) * 2) as i64);
        let expires_at = Some(Utc::now() + ttl);

        for target in targets {
            let scope = match &target {
                DecisionTarget::Ip { .. } => DecisionScope::Ip,
                DecisionTarget::Cidr { .. } => DecisionScope::Cidr,
                _ => DecisionScope::Ip,
            };

            let decision = Decision {
                id: Uuid::new_v4(),
                alert_id: Uuid::nil(),
                created_at: Utc::now(),
                expires_at,
                action: DecisionAction::Drop,
                scope,
                target,
                reason: format!("Threat feed match: {} ({:?})", feed.name, feed.trust_level),
                rule_id: format!("feed:{}", feed.name.to_lowercase().replace(' ', "_")),
                source: DecisionSource::CommunityFeed,
                enforced: false,
                enforcement_results: HashMap::new(),
                metadata: HashMap::new(),
            };

            if tx.send(decision).await.is_err() {
                break;
            }
        }

        info!(feed = %feed.name, entries = count, "Ingested threat feed");
        Ok(())
    }

    pub fn parse_feed(body: &str, format: &FeedFormat) -> Vec<DecisionTarget> {
        let mut out = Vec::new();

        for raw_line in body.lines() {
            let line = raw_line
                .split('#')
                .next()
                .unwrap_or("")
                .split(';')
                .next()
                .unwrap_or("")
                .trim();

            if line.is_empty() {
                continue;
            }

            let token = line.split_whitespace().next().unwrap_or("");
            if token.is_empty() {
                continue;
            }

            match format {
                FeedFormat::PlainIp => {
                    if let Ok(ip) = IpAddr::from_str(token) {
                        out.push(DecisionTarget::Ip { ip });
                    } else if let Ok(net) = IpNet::from_str(token) {
                        out.push(DecisionTarget::Cidr { cidr: net.to_string() });
                    }
                }
                FeedFormat::Cidr | FeedFormat::Netset | FeedFormat::SpamhausDrop => {
                    if let Ok(net) = IpNet::from_str(token) {
                        out.push(DecisionTarget::Cidr { cidr: net.to_string() });
                    } else if let Ok(ip) = IpAddr::from_str(token) {
                        out.push(DecisionTarget::Ip { ip });
                    }
                }
                FeedFormat::Json => {
                    if let Ok(ip) = IpAddr::from_str(token.trim_matches('"')) {
                        out.push(DecisionTarget::Ip { ip });
                    } else if let Ok(net) = IpNet::from_str(token.trim_matches('"')) {
                        out.push(DecisionTarget::Cidr { cidr: net.to_string() });
                    }
                }
            }
        }

        out
    }
}
