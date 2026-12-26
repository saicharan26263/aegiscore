//! AegisCore Daemon Library
#![recursion_limit = "4096"]

pub mod detection;
pub mod ingestion;
pub mod enforcement;
pub mod api;
pub mod metrics;
pub mod rules;
pub mod storage;
pub mod waf;
pub mod threat_feeds;

use anyhow::Result;

pub async fn load_rules(rules_dir: &str, engine: &detection::DetectionEngine) -> Result<()> {
    rules::load_rules(rules_dir, engine).await
}

#[cfg(feature = "waf")]
pub use aegis_waf::WafEngine;
pub use threat_feeds::{ThreatFeedIngestor, FeedConfig, FeedFormat, TrustLevel, default_feeds};