//! Core data models for AegisCore - Shared types across all components

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::IpAddr;
use uuid::Uuid;

/// Normalized security event from any ingestion source
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SecurityEvent {
    /// Unique event identifier
    pub id: Uuid,
    /// Timestamp when event occurred (source time)
    pub timestamp: DateTime<Utc>,
    /// Timestamp when event was ingested
    pub ingested_at: DateTime<Utc>,
    /// Source of the event
    pub source: EventSource,
    /// Event category/classification
    pub category: EventCategory,
    /// Raw payload (structured or unstructured)
    pub payload: EventPayload,
    /// Extracted key fields for correlation
    pub extracted: ExtractedFields,
    /// Enrichment data (GeoIP, ASN, reputation, etc.)
    pub enrichment: Option<EnrichmentData>,
}

/// Source of the security event
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(tag = "type")]
pub enum EventSource {
    /// File log tailing
    File { path: String, line_number: u64 },
    /// systemd journal
    Journal { unit: String },
    /// Docker/container stdout/stderr
    Container { container_id: String, name: String },
    /// Syslog/CEF over UDP/TCP
    Syslog { remote_addr: IpAddr },
    /// Windows Event Log
    WindowsEvent { provider: String, event_id: u32 },
    /// Raw packet capture (XDP/AF_XDP)
    Packet { interface: String, direction: PacketDirection },
    /// File system event (fanotify/inotify)
    Filesystem { path: String, event_type: FsEventType },
    /// Process execution (eBPF/audit)
    Process { pid: u32, ppid: u32, comm: String },
    /// HTTP request (WAF)
    Http { request_id: String },
    /// Custom source
    Custom { name: String },
}

/// Packet direction for network events
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub enum PacketDirection {
    Ingress,
    Egress,
}

/// Filesystem event types
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub enum FsEventType {
    Create,
    Modify,
    Delete,
    Rename,
    AttributeChange,
    Open,
    Close,
}

/// High-level event category
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum EventCategory {
    Authentication,
    Authorization,
    NetworkConnection,
    ProcessExecution,
    FileAccess,
    FileModification,
    PrivilegeEscalation,
    LateralMovement,
    DataExfiltration,
    CommandAndControl,
    WebAttack,
    DosAttack,
    Reconnaissance,
    PolicyViolation,
    Anomaly,
    Unknown,
}

/// Event payload - flexible structured data
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(untagged)]
pub enum EventPayload {
    Structured(serde_json::Value),
    Text(String),
    Binary(Vec<u8>),
    Syslog { facility: u8, severity: u8, message: String },
    HttpRequest(HttpRequestData),
    ProcessEvent(ProcessEventData),
    FileEvent(FileEventData),
    NetworkEvent(NetworkEventData),
}

/// HTTP request data for WAF events
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct HttpRequestData {
    pub method: String,
    pub uri: String,
    pub version: String,
    pub headers: HashMap<String, String>,
    pub body: Option<Vec<u8>>,
    pub remote_addr: IpAddr,
    pub host: Option<String>,
}

/// Process execution event data
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ProcessEventData {
    pub pid: u32,
    pub ppid: u32,
    pub uid: u32,
    pub gid: u32,
    pub comm: String,
    pub exe: String,
    pub args: Vec<String>,
    pub env: HashMap<String, String>,
    pub cwd: String,
    pub start_time: DateTime<Utc>,
    pub exit_code: Option<i32>,
}

/// File system event data
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct FileEventData {
    pub path: String,
    pub event_type: FsEventType,
    pub inode: u64,
    pub uid: u32,
    pub gid: u32,
    pub mode: u32,
    pub size: Option<u64>,
    pub hash: Option<String>, // SHA256 if computed
}

/// Network event data
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct NetworkEventData {
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub src_port: u16,
    pub dst_port: u16,
    pub protocol: IpProtocol,
    pub packet_len: u32,
    pub tcp_flags: Option<TcpFlags>,
    pub payload_sample: Option<Vec<u8>>, // First N bytes
}

/// IP protocol
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub enum IpProtocol {
    Tcp,
    Udp,
    Icmp,
    Other(u8),
}

/// TCP flags bitmask
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub struct TcpFlags {
    pub fin: bool,
    pub syn: bool,
    pub rst: bool,
    pub psh: bool,
    pub ack: bool,
    pub urg: bool,
    pub ece: bool,
    pub cwr: bool,
}

/// Extracted fields for correlation and grouping
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct ExtractedFields {
    /// Source IP address (primary grouping key)
    pub source_ip: Option<IpAddr>,
    /// Destination IP address
    pub dest_ip: Option<IpAddr>,
    /// User identifier (if available)
    pub user_id: Option<String>,
    /// Session identifier
    pub session_id: Option<String>,
    /// Request/transaction ID
    pub request_id: Option<String>,
    /// Process ID
    pub pid: Option<u32>,
    /// Container ID
    pub container_id: Option<String>,
    /// Hostname
    pub hostname: Option<String>,
    /// Service/application name
    pub service: Option<String>,
    /// URL path (for HTTP)
    pub path: Option<String>,
    /// HTTP method
    pub method: Option<String>,
    /// HTTP status code
    pub status_code: Option<u16>,
    /// Custom tags
    pub tags: HashMap<String, String>,
}

/// Enrichment data (GeoIP, ASN, reputation)
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct EnrichmentData {
    /// Country code (ISO 3166-1 alpha-2)
    pub country: Option<String>,
    /// Autonomous System Number
    pub asn: Option<u32>,
    /// ASN name
    pub asn_name: Option<String>,
    /// Organization
    pub organization: Option<String>,
    /// Reputation score (0-100, higher = more malicious)
    pub reputation: Option<u8>,
    /// Threat categories
    pub threat_categories: Vec<String>,
    /// Whether IP is a Tor exit node
    pub is_tor: bool,
    /// Whether IP is a known proxy/VPN
    pub is_proxy: bool,
    /// Whether IP is a datacenter/cloud provider
    pub is_datacenter: bool,
    /// Last seen in threat feeds
    pub last_seen: Option<DateTime<Utc>>,
}

/// Alert generated by detection engine
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Alert {
    pub id: Uuid,
    pub timestamp: DateTime<Utc>,
    pub rule_id: String,
    pub rule_name: String,
    pub severity: Severity,
    pub category: EventCategory,
    pub source_ip: Option<IpAddr>,
    pub dest_ip: Option<IpAddr>,
    pub message: String,
    pub events: Vec<Uuid>, // Related event IDs
    pub metadata: HashMap<String, String>,
    /// Whether this alert triggered a decision
    pub decision_id: Option<Uuid>,
}

/// Alert severity levels
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info = 0,
    Low = 1,
    Medium = 2,
    High = 3,
    Critical = 4,
}

/// Remediation decision
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Decision {
    pub id: Uuid,
    pub alert_id: Uuid,
    pub created_at: DateTime<Utc>,
    pub expires_at: Option<DateTime<Utc>>,
    pub action: DecisionAction,
    pub scope: DecisionScope,
    pub target: DecisionTarget,
    pub reason: String,
    pub rule_id: String,
    pub source: DecisionSource,
    /// Whether decision has been applied/enforced
    pub enforced: bool,
    /// Enforcement results per bouncer
    pub enforcement_results: HashMap<String, EnforcementResult>,
    /// Forensic and attribution metadata (target site, sample paths, users, status codes)
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub metadata: HashMap<String, String>,
}

/// Action to take
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum DecisionAction {
    /// Drop/block silently
    Drop,
    /// Reject with TCP RST/ICMP
    Reject,
    /// Tarpit (slow response)
    Tarpit,
    /// Challenge (CAPTCHA, PoW)
    Challenge,
    /// Alert only (no enforcement)
    Alert,
    /// Allow (explicit whitelist)
    Allow,
    /// Custom action
    Custom,
}

/// Scope of decision
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum DecisionScope {
    /// Single IP
    Ip,
    /// CIDR range
    Cidr,
    /// ASN
    Asn,
    /// Country
    Country,
    /// User account
    User,
    /// Session
    Session,
    /// Container
    Container,
    /// Process
    Process,
    /// File path
    FilePath,
}

/// Target of decision
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(tag = "type")]
pub enum DecisionTarget {
    Ip { ip: IpAddr },
    Cidr { cidr: String }, // Stored as string for IPv4/IPv6
    Asn { asn: u32 },
    Country { code: String },
    User { id: String },
    Session { id: String },
    Container { id: String },
    Process { pid: u32 },
    FilePath { path: String },
}

/// Source of decision
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum DecisionSource {
    Local,
    Peer,
    CommunityFeed,
    Manual,
}

/// Enforcement result per bouncer
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnforcementResult {
    pub bouncer_id: String,
    pub bouncer_type: BouncerType,
    pub success: bool,
    pub applied_at: DateTime<Utc>,
    pub error: Option<String>,
    pub details: HashMap<String, String>,
}

/// Bouncer types
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum BouncerType {
    EbpfXdp,
    Nftables,
    #[serde(alias = "iptables")]
    IpTables,
    Pf,
    WindowsWfp,
    Nginx,
    Caddy,
    Traefik,
    Cloudflare,
    AwsWaf,
    Custom,
}

/// Behavioral rule/scenario definition
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BehavioralRule {
    pub id: String,
    pub name: String,
    pub description: String,
    pub category: EventCategory,
    pub severity: Severity,
    /// Leaky bucket capacity (max events before trigger)
    pub capacity: u64,
    /// Leaky bucket leak rate (events per second)
    pub leak_speed: f64,
    /// Grouping keys (source_ip, user_id, etc.)
    pub group_by: Vec<GroupByKey>,
    /// Event filter expression
    pub filter: FilterExpression,
    /// Distinct values tracking (for counting unique IPs, paths, etc.)
    pub distinct: Option<DistinctConfig>,
    /// Multi-stage attack chaining
    pub stages: Option<Vec<StageConfig>>,
    /// Actions to take on trigger
    pub actions: Vec<DecisionAction>,
    /// Duration of decision
    pub duration: Option<u64>, // seconds, None = permanent
    /// Enabled state
    pub enabled: bool,
    /// Metadata
    #[serde(default, deserialize_with = "deserialize_string_map")]
    pub metadata: HashMap<String, String>,
}

fn deserialize_string_map<'de, D>(deserializer: D) -> Result<HashMap<String, String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let raw = Option::<HashMap<String, serde_json::Value>>::deserialize(deserializer)?;
    let mut out = HashMap::new();
    if let Some(map) = raw {
        for (k, v) in map {
            let s = match v {
                serde_json::Value::String(s) => s,
                serde_json::Value::Array(arr) => arr
                    .into_iter()
                    .map(|item| match item {
                        serde_json::Value::String(s) => s,
                        other => other.to_string(),
                    })
                    .collect::<Vec<_>>()
                    .join(", "),
                serde_json::Value::Null => String::new(),
                other => other.to_string(),
            };
            out.insert(k, s);
        }
    }
    Ok(out)
}

/// Grouping key for leaky bucket
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum GroupByKey {
    SourceIp,
    DestIp,
    UserId,
    SessionId,
    Service,
    Path,
    Method,
    ContainerId,
    ProcessExe,
    Asn,
    Country,
    Custom(String),
}

/// Filter expression for event matching
#[derive(Debug, Clone)]
pub enum FilterExpression {
    /// Match all events
    Always,
    /// Match by category
    Category(EventCategory),
    /// Match by source type
    SourceType(String),
    /// Field equals value
    Equals { field: String, value: serde_json::Value },
    /// Field contains value
    Contains { field: String, value: String },
    /// Field matches regex
    Regex { field: String, pattern: String },
    /// Field in range
    Range { field: String, min: f64, max: f64 },
    /// CIDR contains IP
    CidrContains { field: String, cidr: String },
    /// Logical AND
    And(Vec<FilterExpression>),
    /// Logical OR
    Or(Vec<FilterExpression>),
    /// Logical NOT
    Not(Box<FilterExpression>),
    /// Custom expression (eval'd at runtime)
    Custom(String),
}

impl Serialize for FilterExpression {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap;
        match self {
            FilterExpression::Always => {
                let mut map = serializer.serialize_map(Some(1))?;
                map.serialize_entry("type", "always")?;
                map.end()
            }
            FilterExpression::Category(cat) => {
                let mut map = serializer.serialize_map(Some(2))?;
                map.serialize_entry("type", "category")?;
                map.serialize_entry("value", cat)?;
                map.end()
            }
            FilterExpression::SourceType(st) => {
                let mut map = serializer.serialize_map(Some(2))?;
                map.serialize_entry("type", "source_type")?;
                map.serialize_entry("value", st)?;
                map.end()
            }
            FilterExpression::Equals { field, value } => {
                let mut map = serializer.serialize_map(Some(3))?;
                map.serialize_entry("type", "equals")?;
                map.serialize_entry("field", field)?;
                map.serialize_entry("value", value)?;
                map.end()
            }
            FilterExpression::Contains { field, value } => {
                let mut map = serializer.serialize_map(Some(3))?;
                map.serialize_entry("type", "contains")?;
                map.serialize_entry("field", field)?;
                map.serialize_entry("value", value)?;
                map.end()
            }
            FilterExpression::Regex { field, pattern } => {
                let mut map = serializer.serialize_map(Some(3))?;
                map.serialize_entry("type", "regex")?;
                map.serialize_entry("field", field)?;
                map.serialize_entry("pattern", pattern)?;
                map.end()
            }
            FilterExpression::Range { field, min, max } => {
                let mut map = serializer.serialize_map(Some(4))?;
                map.serialize_entry("type", "range")?;
                map.serialize_entry("field", field)?;
                map.serialize_entry("min", min)?;
                map.serialize_entry("max", max)?;
                map.end()
            }
            FilterExpression::CidrContains { field, cidr } => {
                let mut map = serializer.serialize_map(Some(3))?;
                map.serialize_entry("type", "cidr_contains")?;
                map.serialize_entry("field", field)?;
                map.serialize_entry("cidr", cidr)?;
                map.end()
            }
            FilterExpression::And(exprs) => {
                let mut map = serializer.serialize_map(Some(2))?;
                map.serialize_entry("type", "and")?;
                map.serialize_entry("exprs", exprs)?;
                map.end()
            }
            FilterExpression::Or(exprs) => {
                let mut map = serializer.serialize_map(Some(2))?;
                map.serialize_entry("type", "or")?;
                map.serialize_entry("exprs", exprs)?;
                map.end()
            }
            FilterExpression::Not(expr) => {
                let mut map = serializer.serialize_map(Some(2))?;
                map.serialize_entry("type", "not")?;
                map.serialize_entry("expr", expr.as_ref())?;
                map.end()
            }
            FilterExpression::Custom(s) => {
                let mut map = serializer.serialize_map(Some(2))?;
                map.serialize_entry("type", "custom")?;
                map.serialize_entry("value", s)?;
                map.end()
            }
        }
    }
}

impl<'de> Deserialize<'de> for FilterExpression {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(tag = "type", rename_all = "snake_case")]
        enum FilterExpressionDe {
            Always,
            Category { value: EventCategory },
            SourceType { value: String },
            Equals { field: String, value: serde_json::Value },
            Contains { field: String, value: String },
            Regex { field: String, pattern: String },
            Range { field: String, min: f64, max: f64 },
            CidrContains { field: String, cidr: String },
            And { exprs: Vec<FilterExpression> },
            Or { exprs: Vec<FilterExpression> },
            Not { expr: Box<FilterExpression> },
            Custom { value: String },
        }

        let repr = FilterExpressionDe::deserialize(deserializer)?;
        Ok(match repr {
            FilterExpressionDe::Always => FilterExpression::Always,
            FilterExpressionDe::Category { value } => FilterExpression::Category(value),
            FilterExpressionDe::SourceType { value } => FilterExpression::SourceType(value),
            FilterExpressionDe::Equals { field, value } => FilterExpression::Equals { field, value },
            FilterExpressionDe::Contains { field, value } => FilterExpression::Contains { field, value },
            FilterExpressionDe::Regex { field, pattern } => FilterExpression::Regex { field, pattern },
            FilterExpressionDe::Range { field, min, max } => FilterExpression::Range { field, min, max },
            FilterExpressionDe::CidrContains { field, cidr } => FilterExpression::CidrContains { field, cidr },
            FilterExpressionDe::And { exprs } => FilterExpression::And(exprs),
            FilterExpressionDe::Or { exprs } => FilterExpression::Or(exprs),
            FilterExpressionDe::Not { expr } => FilterExpression::Not(expr),
            FilterExpressionDe::Custom { value } => FilterExpression::Custom(value),
        })
    }
}

/// Distinct value counting configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DistinctConfig {
    /// Field to track distinct values for
    pub field: String,
    /// Max distinct values before trigger
    pub threshold: u64,
    /// Time window for distinct counting (seconds)
    pub window: u64,
}

/// Multi-stage attack configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StageConfig {
    pub name: String,
    pub rule_id: String,
    /// Required previous stages
    pub requires: Vec<String>,
    /// Time window to complete chain (seconds)
    pub window: u64,
}

/// Scenario/attack chain configuration - meta-bucket for multi-stage attacks
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScenarioConfig {
    pub id: String,
    pub name: String,
    pub description: String,
    /// Stages that must be completed in sequence
    pub stages: Vec<StageConfig>,
    /// Overall time window to complete the chain (seconds)
    pub window: u64,
    /// Actions to take when scenario completes
    pub actions: Vec<DecisionAction>,
    /// Duration of resulting decision
    pub duration: Option<u64>,
    /// Enabled state
    pub enabled: bool,
    /// Metadata
    #[serde(default, deserialize_with = "deserialize_string_map")]
    pub metadata: HashMap<String, String>,
}

/// Scenario runtime state for tracking progress
#[derive(Debug, Clone)]
pub struct ScenarioState {
    pub config: ScenarioConfig,
    /// Completed stages with timestamps
    pub completed_stages: HashMap<String, chrono::DateTime<chrono::Utc>>,
    /// Started at
    pub started_at: chrono::DateTime<chrono::Utc>,
    /// Whether scenario has triggered
    pub triggered: bool,
}

/// Parser definition for log sources
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ParserConfig {
    pub name: String,
    pub description: String,
    /// Source type this parser handles
    pub source_type: String,
    /// Grok/regex patterns
    pub patterns: Vec<ParserPattern>,
    /// Field mappings
    pub mappings: HashMap<String, String>,
    /// Post-processing script (optional)
    pub post_process: Option<String>,
}

/// Parser pattern
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ParserPattern {
    pub name: String,
    pub pattern: String, // Regex or grok pattern
    pub fields: Vec<String>,
}

/// Parser output - normalized event
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ParsedEvent {
    pub timestamp: DateTime<Utc>,
    pub category: EventCategory,
    pub extracted: ExtractedFields,
    pub payload: EventPayload,
    pub raw: String,
}

/// System metrics
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemMetrics {
    pub timestamp: DateTime<Utc>,
    pub cpu_usage: f64,
    pub memory_usage: u64,
    pub memory_total: u64,
    pub events_processed: u64,
    pub events_per_second: f64,
    pub alerts_generated: u64,
    pub decisions_active: u64,
    pub decisions_enforced: u64,
    pub bouncers_connected: u64,
    pub p2p_peers: u64,
    pub ebpf_drops: u64,
    pub waf_blocked: u64,
    pub fim_events: u64,
    pub process_events: u64,
}

/// Peer information for P2P
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerInfo {
    pub peer_id: String,
    pub addresses: Vec<String>,
    pub version: String,
    pub last_seen: DateTime<Utc>,
    pub decisions_shared: u64,
    pub decisions_received: u64,
    pub trust_score: f64,
}

/// Configuration for the daemon
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaemonConfig {
    pub mode: DaemonMode,
    pub api: ApiConfig,
    pub ingestion: IngestionConfig,
    pub detection: DetectionConfig,
    pub enforcement: EnforcementConfig,
    pub p2p: Option<P2pConfig>,
    pub ui: UiConfig,
    pub logging: LoggingConfig,
    pub threat_feeds: Option<Vec<FeedConfig>>,
    #[serde(default)]
    pub storage: Option<StorageConfig>,
}

/// Persistent local state configuration (alerts and active decisions stored in redb)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StorageConfig {
    #[serde(default = "default_storage_enabled")]
    pub enabled: bool,
    pub path: Option<String>,
    #[serde(default = "default_max_persisted_alerts")]
    pub max_alerts: usize,
}

fn default_storage_enabled() -> bool {
    true
}

fn default_max_persisted_alerts() -> usize {
    5000
}

impl Default for StorageConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            path: None,
            max_alerts: default_max_persisted_alerts(),
        }
    }
}

/// Daemon operating mode
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum DaemonMode {
    Standalone,
    Sensor,
    Brain,
    Bouncer,
}

/// API server configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApiConfig {
    pub listen_addr: String,
    pub tls_cert: Option<String>,
    pub tls_key: Option<String>,
    pub auth_token: Option<String>,
    pub cors_origins: Vec<String>,
}

/// Ingestion configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IngestionConfig {
    pub log_paths: Vec<String>,
    pub journal_units: Vec<String>,
    pub syslog: Option<SyslogConfig>,
    pub fim_paths: Vec<String>,
    pub network_interfaces: Vec<String>,
    pub docker: bool,
    pub containerd: bool,
}

/// Syslog listener configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyslogConfig {
    pub udp_addr: Option<String>,
    pub tcp_addr: Option<String>,
    pub tls_cert: Option<String>,
    pub tls_key: Option<String>,
}

/// Detection configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DetectionConfig {
    pub rules_dir: String,
    pub parsers_dir: String,
    pub enable_anomaly: bool,
    pub anomaly_window: u64,
    pub max_buckets: usize,
    pub bucket_ttl: u64,
}

/// Enforcement configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnforcementConfig {
    pub ebpf_enabled: bool,
    pub ebpf_interface: Option<String>,
    pub fallback_order: Vec<BouncerType>,
    #[serde(default)]
    pub bouncers: HashMap<String, BouncerConfig>,
    #[serde(default = "default_allowlist")]
    pub allowlist: Vec<String>,
}

pub fn default_allowlist() -> Vec<String> {
    vec!["127.0.0.1/32".to_string(), "::1/128".to_string()]
}

/// Bouncer configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BouncerConfig {
    pub bouncer_type: BouncerType,
    pub config: serde_json::Value,
    pub enabled: bool,
}

/// P2P configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct P2pConfig {
    pub listen_addr: String,
    pub bootstrap_peers: Vec<String>,
    pub enable_mdns: bool,
    pub enable_kad: bool,
    pub topic: String,
    pub private_key: Option<String>,
    #[serde(default)]
    pub trusted_peers: Vec<String>,
    #[serde(default)]
    pub key_file: Option<String>,
}

/// UI configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UiConfig {
    pub enabled: bool,
    pub listen_addr: String,
    pub tls_cert: Option<String>,
    pub tls_key: Option<String>,
}

/// Logging configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoggingConfig {
    pub level: String,
    pub format: LogFormat,
    pub file: Option<String>,
    pub max_size: u64,
    pub max_files: u32,
}

/// Log format
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum LogFormat {
    Json,
    Text,
    Compact,
}

impl Default for DaemonConfig {
    fn default() -> Self {
        Self {
            mode: DaemonMode::Standalone,
            api: ApiConfig {
                listen_addr: "127.0.0.1:8080".to_string(),
                tls_cert: None,
                tls_key: None,
                auth_token: None,
                cors_origins: vec!["*".to_string()],
            },
            ingestion: IngestionConfig {
                log_paths: vec!["/var/log".to_string()],
                journal_units: vec![],
                syslog: None,
                fim_paths: vec!["/etc/passwd".to_string(), "/etc/shadow".to_string()],
                network_interfaces: vec![],
                docker: true,
                containerd: true,
            },
            detection: DetectionConfig {
                rules_dir: "/etc/aegiscore/rules".to_string(),
                parsers_dir: "/etc/aegiscore/parsers".to_string(),
                enable_anomaly: true,
                anomaly_window: 300,
                max_buckets: 100000,
                bucket_ttl: 3600,
            },
            enforcement: EnforcementConfig {
                ebpf_enabled: true,
                ebpf_interface: None,
                fallback_order: vec![
                    BouncerType::Nftables,
                    BouncerType::IpTables,
                    BouncerType::Pf,
                ],
                bouncers: HashMap::new(),
                allowlist: default_allowlist(),
            },
            p2p: None,
            ui: UiConfig {
                enabled: true,
                listen_addr: "127.0.0.1:8080".to_string(),
                tls_cert: None,
                tls_key: None,
            },
            logging: LoggingConfig {
                level: "info".to_string(),
                format: LogFormat::Json,
                file: Some("/var/log/aegiscore/aegiscore.log".to_string()),
                max_size: 100 * 1024 * 1024,
                max_files: 10,
            },
            threat_feeds: None,
            storage: None,
        }
    }
}
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FeedFormat {
    PlainIp,
    Cidr,
    Netset,
    SpamhausDrop,
    Json,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TrustLevel {
    Low,
    Medium,
    High,
    Verified,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct FeedConfig {
    pub name: String,
    pub url: String,
    pub format: FeedFormat,
    pub trust_level: TrustLevel,
    pub refresh_interval_secs: u64,
    pub enabled: bool,
}

pub fn default_feeds() -> Vec<FeedConfig> {
    vec![
        FeedConfig {
            name: "FireHOL Level 1".to_string(),
            url: "https://githubusercontent.com".to_string(),
            format: FeedFormat::Netset,
            trust_level: TrustLevel::High,
            refresh_interval_secs: 3600,
            enabled: true,
        },
        FeedConfig {
            name: "Spamhaus DROP".to_string(),
            url: "https://spamhaus.org".to_string(),
            format: FeedFormat::SpamhausDrop,
            trust_level: TrustLevel::Verified,
            refresh_interval_secs: 14400,
            enabled: true,
        },
        FeedConfig {
            name: "Tor Exit Nodes".to_string(),
            url: "https://torproject.org".to_string(),
            format: FeedFormat::PlainIp,
            trust_level: TrustLevel::Medium,
            refresh_interval_secs: 7200,
            enabled: false,
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filter_expression_yaml_and_json_roundtrip() {
        let expr = FilterExpression::And(vec![
            FilterExpression::Category(EventCategory::Authentication),
            FilterExpression::Or(vec![
                FilterExpression::Contains {
                    field: "message".to_string(),
                    value: "Failed password".to_string(),
                },
                FilterExpression::Not(Box::new(FilterExpression::Always)),
            ]),
        ]);

        let yaml = serde_yaml::to_string(&expr).expect("yaml serialize");
        let from_yaml: FilterExpression = serde_yaml::from_str(&yaml).expect("yaml deserialize");
        let json = serde_json::to_string(&from_yaml).expect("json serialize");
        let from_json: FilterExpression = serde_json::from_str(&json).expect("json deserialize");

        assert!(matches!(from_json, FilterExpression::And(ref v) if v.len() == 2));
    }

    #[test]
    fn bouncer_type_accepts_iptables_alias() {
        let b: BouncerType = serde_json::from_str("\"iptables\"").expect("iptables alias");
        assert_eq!(b, BouncerType::IpTables);
    }
}
