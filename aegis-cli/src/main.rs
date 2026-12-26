//! AegisCore CLI (aegisctl) - Command-line interface for AegisCore

use aegis_common::{Decision, DecisionAction, DecisionTarget};
use anyhow::Result;
use clap::{Parser, Subcommand, ValueEnum, CommandFactory};
use clap_complete::{generate, Shell};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::time::Duration;
use tabled::{Table, Tabled};
use tokio::time::timeout;
use uuid::Uuid;

#[derive(Parser, Debug)]
#[command(name = "aegisctl", version, about = "AegisCore CLI - Control and monitor AegisCore IDS/IPS/WAF/EDR")]
struct Cli {
    #[command(subcommand)]
    command: Commands,

    /// API server URL
    #[arg(short, long, default_value = "http://127.0.0.1:8080", env = "AEGISCORE_API")]
    api_url: String,

    /// API auth token
    #[arg(long, env = "AEGISCORE_TOKEN")]
    token: Option<String>,

    /// Output format
    #[arg(short, long, value_enum, default_value = "table")]
    output: OutputFormat,

    /// Timeout in seconds
    #[arg(long, default_value = "30")]
    timeout: u64,
}

#[derive(Debug, Clone, ValueEnum)]
enum OutputFormat {
    Table,
    Json,
    Yaml,
    Csv,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Show system status
    Status,
    
    /// Show metrics
    Metrics,
    
    /// List active decisions (blocks)
    Decisions(DecisionsArgs),
    
    /// Add a new decision (block)
    Block(BlockArgs),
    
    /// Remove a decision
    Unblock(UnblockArgs),
    
    /// List alerts
    Alerts(AlertsArgs),
    
    /// List behavioral rules
    Rules(RulesArgs),
    
    /// Show anomaly metrics
    Anomalies,
    
    /// List P2P peers
    Peers,
    
    /// Get configuration
    Config,
    
    /// Explain/dry-run a log line against rules
    Explain(ExplainArgs),
    
    /// Generate shell completions
    Completions(CompletionsArgs),
}

#[derive(Parser, Debug)]
struct DecisionsArgs {
    #[command(subcommand)]
    subcommand: Option<DecisionsSubcommand>,

    /// Filter by action
    #[arg(long, global = true)]
    action: Option<String>,
    
    /// Filter by source
    #[arg(long, global = true)]
    source: Option<String>,
    
    /// Show all (including expired)
    #[arg(long, global = true)]
    all: bool,
}

#[derive(Subcommand, Debug)]
enum DecisionsSubcommand {
    /// List active decisions
    List,
}

#[derive(Parser, Debug)]
struct BlockArgs {
    /// IP address or CIDR to block
    target: String,
    
    /// Action to take
    #[arg(short, long, value_enum, default_value = "drop")]
    action: CliDecisionAction,
    
    /// Reason for block
    #[arg(short, long, default_value = "Manual block via CLI")]
    reason: String,
    
    /// Duration in seconds (0 = permanent)
    #[arg(short, long, default_value = "0")]
    duration: u64,
    
    /// Rule ID
    #[arg(long, default_value = "manual")]
    rule_id: String,
}

#[derive(Debug, Clone, ValueEnum, Serialize)]
#[serde(rename_all = "snake_case")]
enum CliDecisionAction {
    Drop,
    Reject,
    Tarpit,
    Challenge,
    Alert,
    Allow,
}

impl From<CliDecisionAction> for DecisionAction {
    fn from(a: CliDecisionAction) -> Self {
        match a {
            CliDecisionAction::Drop => DecisionAction::Drop,
            CliDecisionAction::Reject => DecisionAction::Reject,
            CliDecisionAction::Tarpit => DecisionAction::Tarpit,
            CliDecisionAction::Challenge => DecisionAction::Challenge,
            CliDecisionAction::Alert => DecisionAction::Alert,
            CliDecisionAction::Allow => DecisionAction::Allow,
        }
    }
}

#[derive(Parser, Debug)]
struct UnblockArgs {
    /// Decision ID to remove
    id: String,
}

#[derive(Parser, Debug)]
struct AlertsArgs {
    #[command(subcommand)]
    subcommand: Option<ListSubcommand>,

    /// Limit results
    #[arg(short, long, default_value = "50", global = true)]
    limit: usize,
    
    /// Filter by severity
    #[arg(long, global = true)]
    severity: Option<String>,
    
    /// Filter by rule
    #[arg(long, global = true)]
    rule: Option<String>,

    /// Filter by target site or service
    #[arg(long, global = true)]
    site: Option<String>,
}

#[derive(Parser, Debug)]
struct RulesArgs {
    #[command(subcommand)]
    subcommand: Option<ListSubcommand>,

    /// Filter by category
    #[arg(long, global = true)]
    category: Option<String>,
    
    /// Only enabled rules
    #[arg(long, global = true)]
    enabled: bool,
}

#[derive(Subcommand, Debug)]
enum ListSubcommand {
    /// List entries
    List,
}

#[derive(Parser, Debug)]
struct ExplainArgs {
    /// Log line to test
    #[arg(short, long)]
    line: Option<String>,
    
    /// Read from file
    #[arg(short, long)]
    file: Option<String>,
    
    /// Rules directory
    #[arg(short, long, default_value = "/etc/aegiscore/rules")]
    rules_dir: String,
}

#[derive(Parser, Debug)]
struct CompletionsArgs {
    /// Shell to generate completions for
    #[arg(value_enum)]
    shell: Shell,
}

#[derive(Serialize, Deserialize, Debug)]
struct LocalPeerResponse {
    peer_id: String,
    listen_addrs: Vec<String>,
    topic: String,
}

#[derive(Serialize, Deserialize, Debug)]
struct ApiResponse {
    decisions: Option<Vec<Decision>>,
    alerts: Option<Vec<AlertResponse>>,
    rules: Option<Vec<RuleResponse>>,
    peers: Option<Vec<PeerResponse>>,
    local_peer: Option<LocalPeerResponse>,
    config: Option<ConfigResponse>,
    anomaly_metrics: Option<HashMap<String, AnomalyMetric>>,
}

#[derive(Serialize, Deserialize, Debug, Tabled)]
struct DecisionRow {
    #[tabled(rename = "ID")]
    id: String,
    #[tabled(rename = "TARGET")]
    target: String,
    #[tabled(rename = "ACTION")]
    action: String,
    #[tabled(rename = "SCOPE")]
    scope: String,
    #[tabled(rename = "REASON")]
    reason: String,
    #[tabled(rename = "SOURCE")]
    source: String,
    #[tabled(rename = "CREATED")]
    created: String,
    #[tabled(rename = "EXPIRES")]
    expires: String,
}

#[derive(Serialize, Deserialize, Debug)]
struct AlertResponse {
    id: String,
    timestamp: String,
    rule_id: String,
    rule_name: String,
    severity: String,
    category: String,
    source_ip: Option<String>,
    dest_ip: Option<String>,
    message: String,
    #[serde(default)]
    metadata: HashMap<String, String>,
}

#[derive(Serialize, Deserialize, Debug, Tabled)]
struct AlertRow {
    #[tabled(rename = "TIME")]
    time: String,
    #[tabled(rename = "RULE")]
    rule: String,
    #[tabled(rename = "SEVERITY")]
    severity: String,
    #[tabled(rename = "SOURCE IP")]
    source_ip: String,
    #[tabled(rename = "SITE / TARGET")]
    site: String,
    #[tabled(rename = "MESSAGE")]
    message: String,
}

#[derive(Serialize, Deserialize, Debug)]
struct RuleResponse {
    id: String,
    name: String,
    category: String,
    severity: String,
    capacity: u64,
    leak_speed: f64,
    actions: Vec<String>,
    enabled: bool,
}

#[derive(Serialize, Deserialize, Debug, Tabled)]
struct RuleRow {
    #[tabled(rename = "ID")]
    id: String,
    #[tabled(rename = "NAME")]
    name: String,
    #[tabled(rename = "CATEGORY")]
    category: String,
    #[tabled(rename = "SEVERITY")]
    severity: String,
    #[tabled(rename = "CAPACITY")]
    capacity: u64,
    #[tabled(rename = "LEAK/S")]
    leak_speed: f64,
    #[tabled(rename = "ACTIONS")]
    actions: String,
    #[tabled(rename = "STATUS")]
    status: String,
}

#[derive(Serialize, Deserialize, Debug)]
struct StatsResponse {
    decisions_active: usize,
    actions: HashMap<String, usize>,
    scopes: HashMap<String, usize>,
    api_requests_total: u64,
    api_requests_active: usize,
    ws_connections: usize,
}

#[derive(Serialize, Deserialize, Debug, Tabled)]
struct StatsRow {
    #[tabled(rename = "METRIC")]
    metric: String,
    #[tabled(rename = "VALUE")]
    value: String,
}

#[derive(Serialize, Deserialize, Debug)]
struct PeerResponse {
    peer_id: String,
    addresses: Vec<String>,
    version: String,
    last_seen: String,
    decisions_shared: u64,
    decisions_received: u64,
    trust_score: f64,
}

#[derive(Serialize, Deserialize, Debug, Tabled)]
struct PeerRow {
    #[tabled(rename = "PEER ID")]
    peer_id: String,
    #[tabled(rename = "ADDRESSES")]
    addresses: String,
    #[tabled(rename = "VERSION")]
    version: String,
    #[tabled(rename = "LAST SEEN")]
    last_seen: String,
    #[tabled(rename = "SHARED")]
    shared: u64,
    #[tabled(rename = "TRUST")]
    trust: String,
}

#[derive(Serialize, Deserialize, Debug)]
struct ConfigResponse {
    mode: String,
    api: ApiConfigResponse,
    enforcement: EnforcementConfigResponse,
    p2p_enabled: bool,
}

#[derive(Serialize, Deserialize, Debug)]
struct ApiConfigResponse {
    listen_addr: String,
}

#[derive(Serialize, Deserialize, Debug)]
struct EnforcementConfigResponse {
    ebpf_enabled: bool,
}

#[derive(Serialize, Deserialize, Debug)]
struct AnomalyMetric {
    z_score: Option<f64>,
    mean: f64,
    stddev: f64,
}

#[derive(Serialize, Deserialize, Debug, Tabled)]
struct AnomalyRow {
    #[tabled(rename = "METRIC")]
    metric: String,
    #[tabled(rename = "Z-SCORE")]
    z_score: String,
    #[tabled(rename = "MEAN")]
    mean: String,
    #[tabled(rename = "STDDEV")]
    stddev: String,
    #[tabled(rename = "STATUS")]
    status: String,
}

struct AegisCtl {
    client: Client,
    base_url: String,
    token: Option<String>,
    timeout: Duration,
}

impl AegisCtl {
    fn new(base_url: String, token: Option<String>, timeout_secs: u64) -> Self {
        let client = Client::builder()
            .timeout(Duration::from_secs(timeout_secs))
            .build()
            .expect("Failed to create HTTP client");
        
        Self {
            client,
            base_url: base_url.trim_end_matches('/').to_string(),
            token,
            timeout: Duration::from_secs(timeout_secs),
        }
    }

    async fn get<T: for<'de> Deserialize<'de>>(&self, path: &str) -> Result<T> {
        let url = format!("{}/api/v1{}", self.base_url, path);
        let mut req = self.client.get(&url);
        if let Some(token) = &self.token {
            req = req.bearer_auth(token);
        }
        let resp = timeout(self.timeout, req.send()).await??;
        if !resp.status().is_success() {
            anyhow::bail!("API error: {}", resp.text().await?);
        }
        Ok(resp.json().await?)
    }

    async fn post<T: for<'de> Deserialize<'de>, B: Serialize>(&self, path: &str, body: &B) -> Result<T> {
        let url = format!("{}/api/v1{}", self.base_url, path);
        let mut req = self.client.post(&url).json(body);
        if let Some(token) = &self.token {
            req = req.bearer_auth(token);
        }
        let resp = timeout(self.timeout, req.send()).await??;
        if !resp.status().is_success() {
            anyhow::bail!("API error: {}", resp.text().await?);
        }
        Ok(resp.json().await?)
    }

    async fn delete(&self, path: &str) -> Result<()> {
        let url = format!("{}/api/v1{}", self.base_url, path);
        let mut req = self.client.delete(&url);
        if let Some(token) = &self.token {
            req = req.bearer_auth(token);
        }
        let resp = timeout(self.timeout, req.send()).await??;
        if !resp.status().is_success() {
            anyhow::bail!("API error: {}", resp.text().await?);
        }
        Ok(())
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    
    let ctl = AegisCtl::new(cli.api_url, cli.token, cli.timeout);

    match cli.command {
        Commands::Status => cmd_status(&ctl, cli.output).await,
        Commands::Metrics => cmd_metrics(&ctl).await,
        Commands::Decisions(args) => cmd_decisions(&ctl, args, cli.output).await,
        Commands::Block(args) => cmd_block(&ctl, args).await,
        Commands::Unblock(args) => cmd_unblock(&ctl, args).await,
        Commands::Alerts(args) => cmd_alerts(&ctl, args, cli.output).await,
        Commands::Rules(args) => cmd_rules(&ctl, args, cli.output).await,
        Commands::Anomalies => cmd_anomalies(&ctl, cli.output).await,
        Commands::Peers => cmd_peers(&ctl, cli.output).await,
        Commands::Config => cmd_config(&ctl, cli.output).await,
        Commands::Explain(args) => cmd_explain(&ctl, args).await,
        Commands::Completions(args) => cmd_completions(args),
    }
}

async fn cmd_status(ctl: &AegisCtl, format: OutputFormat) -> Result<()> {
    let stats: StatsResponse = ctl.get("/stats").await?;
    
    let mut rows = vec![
        StatsRow { metric: "Active Decisions".to_string(), value: stats.decisions_active.to_string() },
        StatsRow { metric: "API Requests Total".to_string(), value: stats.api_requests_total.to_string() },
        StatsRow { metric: "Active API Requests".to_string(), value: stats.api_requests_active.to_string() },
        StatsRow { metric: "WebSocket Connections".to_string(), value: stats.ws_connections.to_string() },
    ];
    
    for (action, count) in stats.actions {
        rows.push(StatsRow { metric: format!("Action: {}", action), value: count.to_string() });
    }
    
    output_table_or_json(&rows, format)?;
    Ok(())
}

async fn cmd_metrics(ctl: &AegisCtl) -> Result<()> {
    let resp = ctl.client.get(format!("{}/api/v1/metrics", ctl.base_url)).send().await?;
    println!("{}", resp.text().await?);
    Ok(())
}

async fn cmd_decisions(ctl: &AegisCtl, args: DecisionsArgs, format: OutputFormat) -> Result<()> {
    let response: ApiResponse = ctl.get("/decisions").await?;
    let decisions = response.decisions.unwrap_or_default();
    
    let rows: Vec<DecisionRow> = decisions.into_iter()
        .filter(|d| args.action.as_ref().map_or(true, |a| format!("{:?}", d.action).eq_ignore_ascii_case(a)))
        .filter(|d| args.source.as_ref().map_or(true, |s| format!("{:?}", d.source).eq_ignore_ascii_case(s)))
        .map(|d| DecisionRow {
            id: d.id.to_string()[..8].to_string(),
            target: format_target(&d.target),
            action: format!("{:?}", d.action),
            scope: format!("{:?}", d.scope),
            reason: d.reason,
            source: format!("{:?}", d.source),
            created: d.created_at.to_rfc3339(),
            expires: d.expires_at.map_or("Never".to_string(), |e| e.to_rfc3339()),
        })
        .collect();
    
    output_table_or_json(&rows, format)?;
    Ok(())
}

async fn cmd_block(ctl: &AegisCtl, args: BlockArgs) -> Result<()> {
    let target = if args.target.contains('/') {
        DecisionTarget::Cidr { cidr: args.target }
    } else {
        DecisionTarget::Ip { ip: args.target.parse()? }
    };
    
    let payload = serde_json::json!({
        "action": args.action,
        "target": target,
        "reason": args.reason,
        "rule_id": args.rule_id,
        "duration": if args.duration > 0 { serde_json::Value::from(args.duration) } else { serde_json::Value::Null },
    });
    
    let decision: Decision = ctl.post("/decisions", &payload).await?;
    println!("Created decision: {}", decision.id);
    println!("Target: {}", format_target(&decision.target));
    println!("Action: {:?}", decision.action);
    println!("Expires: {}", decision.expires_at.map_or("Never".to_string(), |e| e.to_rfc3339()));
    Ok(())
}

async fn cmd_unblock(ctl: &AegisCtl, args: UnblockArgs) -> Result<()> {
    if let Ok(id) = Uuid::parse_str(&args.id) {
        ctl.delete(&format!("/decisions/{}", id)).await?;
        println!("Removed decision {}", id);
        return Ok(());
    }

    let response: ApiResponse = ctl.get("/decisions").await?;
    let decisions = response.decisions.unwrap_or_default();
    let matching: Vec<Uuid> = decisions
        .into_iter()
        .filter(|d| {
            format_target(&d.target) == args.id
                || d.id.to_string().starts_with(&args.id)
        })
        .map(|d| d.id)
        .collect();

    if matching.is_empty() {
        anyhow::bail!("No decision found matching '{}'", args.id);
    }

    for id in matching {
        ctl.delete(&format!("/decisions/{}", id)).await?;
        println!("Removed decision {}", id);
    }
    Ok(())
}

async fn cmd_alerts(ctl: &AegisCtl, args: AlertsArgs, format: OutputFormat) -> Result<()> {
    let response: ApiResponse = ctl.get("/alerts").await?;
    let alerts = response.alerts.unwrap_or_default();
    
    let rows: Vec<AlertRow> = alerts.into_iter()
        .filter(|a| args.severity.as_ref().map_or(true, |s| a.severity.eq_ignore_ascii_case(s)))
        .filter(|a| args.rule.as_ref().map_or(true, |r| a.rule_id == *r))
        .filter(|a| {
            args.site.as_ref().map_or(true, |needle| {
                a.metadata
                    .get("site")
                    .map(|s| s.to_ascii_lowercase().contains(&needle.to_ascii_lowercase()))
                    .unwrap_or(false)
            })
        })
        .take(args.limit)
        .map(|a| {
            let site = a
                .metadata
                .get("site")
                .cloned()
                .unwrap_or_else(|| "-".to_string());
            let mut msg = a.message;
            if let Some(sample) = a.metadata.get("last_sample") {
                if !msg.contains(sample) {
                    msg = format!("{} | {}", msg, sample);
                }
            }
            AlertRow {
                time: a.timestamp,
                rule: a.rule_name,
                severity: a.severity,
                source_ip: a.source_ip.unwrap_or("-".to_string()),
                site,
                message: msg,
            }
        })
        .collect();
    
    output_table_or_json(&rows, format)?;
    Ok(())
}

async fn cmd_rules(ctl: &AegisCtl, args: RulesArgs, format: OutputFormat) -> Result<()> {
    let response: ApiResponse = ctl.get("/rules").await?;
    let rules = response.rules.unwrap_or_default();
    
    let rows: Vec<RuleRow> = rules.into_iter()
        .filter(|r| args.category.as_ref().map_or(true, |c| r.category.eq_ignore_ascii_case(c)))
        .filter(|r| !args.enabled || r.enabled)
        .map(|r| RuleRow {
            id: r.id,
            name: r.name,
            category: r.category,
            severity: r.severity,
            capacity: r.capacity,
            leak_speed: r.leak_speed,
            actions: r.actions.join(", "),
            status: if r.enabled { "Enabled" } else { "Disabled" }.to_string(),
        })
        .collect();
    
    output_table_or_json(&rows, format)?;
    Ok(())
}

async fn cmd_anomalies(ctl: &AegisCtl, format: OutputFormat) -> Result<()> {
    let response: ApiResponse = ctl.get("/anomalies").await?;
    let metrics = response.anomaly_metrics.unwrap_or_default();
    
    let rows: Vec<AnomalyRow> = metrics.into_iter()
        .map(|(name, m)| AnomalyRow {
            metric: name,
            z_score: m.z_score.map_or("—".to_string(), |z| format!("{:.2}", z)),
            mean: format!("{:.2}", m.mean),
            stddev: format!("{:.2}", m.stddev),
            status: m.z_score.map_or("Normal".to_string(), |z| if z.abs() > 3.0 { "ANOMALY" } else { "Normal" }.to_string()),
        })
        .collect();
    
    output_table_or_json(&rows, format)?;
    Ok(())
}

async fn cmd_peers(ctl: &AegisCtl, format: OutputFormat) -> Result<()> {
    let response: ApiResponse = ctl.get("/peers").await?;
    let peers = response.peers.unwrap_or_default();

    if matches!(format, OutputFormat::Table) {
        if let Some(local) = response.local_peer {
            println!("Local Peer ID : {}", local.peer_id);
            println!("Topic         : {}", local.topic);
            if local.listen_addrs.is_empty() {
                println!("Listen Addrs  : (initializing)");
            } else {
                println!("Listen Addrs  : {}", local.listen_addrs.join(", "));
            }
            println!();
        }
    }

    let rows: Vec<PeerRow> = peers.into_iter()
        .map(|p| PeerRow {
            peer_id: p.peer_id[..12.min(p.peer_id.len())].to_string(),
            addresses: p.addresses.join(", "),
            version: p.version,
            last_seen: p.last_seen,
            shared: p.decisions_shared,
            trust: format!("{:.0}%", p.trust_score * 100.0),
        })
        .collect();

    output_table_or_json(&rows, format)?;
    Ok(())
}

async fn cmd_config(ctl: &AegisCtl, format: OutputFormat) -> Result<()> {
    let response: ApiResponse = ctl.get("/config").await?;
    let config = response.config.unwrap_or(ConfigResponse {
        mode: "unknown".to_string(),
        api: ApiConfigResponse { listen_addr: "unknown".to_string() },
        enforcement: EnforcementConfigResponse { ebpf_enabled: false },
        p2p_enabled: false,
    });
    
    let rows = vec![
        StatsRow { metric: "Mode".to_string(), value: config.mode },
        StatsRow { metric: "API Listen".to_string(), value: config.api.listen_addr },
        StatsRow { metric: "eBPF Enabled".to_string(), value: config.enforcement.ebpf_enabled.to_string() },
        StatsRow { metric: "P2P Enabled".to_string(), value: config.p2p_enabled.to_string() },
    ];
    
    output_table_or_json(&rows, format)?;
    Ok(())
}

async fn cmd_explain(_ctl: &AegisCtl, args: ExplainArgs) -> Result<()> {
    println!("Explain functionality not yet implemented");
    println!("Rules dir: {}", args.rules_dir);
    if let Some(line) = args.line {
        println!("Line: {}", line);
    }
    if let Some(file) = args.file {
        println!("File: {}", file);
    }
    Ok(())
}

fn cmd_completions(args: CompletionsArgs) -> Result<()> {
    let mut cmd = <Cli as CommandFactory>::command();
    generate(args.shell, &mut cmd, "aegisctl", &mut std::io::stdout());
    Ok(())
}

fn format_target(target: &DecisionTarget) -> String {
    match target {
        DecisionTarget::Ip { ip } => ip.to_string(),
        DecisionTarget::Cidr { cidr } => cidr.clone(),
        DecisionTarget::Asn { asn } => format!("AS{}", asn),
        DecisionTarget::Country { code } => format!("Country: {}", code),
        DecisionTarget::User { id } => format!("User: {}", id),
        DecisionTarget::Session { id } => format!("Session: {}", id),
        DecisionTarget::Container { id } => format!("Container: {}", id),
        DecisionTarget::Process { pid } => format!("PID: {}", pid),
        DecisionTarget::FilePath { path } => format!("Path: {}", path),
    }
}

fn output_table_or_json<T: Tabled + Serialize>(items: &[T], format: OutputFormat) -> Result<()> {
    match format {
        OutputFormat::Table => {
            if items.is_empty() {
                println!("No results");
            } else {
                println!("{}", Table::new(items).to_string());
            }
        }
        OutputFormat::Json => {
            println!("{}", serde_json::to_string_pretty(items)?);
        }
        OutputFormat::Yaml => {
            println!("{}", serde_yaml::to_string(items)?);
        }
        OutputFormat::Csv => {
            if !items.is_empty() {
                let mut wtr = csv::Writer::from_writer(std::io::stdout());
                for item in items {
                    wtr.serialize(item)?;
                }
                wtr.flush()?;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn anomalies_response_deserializes() {
        let json = r#"{
            "anomaly_metrics": {
                "events_per_sec": {"mean": 2.24, "stddev": 3.72, "z_score": 0.21}
            },
            "metrics": {
                "events_per_sec": {"mean": 2.24, "stddev": 3.72, "z_score": 0.21}
            },
            "stats": {"alerts_generated": 0, "anomalies_detected": 0, "metrics_tracked": 2}
        }"#;
        let parsed: ApiResponse = serde_json::from_str(json).expect("decode anomalies payload");
        let metrics = parsed.anomaly_metrics.expect("anomaly_metrics present");
        assert!(metrics.contains_key("events_per_sec"));
    }
}