//! Ingestion Manager - Handles log collection from multiple sources

use aegis_common::{
    Alert, EventCategory, EventPayload, EventSource, ExtractedFields, FsEventType, IngestionConfig,
    SecurityEvent, SyslogConfig,
};
use anyhow::Result;
use chrono::Utc;
use notify::{Config, Event as NotifyEvent, RecommendedWatcher, RecursiveMode, Watcher};
use once_cell::sync::Lazy;
use regex::Regex;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncSeekExt, BufReader};
use tokio::process::Command;
use tokio::sync::mpsc;
use tokio::time::interval;
use tracing::{debug, info, warn};
use uuid::Uuid;

static IPV4_REGEX: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"\b(?:\d{1,3}\.){3}\d{1,3}\b").expect("valid IPv4 regex"));
static IPV6_REGEX: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"\b(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}\b").expect("valid IPv6 regex"));
static SSH_USER_REGEX: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?i)(?:Failed (?:password|publickey) for (?:invalid user )?|Invalid user )(?P<user>\S+)\s+from\b")
        .expect("valid SSH user regex")
});
static PAM_USER_REGEX: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(?i)\buser=(?P<user>[a-zA-Z0-9._-]+)").expect("valid PAM user regex"));
static SUDO_USER_REGEX: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(?i)sudo:\s+(?P<user>[a-zA-Z0-9._-]+)\s+:").expect("valid sudo user regex"));
static HTTP_ACCESS_REGEX: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r#""(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH)\s+(\S+)\s+HTTP/[0-9.]+"\s+(\d{3})\b"#)
        .expect("valid HTTP access regex")
});

static VHOST_LOG_PREFIX_REGEX: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"^([a-zA-Z0-9.-]+\.[a-zA-Z]{2,}):\d+\s+(?:\d{1,3}\.){3}\d{1,3}\b")
        .expect("valid vhost prefix regex")
});

pub struct IngestionManager {
    config: IngestionConfig,
    /// Parsed log lines are security events and must reach the detection engine.
    event_tx: mpsc::Sender<SecurityEvent>,
    /// FIM and other ingestion-originated alerts.
    alert_tx: mpsc::Sender<aegis_common::Alert>,
    site_map: Arc<HashMap<String, String>>,
    watchers: Vec<RecommendedWatcher>,
    shutdown_tx: tokio::sync::broadcast::Sender<()>,
}

impl IngestionManager {
    pub async fn new(
        config: IngestionConfig,
        event_tx: mpsc::Sender<SecurityEvent>,
        alert_tx: mpsc::Sender<aegis_common::Alert>,
    ) -> Result<Self> {
        let (shutdown_tx, _) = tokio::sync::broadcast::channel(1);
        let site_map = Arc::new(discover_webserver_sites());
        Ok(Self {
            config,
            event_tx,
            alert_tx,
            site_map,
            watchers: Vec::new(),
            shutdown_tx,
        })
    }

    pub async fn start(&mut self) -> Result<()> {
        // Start file log tailing
        self.start_file_tailing().await?;

        // Automatically stream systemd-journald if no plain-text system log exists,
        // or if configured when journald units are used without text syslog files.
        self.start_journal_monitoring().await?;

        // Start syslog listener
        if let Some(syslog) = &self.config.syslog {
            self.start_syslog_listener(syslog).await?;
        }

        // Start FIM monitoring
        if !self.config.fim_paths.is_empty() {
            self.start_fim_monitoring().await?;
        }

        // Start Docker/containerd log collection
        if self.config.docker {
            self.start_docker_logs().await?;
        }
        if self.config.containerd {
            self.start_containerd_logs().await?;
        }

        info!("Ingestion manager started");
        Ok(())
    }

    fn is_tailable_log_file(path: &Path) -> bool {
        if !path.is_file() {
            return false;
        }
        let ext = path
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        !matches!(ext.as_str(), "gz" | "xz" | "bz2" | "zst" | "zip")
    }

    async fn start_file_tailing(&mut self) -> Result<()> {
        let event_tx = self.event_tx.clone();
        let site_map = self.site_map.clone();

        for path_str in &self.config.log_paths {
            let path = PathBuf::from(path_str);
            let event_tx = event_tx.clone();
            let site_map = site_map.clone();
            let mut shutdown_rx = self.shutdown_tx.subscribe();

            if path.is_dir() {
                let mut tracked = HashSet::new();
                let task_shutdown = self.shutdown_tx.subscribe();

                if let Ok(entries) = std::fs::read_dir(&path) {
                    for entry in entries.flatten() {
                        let file_path = entry.path();
                        if Self::is_tailable_log_file(&file_path) && tracked.insert(file_path.clone()) {
                            let initial_pos = std::fs::metadata(&file_path)
                                .map(|m| m.len())
                                .unwrap_or(0);
                            tokio::spawn(Self::tail_file(
                                file_path,
                                event_tx.clone(),
                                site_map.clone(),
                                task_shutdown.resubscribe(),
                                initial_pos,
                            ));
                        }
                    }
                }

                // Watch directory for new files
                let (tx, mut rx) = tokio::sync::mpsc::channel(100);
                let mut watcher: RecommendedWatcher = Watcher::new(
                    move |res: Result<NotifyEvent, notify::Error>| {
                        if let Ok(event) = res {
                            let _ = tx.blocking_send(event);
                        }
                    },
                    Config::default(),
                )?;
                watcher.watch(&path, RecursiveMode::Recursive)?;
                self.watchers.push(watcher);

                tokio::spawn(async move {
                    loop {
                        tokio::select! {
                            Some(event) = rx.recv() => {
                                for p in event.paths {
                                    if Self::is_tailable_log_file(&p) && tracked.insert(p.clone()) {
                                        tokio::spawn(Self::tail_file(
                                            p,
                                            event_tx.clone(),
                                            site_map.clone(),
                                            task_shutdown.resubscribe(),
                                            0,
                                        ));
                                    }
                                }
                            }
                            _ = shutdown_rx.recv() => break,
                        }
                    }
                });
            } else {
                // Tail single file from its current EOF at startup
                let initial_pos = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
                tokio::spawn(Self::tail_file(
                    path.clone(),
                    event_tx,
                    site_map,
                    shutdown_rx,
                    initial_pos,
                ));
            }
        }

        Ok(())
    }

    async fn tail_file(
        path: PathBuf,
        event_tx: mpsc::Sender<SecurityEvent>,
        site_map: Arc<HashMap<String, String>>,
        mut shutdown_rx: tokio::sync::broadcast::Receiver<()>,
        mut position: u64,
    ) {
        use tokio::fs::File;

        let mut interval = interval(Duration::from_millis(500));
        let mut missing_ticks: u64 = 0;

        loop {
            tokio::select! {
                _ = interval.tick() => {}
                _ = shutdown_rx.recv() => break,
            }

            if !path.exists() {
                missing_ticks = missing_ticks.saturating_add(1);
                // Throttle missing-path checks to every 5s (10 ticks * 500ms)
                if missing_ticks % 10 != 1 {
                    continue;
                }
            } else {
                missing_ticks = 0;
            }

            let file = match File::open(&path).await {
                Ok(f) => f,
                Err(e) => {
                    debug!("Failed to open {}: {}", path.display(), e);
                    continue;
                }
            };

            let metadata = match file.metadata().await {
                Ok(m) => m,
                Err(_) => continue,
            };

            if !metadata.is_file() {
                continue;
            }

            if metadata.len() < position {
                // File rotated
                position = 0;
            }

            if metadata.len() == position {
                continue;
            }

            let mut reader = BufReader::new(file);
            let _ = reader.seek(std::io::SeekFrom::Start(position)).await;

            let mut line = String::new();
            while reader.read_line(&mut line).await.unwrap_or(0) > 0 {
                let trimmed = line.trim();
                if !trimmed.is_empty() {
                    if let Ok(event) = Self::parse_log_line_with_sites(&path, trimmed, position, &site_map) {
                        debug!("Tailed log event {} from {}", event.id, path.display());
                        let _ = event_tx.send(event).await;
                    }
                }
                line.clear();
            }

            position = reader.stream_position().await.unwrap_or(metadata.len());
        }
    }

    #[allow(dead_code)]
    fn parse_log_line(path: &PathBuf, line: &str, line_number: u64) -> Result<SecurityEvent> {
        let empty = HashMap::new();
        Self::parse_log_line_with_sites(path, line, line_number, &empty)
    }

    fn parse_log_line_with_sites(
        path: &PathBuf,
        line: &str,
        line_number: u64,
        site_map: &HashMap<String, String>,
    ) -> Result<SecurityEvent> {
        // Basic syslog/CEF parsing - would be extended with grok patterns
        let now = Utc::now();

        let mut event = SecurityEvent {
            id: Uuid::new_v4(),
            timestamp: now,
            ingested_at: now,
            source: EventSource::File {
                path: path.to_string_lossy().to_string(),
                line_number,
            },
            category: EventCategory::Unknown,
            payload: EventPayload::Text(line.to_string()),
            extracted: ExtractedFields::default(),
            enrichment: None,
        };

        // Try to extract IP addresses, user IDs, and HTTP access fields
        if let Some(ip) = Self::extract_first_ip(line) {
            event.extracted.source_ip = Some(ip);
        }
        if let Some(caps) = SSH_USER_REGEX
            .captures(line)
            .or_else(|| SUDO_USER_REGEX.captures(line))
            .or_else(|| PAM_USER_REGEX.captures(line))
        {
            if let Some(user) = caps.name("user") {
                event.extracted.user_id = Some(user.as_str().to_string());
            }
        }
        if let Some(caps) = HTTP_ACCESS_REGEX.captures(line) {
            event.extracted.method = caps.get(1).map(|m| m.as_str().to_string());
            event.extracted.path = caps.get(2).map(|m| m.as_str().to_string());
            if let Some(code) = caps.get(3).and_then(|m| m.as_str().parse::<u16>().ok()) {
                event.extracted.status_code = Some(code);
            }
        }

        // Try to categorize based on path and recognizable syslog facility prefixes
        let path_str = path.to_string_lossy();
        event.category = if path_str.contains("auth") || path_str.contains("secure") {
            EventCategory::Authentication
        } else if path_str.contains("nginx") || path_str.contains("apache") || path_str.contains("http") {
            EventCategory::WebAttack
        } else if path_str.contains("firewall") || path_str.contains("iptables") {
            EventCategory::NetworkConnection
        } else if line.contains("sshd[") || line.contains("sshd-session[") || line.contains("sudo:") || line.contains("pam_unix(") {
            EventCategory::Authentication
        } else if event.extracted.status_code.is_some() {
            EventCategory::WebAttack
        } else {
            EventCategory::Unknown
        };

        event.extracted.service = derive_service_name(path, line, site_map);
        event
            .extracted
            .tags
            .insert("log_path".to_string(), path_str.to_string());
        if let Some(svc) = &event.extracted.service {
            event.extracted.tags.insert("site".to_string(), svc.clone());
        }

        Ok(event)
    }

    fn extract_first_ip(text: &str) -> Option<std::net::IpAddr> {
        if let Some(m) = IPV4_REGEX.find(text) {
            return m.as_str().parse().ok();
        }
        if let Some(m) = IPV6_REGEX.find(text) {
            return m.as_str().parse().ok();
        }
        None
    }

    fn has_active_system_text_logs(&self) -> bool {
        self.config.log_paths.iter().any(|raw| {
            let p = Path::new(raw);
            if !p.is_file() {
                return false;
            }
            let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
            matches!(name, "auth.log" | "syslog" | "secure" | "messages" | "kern.log")
        })
    }

    async fn start_journal_monitoring(&self) -> Result<()> {
        if self.has_active_system_text_logs() {
            info!("Plain-text system logs detected; journald auto-stream skipped to avoid duplicates");
            return Ok(());
        }

        let journalctl_available = std::process::Command::new("journalctl")
            .arg("--version")
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);

        if !journalctl_available {
            info!("journalctl unavailable and no system log files exist yet; waiting for log_paths");
            return Ok(());
        }

        let event_tx = self.event_tx.clone();
        let site_map = self.site_map.clone();
        let mut shutdown_rx = self.shutdown_tx.subscribe();
        let units = self.config.journal_units.clone();

        tokio::spawn(async move {
            let mut backoff_secs = 2u64;
            let journal_source = PathBuf::from("journald://systemd");

            loop {
                let mut cmd = Command::new("journalctl");
                cmd.args(["-f", "-n", "0", "-o", "short-iso", "--no-pager"]);
                // If user narrowed units beyond defaults on a journald-only box, keep full stream
                // unless explicit custom units were provided, because SSH/sudo unit names differ across OSes.
                if !units.is_empty()
                    && !units.iter().any(|u| u == "sshd" || u == "ssh")
                {
                    for u in &units {
                        cmd.args(["-u", u]);
                    }
                }
                cmd.stdout(std::process::Stdio::piped());
                cmd.stderr(std::process::Stdio::null());
                cmd.kill_on_drop(true);

                let mut child = match cmd.spawn() {
                    Ok(c) => {
                        backoff_secs = 2;
                        info!("Started systemd-journald live stream (no rsyslog text files found)");
                        c
                    }
                    Err(e) => {
                        warn!("Failed to start journalctl stream: {}", e);
                        tokio::select! {
                            _ = tokio::time::sleep(Duration::from_secs(backoff_secs)) => {}
                            _ = shutdown_rx.recv() => break,
                        }
                        backoff_secs = (backoff_secs * 2).min(60);
                        continue;
                    }
                };

                let Some(stdout) = child.stdout.take() else {
                    let _ = child.kill().await;
                    break;
                };

                let mut lines = BufReader::new(stdout).lines();
                let mut line_num = 0u64;
                loop {
                    tokio::select! {
                        res = lines.next_line() => {
                            match res {
                                Ok(Some(line)) => {
                                    let trimmed = line.trim();
                                    if !trimmed.is_empty() {
                                        line_num = line_num.saturating_add(1);
                                        if let Ok(event) = Self::parse_log_line_with_sites(
                                            &journal_source,
                                            trimmed,
                                            line_num,
                                            &site_map,
                                        ) {
                                            let _ = event_tx.send(event).await;
                                        }
                                    }
                                }
                                Ok(None) => break,
                                Err(e) => {
                                    warn!("journalctl stream read error: {}", e);
                                    break;
                                }
                            }
                        }
                        _ = shutdown_rx.recv() => {
                            let _ = child.kill().await;
                            return;
                        }
                    }
                }

                let _ = child.wait().await;
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_secs(backoff_secs)) => {}
                    _ = shutdown_rx.recv() => break,
                }
            }
        });

        Ok(())
    }

    async fn start_syslog_listener(&self, _config: &SyslogConfig) -> Result<()> {
        // Would bind UDP/TCP sockets for syslog
        info!("Syslog listener not yet implemented");
        Ok(())
    }

    async fn start_fim_monitoring(&mut self) -> Result<()> {
        // File Integrity Monitoring using notify (inotify on Linux)
        let alert_tx = self.alert_tx.clone();
        let event_tx = self.event_tx.clone();
        let paths = self.config.fim_paths.clone();
        let mut shutdown_rx = self.shutdown_tx.subscribe();

        let (tx, mut rx) = tokio::sync::mpsc::channel(256);
        let mut watcher: RecommendedWatcher = Watcher::new(
            move |res: Result<NotifyEvent, notify::Error>| {
                if let Ok(event) = res {
                    let _ = tx.blocking_send(event);
                }
            },
            Config::default(),
        )?;

        // Watch all resolved paths (supporting '*' wildcards such as /home/*/.ssh/authorized_keys)
        let resolved_paths = expand_fim_paths(&paths);
        for path in &resolved_paths {
            if path.exists() {
                if let Err(e) = watcher.watch(path, RecursiveMode::Recursive) {
                    warn!("Failed to watch FIM path {}: {}", path.display(), e);
                }
            } else {
                debug!("FIM path {} does not exist, skipping", path.display());
            }
        }

        self.watchers.push(watcher);

        tokio::spawn(async move {
            info!("FIM monitoring watching: {:?}", resolved_paths);
            loop {
                tokio::select! {
                    Some(event) = rx.recv() => {
                        if !matches!(
                            event.kind,
                            notify::EventKind::Create(_)
                                | notify::EventKind::Modify(_)
                                | notify::EventKind::Remove(_)
                                | notify::EventKind::Any
                        ) {
                            continue;
                        }

                        let fs_event_type = match event.kind {
                            notify::EventKind::Create(_) => FsEventType::Create,
                            notify::EventKind::Remove(_) => FsEventType::Delete,
                            _ => FsEventType::Modify,
                        };

                        for changed in event.paths {
                            let path_str = changed.display().to_string();
                            let now = Utc::now();

                            let sec_event = SecurityEvent {
                                id: Uuid::new_v4(),
                                timestamp: now,
                                ingested_at: now,
                                source: EventSource::Filesystem {
                                    path: path_str.clone(),
                                    event_type: fs_event_type.clone(),
                                },
                                category: EventCategory::FileModification,
                                payload: EventPayload::Text(format!(
                                    "FIM {:?} on {}",
                                    fs_event_type, path_str
                                )),
                                extracted: ExtractedFields {
                                    service: Some("filesystem".to_string()),
                                    path: Some(path_str.clone()),
                                    tags: HashMap::from([
                                        ("site".to_string(), "filesystem".to_string()),
                                        ("log_path".to_string(), path_str.clone()),
                                    ]),
                                    ..Default::default()
                                },
                                enrichment: None,
                            };
                            let _ = event_tx.try_send(sec_event.clone());

                            let alert = Alert {
                                id: Uuid::new_v4(),
                                timestamp: now,
                                rule_id: "fim-change".to_string(),
                                rule_name: "File Integrity Change".to_string(),
                                severity: aegis_common::Severity::Medium,
                                category: EventCategory::FileModification,
                                source_ip: None,
                                dest_ip: None,
                                message: format!("Watched file modified: {}", path_str),
                                events: vec![sec_event.id],
                                metadata: HashMap::from([
                                    ("site".to_string(), "filesystem".to_string()),
                                    ("log_path".to_string(), path_str.clone()),
                                    ("path".to_string(), path_str.clone()),
                                    (
                                        "sample_requests".to_string(),
                                        serde_json::to_string(&vec![format!(
                                            "{:?} {}",
                                            fs_event_type, path_str
                                        )])
                                        .unwrap_or_default(),
                                    ),
                                ]),
                                decision_id: None,
                            };
                            let _ = alert_tx.try_send(alert);
                        }
                    }
                    _ = shutdown_rx.recv() => break,
                }
            }
        });

        Ok(())
    }

    async fn start_docker_logs(&self) -> Result<()> {
        info!("Docker log collection not yet implemented");
        Ok(())
    }

    async fn start_containerd_logs(&self) -> Result<()> {
        info!("Containerd log collection not yet implemented");
        Ok(())
    }

    pub async fn shutdown(&self) -> Result<()> {
        let _ = self.shutdown_tx.send(());
        Ok(())
    }
}

/// Expand '*' path-segment globs (e.g. `/home/*/.ssh/authorized_keys`) into concrete existing paths.
fn expand_fim_paths(patterns: &[String]) -> Vec<PathBuf> {
    let mut results = Vec::new();
    let mut seen = HashSet::new();

    for pattern in patterns {
        if !pattern.contains('*') {
            let pb = PathBuf::from(pattern);
            if seen.insert(pb.clone()) {
                results.push(pb);
            }
            continue;
        }

        let normalized = pattern.trim();
        let is_abs = normalized.starts_with('/');
        let segments: Vec<&str> = normalized.split('/').filter(|s| !s.is_empty()).collect();
        let mut frontier = vec![if is_abs { PathBuf::from("/") } else { PathBuf::new() }];

        for seg in segments {
            let mut next = Vec::new();
            for base in &frontier {
                if seg == "*" {
                    if let Ok(entries) = std::fs::read_dir(base) {
                        for entry in entries.flatten() {
                            next.push(entry.path());
                        }
                    }
                } else if seg.contains('*') {
                    let prefix = seg.split('*').next().unwrap_or("");
                    let suffix = seg.rsplit('*').next().unwrap_or("");
                    if let Ok(entries) = std::fs::read_dir(base) {
                        for entry in entries.flatten() {
                            let name = entry.file_name();
                            let s = name.to_string_lossy();
                            if s.starts_with(prefix) && s.ends_with(suffix) {
                                next.push(entry.path());
                            }
                        }
                    }
                } else {
                    next.push(base.join(seg));
                }
            }
            frontier = next;
            if frontier.is_empty() {
                break;
            }
        }

        for candidate in frontier {
            if candidate.exists() && seen.insert(candidate.clone()) {
                results.push(candidate);
            }
        }
    }

    results
}

/// Inspect enabled Apache/Nginx vhost configs once at startup to map log files to ServerName domains.
fn discover_webserver_sites() -> HashMap<String, String> {
    let mut map = HashMap::new();
    for dir in ["/etc/apache2/sites-enabled", "/etc/nginx/sites-enabled"] {
        let Ok(entries) = std::fs::read_dir(dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let p = entry.path();
            if !p.is_file() {
                continue;
            }
            if let Ok(content) = std::fs::read_to_string(&p) {
                parse_vhost_log_mappings(&content, &mut map);
            }
        }
    }
    map
}

fn parse_vhost_log_mappings(content: &str, out: &mut HashMap<String, String>) {
    let mut current_server: Option<String> = None;
    for raw_line in content.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let tokens: Vec<&str> = trimmed.split_whitespace().collect();
        if tokens.is_empty() {
            continue;
        }
        let key = tokens[0].to_ascii_lowercase();
        if matches!(key.as_str(), "servername" | "server_name") {
            for candidate in tokens.iter().skip(1) {
                let clean = candidate.trim_end_matches(';');
                if !clean.is_empty() && clean != "_" && clean != "localhost" {
                    current_server = Some(clean.to_string());
                    break;
                }
            }
        } else if matches!(key.as_str(), "customlog" | "access_log") {
            if let Some(raw_log_path) = tokens.get(1) {
                let resolved = raw_log_path
                    .trim_matches('"')
                    .trim_end_matches(';')
                    .replace("${APACHE_LOG_DIR}", "/var/log/apache2");
                if let Some(site) = &current_server {
                    out.insert(resolved.clone(), site.clone());
                    if let Some(file_name) = Path::new(&resolved).file_name().and_then(|s| s.to_str()) {
                        // Prefer specific site names over generic defaults when multiple vhosts share access.log
                        out.entry(file_name.to_string()).or_insert_with(|| site.clone());
                    }
                }
            }
        }
    }
}

fn derive_service_name(
    path: &Path,
    line: &str,
    site_map: &HashMap<String, String>,
) -> Option<String> {
    if let Some(caps) = VHOST_LOG_PREFIX_REGEX.captures(line) {
        if let Some(host) = caps.get(1) {
            return Some(host.as_str().to_string());
        }
    }

    let full = path.to_string_lossy();
    if let Some(site) = site_map.get(full.as_ref()) {
        return Some(site.clone());
    }
    if let Some(file_name) = path.file_name().and_then(|s| s.to_str()) {
        if let Some(site) = site_map.get(file_name) {
            return Some(site.clone());
        }
        let lower = file_name.to_ascii_lowercase();
        for suffix in [
            "-ssl-access.log",
            "-ssl_access.log",
            "_ssl_access.log",
            "-access.log",
            "_access.log",
            ".access.log",
            "-error.log",
            "_error.log",
        ] {
            if let Some(prefix) = lower.strip_suffix(suffix) {
                if !prefix.is_empty() && prefix != "other_vhosts" {
                    return Some(prefix.to_string());
                }
            }
        }
        if lower == "access.log" || lower == "error.log" {
            if let Some(parent) = path.parent().and_then(|p| p.file_name()).and_then(|s| s.to_str()) {
                return Some(parent.to_string());
            }
        }
    }

    if line.contains("sshd[") || line.contains("sshd-session[") {
        return Some("sshd".to_string());
    }
    if line.contains("sudo:") {
        return Some("sudo".to_string());
    }
    if full.contains("auth") || full.contains("secure") {
        return Some("ssh/auth".to_string());
    }
    if full.contains("journald") {
        return Some("journald".to_string());
    }

    path.file_name()
        .and_then(|s| s.to_str())
        .map(str::to_string)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detection::{DetectionEngine, EngineConfig};

    #[tokio::test]
    async fn tail_file_and_detection_triggers_on_ten_lines() {
        let dir = std::env::temp_dir().join(format!("aegis-test-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let log_path = dir.join("auth.log");
        std::fs::write(&log_path, "").unwrap();

        let (event_tx, mut event_rx) = mpsc::channel(100);
        let (alert_tx, mut alert_rx) = mpsc::channel(100);
        let (decision_tx, mut decision_rx) = mpsc::channel(100);

        let engine = std::sync::Arc::new(DetectionEngine::new(
            EngineConfig::default(),
            alert_tx.clone(),
            decision_tx,
        ));
        let rule_yaml = include_str!("../../aegis-rules/rules/ssh-bruteforce.yaml");
        engine.add_rule(serde_yaml::from_str(rule_yaml).unwrap());

        let mut mgr = IngestionManager::new(
            IngestionConfig {
                log_paths: vec![log_path.display().to_string()],
                journal_units: vec![],
                syslog: None,
                fim_paths: vec![],
                network_interfaces: vec![],
                docker: false,
                containerd: false,
            },
            event_tx,
            alert_tx,
        )
        .await
        .unwrap();
        mgr.start().await.unwrap();

        let mut f = std::fs::OpenOptions::new().append(true).open(&log_path).unwrap();
        use std::io::Write;
        for i in 0..10 {
            writeln!(
                f,
                "Dec 16 23:00:0{} e2e-host sshd[1234]: Failed password for invalid user admin from 198.51.100.42 port 5432{} ssh2",
                i, i
            )
            .unwrap();
        }
        drop(f);

        let mut count = 0;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while count < 10 && tokio::time::Instant::now() < deadline {
            if let Ok(Some(ev)) = tokio::time::timeout(Duration::from_millis(500), event_rx.recv()).await {
                engine.process_event(&ev).await.unwrap();
                count += 1;
            }
        }
        mgr.shutdown().await.unwrap();
        let _ = std::fs::remove_dir_all(&dir);

        assert_eq!(count, 10, "expected 10 tailed events");
        assert!(alert_rx.try_recv().is_ok(), "expected ssh alert");
        assert!(decision_rx.try_recv().is_ok(), "expected ssh decision");
    }

    #[test]
    fn expand_fim_paths_resolves_user_ssh_glob() {
        let dir = std::env::temp_dir().join(format!("aegis-fim-glob-{}", Uuid::new_v4()));
        let u1 = dir.join("alice").join(".ssh");
        let u2 = dir.join("bob").join(".ssh");
        std::fs::create_dir_all(&u1).unwrap();
        std::fs::create_dir_all(&u2).unwrap();
        let f1 = u1.join("authorized_keys");
        let f2 = u2.join("authorized_keys");
        std::fs::write(&f1, "ssh-ed25519 AAAA alice").unwrap();
        std::fs::write(&f2, "ssh-ed25519 BBBB bob").unwrap();

        let pattern = format!("{}/*/.ssh/authorized_keys", dir.display());
        let resolved = expand_fim_paths(&[pattern, "/etc/passwd".to_string()]);

        assert!(resolved.contains(&f1));
        assert!(resolved.contains(&f2));
        assert!(resolved.contains(&PathBuf::from("/etc/passwd")));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn journald_short_iso_line_parses_and_triggers_ssh_rule() {
        let (alert_tx, mut alert_rx) = mpsc::channel(32);
        let (decision_tx, mut decision_rx) = mpsc::channel(32);
        let engine = DetectionEngine::new(EngineConfig::default(), alert_tx, decision_tx);
        let rule_yaml = include_str!("../../aegis-rules/rules/ssh-bruteforce.yaml");
        engine.add_rule(serde_yaml::from_str(rule_yaml).unwrap());

        let source = PathBuf::from("journald://systemd");
        for i in 1..=10u64 {
            let line = "2026-12-19T00:15:00-0500 debian13 sshd[9123]: Failed password for invalid user root from 198.51.100.88 port 51234 ssh2";
            let ev = IngestionManager::parse_log_line(&source, line, i).unwrap();
            assert_eq!(ev.category, EventCategory::Authentication);
            engine.process_event(&ev).await.unwrap();
        }

        assert!(alert_rx.try_recv().is_ok(), "expected alert from journald short-iso lines");
        assert!(decision_rx.try_recv().is_ok(), "expected drop decision from journald short-iso lines");
    }

    #[test]
    fn site_mapping_and_http_service_derivation_work() {
        let mut map = HashMap::new();
        let apache_conf = r#"
<VirtualHost *:443>
    ServerName breachhunters.com
    CustomLog ${APACHE_LOG_DIR}/breachhunters-access.log combined
</VirtualHost>
<VirtualHost *:443>
    ServerName sarika.breachhunters.com
    CustomLog ${APACHE_LOG_DIR}/sarika-access.log combined
</VirtualHost>
"#;
        parse_vhost_log_mappings(apache_conf, &mut map);

        let bh_log = PathBuf::from("/var/log/apache2/breachhunters-access.log");
        let line = r#"203.0.113.10 - - [26/Dec/2026:11:00:00 -0500] "GET /.env HTTP/1.1" 404 1085 "-" "curl/8.0""#;
        let ev = IngestionManager::parse_log_line_with_sites(&bh_log, line, 1, &map).unwrap();
        assert_eq!(ev.extracted.service.as_deref(), Some("breachhunters.com"));
        assert_eq!(ev.extracted.path.as_deref(), Some("/.env"));
        assert_eq!(ev.extracted.status_code, Some(404));
        assert_eq!(
            ev.extracted.tags.get("site").map(String::as_str),
            Some("breachhunters.com")
        );

        let other_log = PathBuf::from("/var/log/apache2/other_vhosts_access.log");
        let vhost_line = r#"gantas.invitation.breachhunters.com:443 20.199.182.223 - - [26/Dec/2026:11:00:00 -0500] "GET /wp-login.php HTTP/1.1" 503 500 "-" "bot""#;
        let ev2 = IngestionManager::parse_log_line_with_sites(&other_log, vhost_line, 2, &map).unwrap();
        assert_eq!(
            ev2.extracted.service.as_deref(),
            Some("gantas.invitation.breachhunters.com")
        );
        assert_eq!(ev2.extracted.source_ip, Some("20.199.182.223".parse().unwrap()));
    }
}