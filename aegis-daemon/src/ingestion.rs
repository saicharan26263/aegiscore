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
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::io::AsyncSeekExt;
use tokio::sync::mpsc;
use tokio::time::interval;
use tracing::{debug, info};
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

pub struct IngestionManager {
    config: IngestionConfig,
    /// Parsed log lines are security events and must reach the detection engine.
    event_tx: mpsc::Sender<SecurityEvent>,
    /// FIM and other ingestion-originated alerts.
    alert_tx: mpsc::Sender<aegis_common::Alert>,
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
        Ok(Self {
            config,
            event_tx,
            alert_tx,
            watchers: Vec::new(),
            shutdown_tx,
        })
    }

    pub async fn start(&mut self) -> Result<()> {
        // Start file log tailing
        self.start_file_tailing().await?;

        // Start journal monitoring
        if !self.config.journal_units.is_empty() {
            self.start_journal_monitoring().await?;
        }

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

        for path_str in &self.config.log_paths {
            let path = PathBuf::from(path_str);
            let event_tx = event_tx.clone();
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
                tokio::spawn(Self::tail_file(path.clone(), event_tx, shutdown_rx, initial_pos));
            }
        }

        Ok(())
    }

    async fn tail_file(
        path: PathBuf,
        event_tx: mpsc::Sender<SecurityEvent>,
        mut shutdown_rx: tokio::sync::broadcast::Receiver<()>,
        mut position: u64,
    ) {
        use tokio::fs::File;
        use tokio::io::{AsyncBufReadExt, BufReader};

        let mut interval = interval(Duration::from_millis(500));

        loop {
            tokio::select! {
                _ = interval.tick() => {}
                _ = shutdown_rx.recv() => break,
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
                    if let Ok(event) = Self::parse_log_line(&path, trimmed, position) {
                        debug!("Tailed log event {} from {}", event.id, path.display());
                        let _ = event_tx.send(event).await;
                    }
                }
                line.clear();
            }

            position = reader.stream_position().await.unwrap_or(metadata.len());
        }
    }

    fn parse_log_line(path: &PathBuf, line: &str, line_number: u64) -> Result<SecurityEvent> {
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
        } else if line.contains("sshd[") || line.contains("sudo:") || line.contains("pam_unix(") {
            EventCategory::Authentication
        } else if event.extracted.status_code.is_some() {
            EventCategory::WebAttack
        } else {
            EventCategory::Unknown
        };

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

    async fn start_journal_monitoring(&self) -> Result<()> {
        // Would use sd-journal crate to monitor systemd journal
        info!("Journal monitoring not yet implemented");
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

        // Watch all paths
        for path_str in &paths {
            let path = PathBuf::from(path_str);
            if path.exists() {
                watcher.watch(&path, RecursiveMode::Recursive)?;
            } else {
                debug!("FIM path {} does not exist, skipping", path_str);
            }
        }

        self.watchers.push(watcher);

        tokio::spawn(async move {
            info!("FIM monitoring watching: {:?}", paths);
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
                                    path: Some(path_str.clone()),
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
                                metadata: std::collections::HashMap::from([(
                                    "path".to_string(),
                                    path_str,
                                )]),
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
}