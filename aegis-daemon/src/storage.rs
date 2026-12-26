//! Persistent local state store backed by redb (alerts and active decisions)

use aegis_common::{Alert, Decision};
use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use redb::{Database, ReadableTable, TableDefinition};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tracing::{debug, warn};
use uuid::Uuid;

const ALERTS_TABLE: TableDefinition<&str, &[u8]> = TableDefinition::new("alerts");
const DECISIONS_TABLE: TableDefinition<&str, &[u8]> = TableDefinition::new("decisions");

/// Embedded ACID store keeping alerts and active decisions across daemon restarts.
#[derive(Clone)]
pub struct StateStore {
    db: Arc<Database>,
    path: PathBuf,
    max_alerts: usize,
}

impl StateStore {
    /// Open or create the redb state database and ensure schema tables exist.
    pub fn open(path: impl AsRef<Path>, max_alerts: usize) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent).with_context(|| {
                format!("Failed to create state directory {}", parent.display())
            })?;
        }

        let db = Database::create(&path)
            .with_context(|| format!("Failed to open redb state store {}", path.display()))?;

        {
            let write_txn = db.begin_write()?;
            let _ = write_txn.open_table(ALERTS_TABLE)?;
            let _ = write_txn.open_table(DECISIONS_TABLE)?;
            write_txn.commit()?;
        }

        Ok(Self {
            db: Arc::new(db),
            path,
            max_alerts: max_alerts.max(1),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn alert_key(alert: &Alert) -> String {
        let nanos = alert
            .timestamp
            .timestamp_nanos_opt()
            .unwrap_or_else(|| alert.timestamp.timestamp_millis().saturating_mul(1_000_000))
            .max(0);
        format!("{:020}_{}", nanos, alert.id)
    }

    /// Persist a single alert and trim oldest entries beyond `max_alerts`.
    pub fn save_alert(&self, alert: &Alert) -> Result<()> {
        let payload = serde_json::to_vec(alert)?;
        let key = Self::alert_key(alert);

        let write_txn = self.db.begin_write()?;
        {
            let mut table = write_txn.open_table(ALERTS_TABLE)?;
            table.insert(key.as_str(), payload.as_slice())?;

            let len = table.len()? as usize;
            if len > self.max_alerts {
                let excess = len - self.max_alerts;
                let mut oldest_keys = Vec::with_capacity(excess);
                for entry in table.iter()?.take(excess) {
                    let (k, _) = entry?;
                    oldest_keys.push(k.value().to_string());
                }
                for old_key in oldest_keys {
                    let _ = table.remove(old_key.as_str())?;
                }
            }
        }
        write_txn.commit()?;
        Ok(())
    }

    /// Load all persisted alerts ordered chronologically (oldest first).
    pub fn load_alerts(&self) -> Result<Vec<Alert>> {
        let read_txn = self.db.begin_read()?;
        let table = read_txn.open_table(ALERTS_TABLE)?;
        let mut alerts = Vec::new();
        for entry in table.iter()? {
            let (k, v) = entry?;
            match serde_json::from_slice::<Alert>(v.value()) {
                Ok(alert) => alerts.push(alert),
                Err(e) => warn!("Skipping unreadable persisted alert {}: {}", k.value(), e),
            }
        }
        alerts.sort_by_key(|a| a.timestamp);
        if alerts.len() > self.max_alerts {
            let overflow = alerts.len() - self.max_alerts;
            alerts.drain(0..overflow);
        }
        Ok(alerts)
    }

    /// Insert or update a decision record.
    pub fn save_decision(&self, decision: &Decision) -> Result<()> {
        let payload = serde_json::to_vec(decision)?;
        let key = decision.id.to_string();

        let write_txn = self.db.begin_write()?;
        {
            let mut table = write_txn.open_table(DECISIONS_TABLE)?;
            table.insert(key.as_str(), payload.as_slice())?;
        }
        write_txn.commit()?;
        Ok(())
    }

    /// Remove a decision record by ID (e.g. on manual unblock or expiration).
    pub fn remove_decision(&self, id: Uuid) -> Result<()> {
        let key = id.to_string();
        let write_txn = self.db.begin_write()?;
        {
            let mut table = write_txn.open_table(DECISIONS_TABLE)?;
            let _ = table.remove(key.as_str())?;
        }
        write_txn.commit()?;
        Ok(())
    }

    /// Load unexpired decisions and purge any already-expired records from disk.
    pub fn load_active_decisions(&self, now: DateTime<Utc>) -> Result<Vec<Decision>> {
        let mut active = Vec::new();
        let mut expired_keys = Vec::new();

        {
            let read_txn = self.db.begin_read()?;
            let table = read_txn.open_table(DECISIONS_TABLE)?;
            for entry in table.iter()? {
                let (k, v) = entry?;
                match serde_json::from_slice::<Decision>(v.value()) {
                    Ok(decision) => {
                        let still_valid = decision.expires_at.map_or(true, |exp| exp > now);
                        if still_valid {
                            active.push(decision);
                        } else {
                            expired_keys.push(k.value().to_string());
                        }
                    }
                    Err(e) => {
                        warn!(
                            "Purging unreadable persisted decision {}: {}",
                            k.value(),
                            e
                        );
                        expired_keys.push(k.value().to_string());
                    }
                }
            }
        }

        if !expired_keys.is_empty() {
            let purged = expired_keys.len();
            let write_txn = self.db.begin_write()?;
            {
                let mut table = write_txn.open_table(DECISIONS_TABLE)?;
                for key in expired_keys {
                    let _ = table.remove(key.as_str())?;
                }
            }
            write_txn.commit()?;
            debug!("Purged {} expired/invalid persisted decisions", purged);
        }

        active.sort_by_key(|d| d.created_at);
        Ok(active)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aegis_common::{
        DecisionAction, DecisionScope, DecisionSource, DecisionTarget, EventCategory, Severity,
    };
    use chrono::Duration;
    use std::collections::HashMap;

    struct TempDbPath(PathBuf);
    impl TempDbPath {
        fn new(name: &str) -> Self {
            Self(std::env::temp_dir().join(format!("aegis-{}-{}.redb", name, Uuid::new_v4())))
        }
    }
    impl Drop for TempDbPath {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    #[test]
    fn alerts_persist_and_trim_oldest_across_reopen() {
        let tmp = TempDbPath::new("alerts");
        let base = Utc::now() - Duration::minutes(10);

        {
            let store = StateStore::open(&tmp.0, 3).unwrap();
            for i in 0..5 {
                let alert = Alert {
                    id: Uuid::new_v4(),
                    timestamp: base + Duration::seconds(i as i64 * 10),
                    rule_id: "http-4xx-flood".to_string(),
                    rule_name: "HTTP 4xx Flood".to_string(),
                    severity: Severity::Medium,
                    category: EventCategory::WebAttack,
                    source_ip: Some("198.51.100.10".parse().unwrap()),
                    dest_ip: None,
                    message: format!("alert-{}", i),
                    events: vec![],
                    metadata: HashMap::from([("site".to_string(), "breachhunters.com".to_string())]),
                    decision_id: None,
                };
                store.save_alert(&alert).unwrap();
            }
        }

        let reopened = StateStore::open(&tmp.0, 3).unwrap();
        let loaded = reopened.load_alerts().unwrap();
        assert_eq!(loaded.len(), 3);
        let msgs: Vec<String> = loaded.into_iter().map(|a| a.message).collect();
        assert_eq!(msgs, vec!["alert-2", "alert-3", "alert-4"]);
    }

    #[test]
    fn decisions_persist_purge_expired_and_support_removal() {
        let tmp = TempDbPath::new("decisions");
        let now = Utc::now();

        let active_dec = Decision {
            id: Uuid::new_v4(),
            alert_id: Uuid::new_v4(),
            created_at: now - Duration::seconds(30),
            expires_at: Some(now + Duration::hours(1)),
            action: DecisionAction::Drop,
            scope: DecisionScope::Ip,
            target: DecisionTarget::Ip {
                ip: "203.0.113.44".parse().unwrap(),
            },
            reason: "SSH brute force".to_string(),
            rule_id: "ssh-bruteforce".to_string(),
            source: DecisionSource::Local,
            enforced: true,
            enforcement_results: HashMap::new(),
            metadata: HashMap::from([("site".to_string(), "sshd".to_string())]),
        };

        let expired_dec = Decision {
            id: Uuid::new_v4(),
            alert_id: Uuid::new_v4(),
            created_at: now - Duration::hours(2),
            expires_at: Some(now - Duration::minutes(10)),
            action: DecisionAction::Tarpit,
            scope: DecisionScope::Ip,
            target: DecisionTarget::Ip {
                ip: "198.51.100.88".parse().unwrap(),
            },
            reason: "Old scan".to_string(),
            rule_id: "http-4xx-flood".to_string(),
            source: DecisionSource::Local,
            enforced: true,
            enforcement_results: HashMap::new(),
            metadata: HashMap::new(),
        };

        {
            let store = StateStore::open(&tmp.0, 100).unwrap();
            store.save_decision(&active_dec).unwrap();
            store.save_decision(&expired_dec).unwrap();
        }

        let reopened = StateStore::open(&tmp.0, 100).unwrap();
        let loaded = reopened.load_active_decisions(now).unwrap();
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].id, active_dec.id);
        assert_eq!(
            loaded[0].metadata.get("site").map(String::as_str),
            Some("sshd")
        );

        reopened.remove_decision(active_dec.id).unwrap();
        let after_remove = reopened.load_active_decisions(now).unwrap();
        assert!(after_remove.is_empty());
    }
}
