//! Rule loading utilities

use aegis_common::{BehavioralRule, FilterExpression, GroupByKey, Severity, EventCategory};
use super::detection::DetectionEngine;
use anyhow::{Context, Result};
use std::path::Path;
use tracing::{info, warn};

pub async fn load_rules(rules_dir: &str, engine: &DetectionEngine) -> Result<()> {
    let path = Path::new(rules_dir);
    if !path.exists() {
        warn!("Rules directory {} does not exist, creating default rules", rules_dir);
        create_default_rules(path).await?;
    }

    let mut count = 0;
    for entry in std::fs::read_dir(path)? {
        let entry = entry?;
        let path = entry.path();
        if path.extension().and_then(|s| s.to_str()) == Some("yaml") 
            || path.extension().and_then(|s| s.to_str()) == Some("yml") {
            match load_rule_file(&path) {
                Ok(rule) => {
                    engine.add_rule(rule);
                    count += 1;
                }
                Err(e) => warn!("Failed to load rule from {:?}: {:#}", path, e),
            }
        }
    }

    info!("Loaded {} rules from {}", count, rules_dir);
    Ok(())
}

fn load_rule_file(path: &Path) -> Result<BehavioralRule> {
    let content = std::fs::read_to_string(path)?;
    let rule: BehavioralRule = serde_yaml::from_str(&content)
        .with_context(|| format!("Failed to parse rule file {:?}", path))?;
    Ok(rule)
}

async fn create_default_rules(rules_dir: &Path) -> Result<()> {
    std::fs::create_dir_all(rules_dir)?;

    // SSH brute force rule
    let ssh_rule = BehavioralRule {
        id: "ssh-bruteforce".to_string(),
        name: "SSH Brute Force Detection".to_string(),
        description: "Detects repeated failed SSH login attempts".to_string(),
        category: EventCategory::Authentication,
        severity: Severity::High,
        capacity: 10,
        leak_speed: 1.0 / 60.0, // 1 per minute leak
        group_by: vec![GroupByKey::SourceIp],
        filter: FilterExpression::And(vec![
            FilterExpression::Category(EventCategory::Authentication),
            FilterExpression::Contains { field: "message".to_string(), value: "Failed password".to_string() },
        ]),
        distinct: None,
        stages: None,
        actions: vec![aegis_common::DecisionAction::Drop],
        duration: Some(3600), // 1 hour
        enabled: true,
        metadata: Default::default(),
    };

    // HTTP 4xx flood rule
    let http_4xx_rule = BehavioralRule {
        id: "http-4xx-flood".to_string(),
        name: "HTTP 4xx Flood Detection".to_string(),
        description: "Detects excessive 4xx errors indicating scanning/fuzzing".to_string(),
        category: EventCategory::WebAttack,
        severity: Severity::Medium,
        capacity: 100,
        leak_speed: 10.0, // 10 per second leak
        group_by: vec![GroupByKey::SourceIp],
        filter: FilterExpression::And(vec![
            FilterExpression::Category(EventCategory::WebAttack),
            FilterExpression::Range { field: "status_code".to_string(), min: 400.0, max: 499.0 },
        ]),
        distinct: Some(aegis_common::DistinctConfig {
            field: "path".to_string(),
            threshold: 50,
            window: 300,
        }),
        stages: None,
        actions: vec![aegis_common::DecisionAction::Tarpit],
        duration: Some(1800), // 30 minutes
        enabled: true,
        metadata: Default::default(),
    };

    // Port scan detection
    let portscan_rule = BehavioralRule {
        id: "port-scan".to_string(),
        name: "Port Scan Detection".to_string(),
        description: "Detects connection attempts to multiple ports".to_string(),
        category: EventCategory::Reconnaissance,
        severity: Severity::Medium,
        capacity: 20,
        leak_speed: 1.0 / 10.0, // 1 per 10 seconds leak
        group_by: vec![GroupByKey::SourceIp],
        filter: FilterExpression::Category(EventCategory::NetworkConnection),
        distinct: Some(aegis_common::DistinctConfig {
            field: "dest_port".to_string(),
            threshold: 15,
            window: 60,
        }),
        stages: None,
        actions: vec![aegis_common::DecisionAction::Drop],
        duration: Some(3600),
        enabled: true,
        metadata: Default::default(),
    };

    // Write rules
    for rule in [ssh_rule, http_4xx_rule, portscan_rule] {
        let content = serde_yaml::to_string(&rule)?;
        let file_path = rules_dir.join(format!("{}.yaml", rule.id));
        std::fs::write(file_path, content)?;
    }

    Ok(())
}