//! AegisCore Default Rules and Parsers
//! Provides built-in behavioral rules and log parsers

use aegis_common::{
    BehavioralRule, EventCategory, FilterExpression, GroupByKey, ParserConfig, ParserPattern,
    Severity,
};
use std::collections::HashMap;

/// Get all built-in behavioral rules
pub fn builtin_rules() -> Vec<BehavioralRule> {
    vec![
        ssh_bruteforce_rule(),
        http_4xx_flood_rule(),
        port_scan_rule(),
        http_sqli_rule(),
        http_xss_rule(),
    ]
}

/// Get all built-in parsers
pub fn builtin_parsers() -> Vec<ParserConfig> {
    vec![
        syslog_auth_parser(),
        nginx_access_parser(),
    ]
}

fn ssh_bruteforce_rule() -> BehavioralRule {
    BehavioralRule {
        id: "ssh-bruteforce".to_string(),
        name: "SSH Brute Force Detection".to_string(),
        description: "Detects repeated failed SSH login attempts from the same source IP".to_string(),
        category: EventCategory::Authentication,
        severity: Severity::High,
        capacity: 10,
        leak_speed: 1.0 / 60.0, // 1 per minute
        group_by: vec![GroupByKey::SourceIp],
        filter: FilterExpression::And(vec![
            FilterExpression::Category(EventCategory::Authentication),
            FilterExpression::Contains { field: "message".to_string(), value: "Failed password".to_string() },
        ]),
        distinct: None,
        stages: None,
        actions: vec![aegis_common::DecisionAction::Drop],
        duration: Some(3600),
        enabled: true,
        metadata: {
            let mut m = HashMap::new();
            m.insert("mitre_technique".to_string(), "T1110.001".to_string());
            m
        },
    }
}

fn http_4xx_flood_rule() -> BehavioralRule {
    BehavioralRule {
        id: "http-4xx-flood".to_string(),
        name: "HTTP 4xx Flood Detection".to_string(),
        description: "Detects excessive 4xx errors indicating scanning, fuzzing, or vulnerability probing".to_string(),
        category: EventCategory::WebAttack,
        severity: Severity::Medium,
        capacity: 100,
        leak_speed: 10.0,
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
        duration: Some(1800),
        enabled: true,
        metadata: {
            let mut m = HashMap::new();
            m.insert("mitre_technique".to_string(), "T1595.001".to_string());
            m
        },
    }
}

fn port_scan_rule() -> BehavioralRule {
    BehavioralRule {
        id: "port-scan".to_string(),
        name: "Port Scan Detection".to_string(),
        description: "Detects connection attempts to multiple ports from the same source IP".to_string(),
        category: EventCategory::Reconnaissance,
        severity: Severity::Medium,
        capacity: 20,
        leak_speed: 0.1,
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
        metadata: {
            let mut m = HashMap::new();
            m.insert("mitre_technique".to_string(), "T1595.001".to_string());
            m
        },
    }
}

fn http_sqli_rule() -> BehavioralRule {
    BehavioralRule {
        id: "http-sql-injection".to_string(),
        name: "SQL Injection Detection".to_string(),
        description: "Detects SQL injection attempts in HTTP requests".to_string(),
        category: EventCategory::WebAttack,
        severity: Severity::Critical,
        capacity: 5,
        leak_speed: 0.1,
        group_by: vec![GroupByKey::SourceIp],
        filter: FilterExpression::And(vec![
            FilterExpression::Category(EventCategory::WebAttack),
            FilterExpression::Or(vec![
                FilterExpression::Regex { field: "body".to_string(), pattern: r"(?i)(union\s+select|select\s+.*\s+from|insert\s+into|update\s+.*\s+set|delete\s+from|drop\s+table|exec\s*\(|execute\s*\(|xp_cmdshell)".to_string() },
                FilterExpression::Regex { field: "uri".to_string(), pattern: r"(?i)(union\s+select|select\s+.*\s+from|insert\s+into|update\s+.*\s+set|delete\s+from|drop\s+table|exec\s*\(|execute\s*\(|xp_cmdshell)".to_string() },
            ]),
        ]),
        distinct: None,
        stages: None,
        actions: vec![aegis_common::DecisionAction::Drop],
        duration: Some(86400),
        enabled: true,
        metadata: {
            let mut m = HashMap::new();
            m.insert("mitre_technique".to_string(), "T1190".to_string());
            m
        },
    }
}

fn http_xss_rule() -> BehavioralRule {
    BehavioralRule {
        id: "http-xss".to_string(),
        name: "Cross-Site Scripting (XSS) Detection".to_string(),
        description: "Detects XSS attempts in HTTP requests".to_string(),
        category: EventCategory::WebAttack,
        severity: Severity::High,
        capacity: 10,
        leak_speed: 1.0 / 6.0,
        group_by: vec![GroupByKey::SourceIp],
        filter: FilterExpression::And(vec![
            FilterExpression::Category(EventCategory::WebAttack),
            FilterExpression::Or(vec![
                FilterExpression::Regex { field: "body".to_string(), pattern: r"(?i)(<script|javascript:|onload=|onerror=|onclick=|onmouseover=|eval\(|alert\(|document\.cookie|document\.write)".to_string() },
                FilterExpression::Regex { field: "uri".to_string(), pattern: r"(?i)(<script|javascript:|onload=|onerror=|onclick=|onmouseover=|eval\(|alert\(|document\.cookie|document\.write)".to_string() },
            ]),
        ]),
        distinct: None,
        stages: None,
        actions: vec![aegis_common::DecisionAction::Drop],
        duration: Some(86400),
        enabled: true,
        metadata: {
            let mut m = HashMap::new();
            m.insert("mitre_technique".to_string(), "T1059.007".to_string());
            m
        },
    }
}

fn syslog_auth_parser() -> ParserConfig {
    ParserConfig {
        name: "syslog-auth".to_string(),
        description: "Parse syslog authentication logs (sshd, sudo, login)".to_string(),
        source_type: "syslog".to_string(),
        patterns: vec![
            ParserPattern {
                name: "ssh_failed_password".to_string(),
                pattern: r"Failed password for (invalid user )?(?P<user>\S+) from (?P<ip>\S+) port \d+".to_string(),
                fields: vec!["user".to_string(), "ip".to_string()],
            },
            ParserPattern {
                name: "ssh_accepted_password".to_string(),
                pattern: r"Accepted password for (?P<user>\S+) from (?P<ip>\S+) port \d+".to_string(),
                fields: vec!["user".to_string(), "ip".to_string()],
            },
            ParserPattern {
                name: "ssh_invalid_user".to_string(),
                pattern: r"Invalid user (?P<user>\S+) from (?P<ip>\S+) port \d+".to_string(),
                fields: vec!["user".to_string(), "ip".to_string()],
            },
            ParserPattern {
                name: "ssh_disconnected".to_string(),
                pattern: r"Disconnected from (?P<ip>\S+) port \d+".to_string(),
                fields: vec!["ip".to_string()],
            },
            ParserPattern {
                name: "sudo_command".to_string(),
                pattern: r"(?P<user>\S+) : COMMAND=(?P<command>.+)".to_string(),
                fields: vec!["user".to_string(), "command".to_string()],
            },
        ],
        mappings: {
            let mut m = HashMap::new();
            m.insert("ip".to_string(), "source_ip".to_string());
            m.insert("user".to_string(), "user_id".to_string());
            m
        },
        post_process: None,
    }
}

fn nginx_access_parser() -> ParserConfig {
    ParserConfig {
        name: "nginx-access".to_string(),
        description: "Parse Nginx access logs".to_string(),
        source_type: "file".to_string(),
        patterns: vec![
            ParserPattern {
                name: "combined".to_string(),
                pattern: r#"(?P<ip>\S+) - (?P<user>\S+) \[(?P<time>[^\]]+)\] "(?P<method>\S+) (?P<uri>\S+) (?P<version>\S+)" (?P<status>\d+) (?P<size>\d+) "(?P<referer>[^"]*)" "(?P<ua>[^"]*)""#.to_string(),
                fields: vec!["ip".to_string(), "user".to_string(), "time".to_string(), "method".to_string(), "uri".to_string(), "version".to_string(), "status".to_string(), "size".to_string(), "referer".to_string(), "ua".to_string()],
            },
            ParserPattern {
                name: "combined_no_referer".to_string(),
                pattern: r#"(?P<ip>\S+) - (?P<user>\S+) \[(?P<time>[^\]]+)\] "(?P<method>\S+) (?P<uri>\S+) (?P<version>\S+)" (?P<status>\d+) (?P<size>\d+) "-" "(?P<ua>[^"]*)""#.to_string(),
                fields: vec!["ip".to_string(), "user".to_string(), "time".to_string(), "method".to_string(), "uri".to_string(), "version".to_string(), "status".to_string(), "size".to_string(), "ua".to_string()],
            },
        ],
        mappings: {
            let mut m = HashMap::new();
            m.insert("ip".to_string(), "source_ip".to_string());
            m.insert("method".to_string(), "method".to_string());
            m.insert("uri".to_string(), "path".to_string());
            m.insert("status".to_string(), "status_code".to_string());
            m.insert("ua".to_string(), "user_agent".to_string());
            m
        },
        post_process: Some(r#"
// Extract path from URI
if let Some(uri) = extracted.get("uri") {
    if let Some(path) = uri.split('?').next() {
        extracted.insert("path".to_string(), path.to_string());
    }
}
"#.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aegis_common::ScenarioConfig;

    #[test]
    fn all_yaml_rules_deserialize() {
        let rules_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("rules");
        let mut rule_count = 0;
        let mut scenario_count = 0;
        for entry in std::fs::read_dir(&rules_dir).expect("read rules dir") {
            let path = entry.expect("dir entry").path();
            if path.extension().and_then(|s| s.to_str()) == Some("yaml") {
                let content = std::fs::read_to_string(&path).expect("read rule");
                let raw: serde_yaml::Value = serde_yaml::from_str(&content)
                    .unwrap_or_else(|e| panic!("invalid YAML {:?}: {}", path, e));
                let is_scenario = raw
                    .get("stages")
                    .map_or(false, |v| !v.is_null())
                    && raw.get("filter").is_none();
                if is_scenario {
                    let scenario: ScenarioConfig = serde_yaml::from_str(&content)
                        .unwrap_or_else(|e| panic!("failed parsing scenario {:?}: {}", path, e));
                    assert!(!scenario.id.is_empty());
                    assert!(!scenario.stages.is_empty());
                    scenario_count += 1;
                } else {
                    let rule: BehavioralRule = serde_yaml::from_str(&content)
                        .unwrap_or_else(|e| panic!("failed parsing rule {:?}: {}", path, e));
                    assert!(!rule.id.is_empty());
                    rule_count += 1;
                }
            }
        }
        assert!(rule_count >= 9, "expected at least 9 YAML behavioral rules");
        assert!(scenario_count >= 1, "expected at least 1 YAML multi-stage scenario");
    }

    #[test]
    fn builtin_rules_and_parsers_non_empty() {
        assert_eq!(builtin_rules().len(), 5);
        assert_eq!(builtin_parsers().len(), 2);
    }
}