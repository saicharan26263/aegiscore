//! AegisCore WAF Module - HTTP filtering, OWASP CRS, virtual patching
//! This is a placeholder - full implementation would include:
//! - HTTP request/response inspection
//! - OWASP Core Rule Set integration
//! - Virtual patching for known CVEs
//! - Bot detection (TLS fingerprinting, Proof-of-Work challenges)
//! - Rate limiting per IP/session
//! - Response modification/blocking

use aegis_common::{DecisionAction, ExtractedFields, SecurityEvent, Severity};
use serde::{Deserialize, Serialize};

/// WAF Engine for HTTP traffic inspection
pub struct WafEngine {
    rules: Vec<WafRule>,
    stats: WafStats,
}

#[derive(Debug, Clone)]
pub struct WafRule {
    pub id: String,
    pub name: String,
    pub phase: WafPhase,
    pub condition: WafCondition,
    pub action: DecisionAction,
    pub severity: crate::Severity,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WafPhase {
    RequestHeaders,
    RequestBody,
    ResponseHeaders,
    ResponseBody,
}

#[derive(Debug, Clone)]
pub enum WafCondition {
    Regex { field: String, pattern: String },
    SqlInjection { fields: Vec<String> },
    Xss { fields: Vec<String> },
    PathTraversal { fields: Vec<String> },
    CommandInjection { fields: Vec<String> },
    Custom(String),
}

#[derive(Debug, Default)]
pub struct WafStats {
    pub requests_inspected: std::sync::atomic::AtomicU64,
    pub requests_blocked: std::sync::atomic::AtomicU64,
    pub requests_challenged: std::sync::atomic::AtomicU64,
    pub rules_triggered: std::sync::atomic::AtomicU64,
}

impl WafEngine {
    pub fn new() -> Self {
        Self {
            rules: Self::default_rules(),
            stats: WafStats::default(),
        }
    }

    fn default_rules() -> Vec<WafRule> {
        vec![
            WafRule {
                id: "waf-sqli-001".to_string(),
                name: "SQL Injection Detection".to_string(),
                phase: WafPhase::RequestBody,
                condition: WafCondition::SqlInjection {
                    fields: vec!["body".to_string(), "uri".to_string(), "args".to_string()],
                },
                action: DecisionAction::Drop,
                severity: aegis_common::Severity::Critical,
            },
            WafRule {
                id: "waf-xss-001".to_string(),
                name: "Cross-Site Scripting Detection".to_string(),
                phase: WafPhase::RequestBody,
                condition: WafCondition::Xss {
                    fields: vec!["body".to_string(), "uri".to_string(), "args".to_string()],
                },
                action: DecisionAction::Drop,
                severity: aegis_common::Severity::High,
            },
            WafRule {
                id: "waf-path-traversal-001".to_string(),
                name: "Path Traversal Detection".to_string(),
                phase: WafPhase::RequestHeaders,
                condition: WafCondition::PathTraversal {
                    fields: vec!["uri".to_string()],
                },
                action: DecisionAction::Drop,
                severity: aegis_common::Severity::High,
            },
        ]
    }

    /// Inspect an HTTP request and return action if matched
    pub fn inspect_request(&self, event: &SecurityEvent) -> Option<WafMatch> {
        self.stats.requests_inspected.fetch_add(1, std::sync::atomic::Ordering::Relaxed);

        if let aegis_common::EventPayload::HttpRequest(req) = &event.payload {
            for rule in &self.rules {
                if rule.phase != WafPhase::RequestHeaders && rule.phase != WafPhase::RequestBody {
                    continue;
                }

                if self.match_condition(&rule.condition, req, &event.extracted) {
                    self.stats.rules_triggered.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    
                    return Some(WafMatch {
                        rule_id: rule.id.clone(),
                        rule_name: rule.name.clone(),
                        action: rule.action,
                        severity: rule.severity,
                    });
                }
            }
        }
        None
    }

    fn match_condition(&self, condition: &WafCondition, req: &aegis_common::HttpRequestData, extracted: &ExtractedFields) -> bool {
        match condition {
            WafCondition::Regex { field, pattern } => {
                let re = match regex::Regex::new(pattern) {
                    Ok(re) => re,
                    Err(_) => return false,
                };
                self.field_variants(req, extracted, field)
                    .iter()
                    .any(|v| re.is_match(v))
            }
            WafCondition::SqlInjection { fields } => {
                for field in fields {
                    for v in self.field_variants(req, extracted, field) {
                        if self.detect_sqli(&v) {
                            return true;
                        }
                    }
                }
                false
            }
            WafCondition::Xss { fields } => {
                for field in fields {
                    for v in self.field_variants(req, extracted, field) {
                        if self.detect_xss(&v) {
                            return true;
                        }
                    }
                }
                false
            }
            WafCondition::PathTraversal { fields } => {
                for field in fields {
                    for v in self.field_variants(req, extracted, field) {
                        if v.contains("../") || v.contains("..\\") {
                            return true;
                        }
                    }
                }
                false
            }
            WafCondition::CommandInjection { fields } => {
                for field in fields {
                    for v in self.field_variants(req, extracted, field) {
                        if self.detect_cmd_injection(&v) {
                            return true;
                        }
                    }
                }
                false
            }
            WafCondition::Custom(_) => false,
        }
    }

    fn field_variants(&self, req: &aegis_common::HttpRequestData, extracted: &ExtractedFields, field: &str) -> Vec<String> {
        let Some(raw) = self.get_field(req, extracted, field) else {
            return Vec::new();
        };
        let decoded = Self::percent_decode(&raw);
        if decoded != raw {
            vec![raw, decoded]
        } else {
            vec![raw]
        }
    }

    fn percent_decode(input: &str) -> String {
        let bytes = input.as_bytes();
        let mut out = Vec::with_capacity(bytes.len());
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'%' && i + 2 < bytes.len() {
                let h1 = (bytes[i + 1] as char).to_digit(16);
                let h2 = (bytes[i + 2] as char).to_digit(16);
                if let (Some(a), Some(b)) = (h1, h2) {
                    out.push(((a << 4) | b) as u8);
                    i += 3;
                    continue;
                }
            } else if bytes[i] == b'+' {
                out.push(b' ');
                i += 1;
                continue;
            }
            out.push(bytes[i]);
            i += 1;
        }
        String::from_utf8_lossy(&out).into_owned()
    }

    fn get_field(&self, req: &aegis_common::HttpRequestData, extracted: &ExtractedFields, field: &str) -> Option<String> {
        match field {
            "uri" => Some(req.uri.clone()),
            "method" => Some(req.method.clone()),
            "body" => req.body.as_ref().and_then(|b| String::from_utf8(b.clone()).ok()),
            "headers" => Some(req.headers.iter().map(|(k,v)| format!("{}: {}", k, v)).collect::<Vec<_>>().join("\n")),
            "ip" => extracted.source_ip.map(|ip| ip.to_string()),
            "path" => extracted.path.clone(),
            "args" => req.uri.split('?').nth(1).map(|s| s.to_string()),
            _ => None,
        }
    }

    fn detect_sqli(&self, input: &str) -> bool {
        let patterns = [
            r"(?i)(union\s+select)",
            r"(?i)(select\s+.*\s+from)",
            r"(?i)(insert\s+into)",
            r"(?i)(update\s+.*\s+set)",
            r"(?i)(delete\s+from)",
            r"(?i)(drop\s+table)",
            r"(?i)(exec\s*\()",
            r"(?i)(execute\s*\()",
            r"(?i)(xp_cmdshell)",
            r"(?i)(\bor\s+1=1)",
            r"(?i)(\band\s+1=1)",
            r"('.*--)",
            r"(;\s*(drop|delete|update|insert))",
        ];
        
        for pattern in &patterns {
            if let Ok(re) = regex::Regex::new(pattern) {
                if re.is_match(input) {
                    return true;
                }
            }
        }
        false
    }

    fn detect_xss(&self, input: &str) -> bool {
        let patterns = [
            r"(?i)(<script)",
            r"(?i)(javascript:)",
            r"(?i)(onload\s*=)",
            r"(?i)(onerror\s*=)",
            r"(?i)(onclick\s*=)",
            r"(?i)(onmouseover\s*=)",
            r"(?i)(eval\s*\()",
            r"(?i)(alert\s*\()",
            r"(?i)(document\.cookie)",
            r"(?i)(document\.write)",
        ];
        
        for pattern in &patterns {
            if let Ok(re) = regex::Regex::new(pattern) {
                if re.is_match(input) {
                    return true;
                }
            }
        }
        false
    }

    fn detect_cmd_injection(&self, input: &str) -> bool {
        let patterns = [
            r"(;\s*(ls|cat|id|whoami|ps|netstat))",
            r"(\|\s*(ls|cat|id|whoami))",
            r"(&&\s*(ls|cat|id|whoami))",
            r"(\$\s*\(.*\))",
            r"(`.*`)",
            r"(wget|curl|nc|ncat)\s+",
        ];
        
        for pattern in &patterns {
            if let Ok(re) = regex::Regex::new(pattern) {
                if re.is_match(input) {
                    return true;
                }
            }
        }
        false
    }

    pub fn stats(&self) -> WafStatsSnapshot {
        WafStatsSnapshot {
            requests_inspected: self.stats.requests_inspected.load(std::sync::atomic::Ordering::Relaxed),
            requests_blocked: self.stats.requests_blocked.load(std::sync::atomic::Ordering::Relaxed),
            requests_challenged: self.stats.requests_challenged.load(std::sync::atomic::Ordering::Relaxed),
            rules_triggered: self.stats.rules_triggered.load(std::sync::atomic::Ordering::Relaxed),
        }
    }
}

#[derive(Debug, Clone)]
pub struct WafMatch {
    pub rule_id: String,
    pub rule_name: String,
    pub action: DecisionAction,
    pub severity: Severity,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WafStatsSnapshot {
    pub requests_inspected: u64,
    pub requests_blocked: u64,
    pub requests_challenged: u64,
    pub rules_triggered: u64,
}

#[cfg(test)]
mod tests {
    use super::*;
    use aegis_common::{EventCategory, EventPayload, EventSource, HttpRequestData};
    use std::collections::HashMap;
    use std::net::{IpAddr, Ipv4Addr};

    fn make_http_event(uri: &str, body: Option<&str>) -> SecurityEvent {
        let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let mut event: SecurityEvent = serde_json::from_value(serde_json::json!({
            "id": "00000000-0000-0000-0000-000000000001",
            "timestamp": "2026-12-17T00:00:00Z",
            "ingested_at": "2026-12-17T00:00:00Z",
            "source": { "type": "Http", "request_id": "req-1" },
            "category": "web_attack",
            "payload": "",
            "extracted": { "tags": {} },
            "enrichment": null
        }))
        .expect("deserialize base event");
        event.source = EventSource::Http {
            request_id: "req-1".to_string(),
        };
        event.category = EventCategory::WebAttack;
        event.payload = EventPayload::HttpRequest(HttpRequestData {
            method: "GET".to_string(),
            uri: uri.to_string(),
            version: "HTTP/1.1".to_string(),
            headers: HashMap::new(),
            body: body.map(|b| b.as_bytes().to_vec()),
            remote_addr: ip,
            host: Some("localhost".to_string()),
        });
        event.extracted = ExtractedFields {
            source_ip: Some(ip),
            ..Default::default()
        };
        event
    }

    #[test]
    fn waf_blocks_sqli_xss_and_allows_clean() {
        let engine = WafEngine::new();

        let sqli_encoded = make_http_event("/waf?q=%27%20OR%201%3D1--", None);
        assert!(engine.inspect_request(&sqli_encoded).is_some());

        let xss_body = make_http_event("/waf", Some("<script>alert(1)</script>"));
        assert!(engine.inspect_request(&xss_body).is_some());

        let clean = make_http_event("/waf?q=hello", None);
        assert!(engine.inspect_request(&clean).is_none());
    }
}