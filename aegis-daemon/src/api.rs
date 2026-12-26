//! API Server with Embedded Web Dashboard

use crate::detection::{AnomalyEngine, DetectionEngine};
use crate::waf::WafManager;
use aegis_common::{
    Alert, BehavioralRule, DaemonMode, Decision, DecisionAction, DecisionScope, DecisionTarget,
    EventCategory, EventPayload, EventSource, ExtractedFields, HttpRequestData, SecurityEvent,
};
use axum::{
    body::Body,
    extract::{ConnectInfo, Path, Query, Request, State, WebSocketUpgrade},
    http::StatusCode,
    middleware::{self, Next},
    response::{IntoResponse, Json, Response},
    routing::{any, delete, get, post},
    Router,
};
use dashmap::DashMap;
#[cfg(feature = "ui")]
use aegis_ui::Assets;
use metrics_exporter_prometheus::PrometheusHandle;
use serde::Deserialize;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::sync::{mpsc, RwLock};
use tokio::time::interval;
use tower_http::{cors::CorsLayer, trace::TraceLayer};
use tracing::info;
use uuid::Uuid;

#[cfg(not(feature = "ui"))]
struct Assets;

#[cfg(not(feature = "ui"))]
impl Assets {
    fn get(_path: &str) -> Option<rust_embed::EmbeddedFile> { None }
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct RuntimeConfig {
    pub mode: String,
    pub listen_addr: String,
    pub ebpf_enabled: bool,
    pub p2p_enabled: bool,
}

#[derive(Clone)]
pub struct ApiState {
    pub config: aegis_common::ApiConfig,
    pub daemon_mode: DaemonMode,
    pub ebpf_enabled: bool,
    pub p2p_enabled: bool,
    pub runtime_config: Arc<RwLock<RuntimeConfig>>,
    pub decisions: Arc<DashMap<Uuid, Decision>>,
    pub alerts: Arc<RwLock<Vec<Alert>>>,
    pub detection_engine: Arc<DetectionEngine>,
    pub anomaly_engine: Arc<AnomalyEngine>,
    pub waf_manager: Arc<WafManager>,
    pub stats: Arc<ApiStats>,
    pub alert_tx: mpsc::Sender<Alert>,
    pub decision_tx: mpsc::Sender<Decision>,
    pub remove_decision_tx: mpsc::Sender<Decision>,
    pub metrics_handle: Option<PrometheusHandle>,
    #[cfg(feature = "p2p")]
    pub p2p_manager: Option<Arc<aegis_p2p::P2pManager>>,
    pub state_store: Option<Arc<crate::storage::StateStore>>,
}

#[derive(Debug)]
pub struct ApiStats {
    pub requests_total: std::sync::atomic::AtomicU64,
    pub requests_active: std::sync::atomic::AtomicUsize,
    pub ws_connections: std::sync::atomic::AtomicUsize,
    pub events_per_sec_x100: std::sync::atomic::AtomicU64,
    pub started_at: chrono::DateTime<chrono::Utc>,
}

impl Default for ApiStats {
    fn default() -> Self {
        Self {
            requests_total: std::sync::atomic::AtomicU64::new(0),
            requests_active: std::sync::atomic::AtomicUsize::new(0),
            ws_connections: std::sync::atomic::AtomicUsize::new(0),
            events_per_sec_x100: std::sync::atomic::AtomicU64::new(0),
            started_at: chrono::Utc::now(),
        }
    }
}

pub struct ApiServer {
    state: ApiState,
    server_handle: Option<tokio::task::JoinHandle<()>>,
    shutdown_tx: tokio::sync::broadcast::Sender<()>,
}

impl ApiServer {
    pub async fn new(state: ApiState) -> anyhow::Result<Self> {
        let (shutdown_tx, _) = tokio::sync::broadcast::channel(1);

        Ok(Self {
            state,
            server_handle: None,
            shutdown_tx,
        })
    }

    pub async fn start(&mut self) -> anyhow::Result<()> {
        let app = create_router(self.state.clone());
        let addr: SocketAddr = self.state.config.listen_addr.parse()?;

        info!("Starting API server on {}", addr);

        let listener = tokio::net::TcpListener::bind(addr).await?;
        let handle = tokio::spawn(async move {
            if let Err(e) = axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            {
                tracing::error!("API server error: {}", e);
            }
        });
        self.server_handle = Some(handle);

        Ok(())
    }

    pub async fn shutdown(&self) -> anyhow::Result<()> {
        let _ = self.shutdown_tx.send(());
        if let Some(handle) = &self.server_handle {
            handle.abort();
        }
        Ok(())
    }
}

fn create_router(state: ApiState) -> Router {
    let protected_ui_and_waf = Router::new()
        .route("/waf", any(waf_inspect_handler))
        .route("/waf/*path", any(waf_inspect_handler))
        .route("/", get(serve_ui_index))
        .route("/ui/*path", get(serve_ui_asset))
        .fallback(serve_ui_fallback)
        .layer(middleware::from_fn_with_state(state.clone(), waf_middleware));

    Router::new()
        // API routes
        .route("/api/v1/health", get(health_check))
        .route("/api/v1/stats", get(get_stats))
        .route("/api/v1/status", get(get_stats))
        .route("/api/v1/decisions", get(list_decisions))
        .route("/api/v1/decisions", post(create_decision))
        .route("/api/v1/decisions/:id", get(get_decision))
        .route("/api/v1/decisions/:id", delete(delete_decision))
        .route("/api/v1/alerts", get(list_alerts))
        .route("/api/v1/rules", get(list_rules))
        .route("/api/v1/rules", post(create_rule))
        .route("/api/v1/rules/:id", get(get_rule))
        .route("/api/v1/rules/:id", delete(delete_rule))
        .route("/api/v1/anomalies", get(list_anomalies))
        .route("/api/v1/metrics", get(get_metrics))
        .route("/api/v1/peers", get(list_peers))
        .route("/api/v1/config", get(get_config).put(update_config))
        .route("/api/*path", any(api_not_found))
        // WebSocket for real-time updates
        .route("/ws", get(websocket_handler))
        // Brand icons served directly from embedded UI assets
        .route("/favicon.ico", get(serve_favicon_ico))
        .route("/favicon.svg", get(serve_favicon_svg))
        .merge(protected_ui_and_waf)
        .layer(middleware::from_fn_with_state(state.clone(), request_metrics_middleware))
        .layer(
            CorsLayer::new()
                .allow_origin(tower_http::cors::Any)
                .allow_methods(tower_http::cors::Any)
                .allow_headers(tower_http::cors::Any),
        )
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}

async fn request_metrics_middleware(
    State(state): State<ApiState>,
    req: Request,
    next: Next,
) -> Response {
    state.stats.requests_total.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    state.stats.requests_active.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let resp = next.run(req).await;
    state.stats.requests_active.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
    resp
}

async fn waf_middleware(
    State(state): State<ApiState>,
    req: Request,
    next: Next,
) -> Response {
    let remote_addr = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0.ip())
        .unwrap_or_else(|| std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));

    let (parts, body) = req.into_parts();
    let body_bytes = axum::body::to_bytes(body, 1024 * 1024)
        .await
        .unwrap_or_default();

    let method = parts.method.to_string();
    let uri = parts
        .uri
        .path_and_query()
        .map(|pq| pq.as_str().to_string())
        .unwrap_or_else(|| parts.uri.path().to_string());
    let path = parts.uri.path().to_string();

    let mut headers_map = HashMap::new();
    for (name, value) in &parts.headers {
        if let Ok(v) = value.to_str() {
            headers_map.insert(name.as_str().to_string(), v.to_string());
        }
    }
    let host = headers_map.get("host").cloned();
    let waf_site = host.clone().unwrap_or_else(|| "waf".to_string());
    let now = chrono::Utc::now();

    let event = SecurityEvent {
        id: Uuid::new_v4(),
        timestamp: now,
        ingested_at: now,
        source: EventSource::Http {
            request_id: Uuid::new_v4().to_string(),
        },
        category: EventCategory::WebAttack,
        payload: EventPayload::HttpRequest(HttpRequestData {
            method: method.clone(),
            uri: uri.clone(),
            version: format!("{:?}", parts.version),
            headers: headers_map,
            body: if body_bytes.is_empty() {
                None
            } else {
                Some(body_bytes.to_vec())
            },
            remote_addr,
            host,
        }),
        extracted: ExtractedFields {
            source_ip: Some(remote_addr),
            service: Some(waf_site.clone()),
            path: Some(path),
            method: Some(method.clone()),
            ..Default::default()
        },
        enrichment: None,
    };

    if let Some(waf_match) = state.waf_manager.inspect_http_event(&event) {
        let sample_list = vec![format!("{} {} -> 403", method, uri)];
        let forensics_json = serde_json::json!({
            "sites": { &waf_site: 1 },
            "log_paths": { "inline-waf": 1 },
            "status_codes": { "403": 1 },
            "methods": { &method: 1 },
            "users": {},
            "sample_requests": &sample_list,
            "event_count": 1,
        })
        .to_string();
        let alert = Alert {
            id: Uuid::new_v4(),
            timestamp: now,
            rule_id: waf_match.rule_id.clone(),
            rule_name: waf_match.rule_name.clone(),
            severity: waf_match.severity,
            category: EventCategory::WebAttack,
            source_ip: Some(remote_addr),
            dest_ip: None,
            message: format!(
                "WAF blocked {} {}: {} ({})",
                method, uri, waf_match.rule_name, waf_match.rule_id
            ),
            events: vec![event.id],
            metadata: HashMap::from([
                ("site".to_string(), waf_site),
                ("log_path".to_string(), "inline-waf".to_string()),
                ("status_codes".to_string(), "403 (1)".to_string()),
                ("uri".to_string(), uri.clone()),
                ("method".to_string(), method.clone()),
                (
                    "sample_requests".to_string(),
                    serde_json::to_string(&sample_list).unwrap_or_default(),
                ),
                ("forensics_json".to_string(), forensics_json),
            ]),
            decision_id: None,
        };
        let _ = state.alert_tx.try_send(alert);

        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "blocked": true,
                "rule_id": waf_match.rule_id,
                "rule_name": waf_match.rule_name,
                "severity": format!("{:?}", waf_match.severity).to_lowercase(),
                "action": format!("{:?}", waf_match.action).to_lowercase(),
            })),
        )
            .into_response();
    }

    let rebuilt = Request::from_parts(parts, Body::from(body_bytes));
    next.run(rebuilt).await
}

async fn waf_inspect_handler() -> impl IntoResponse {
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "blocked": false,
            "status": "allowed",
        })),
    )
}

async fn health_check() -> impl IntoResponse {
    Json(serde_json::json!({
        "status": "healthy",
        "service": "aegiscore",
        "version": env!("CARGO_PKG_VERSION"),
    }))
}

async fn api_not_found() -> impl IntoResponse {
    (
        StatusCode::NOT_FOUND,
        Json(serde_json::json!({
            "error": "API endpoint not found",
        })),
    )
}

async fn get_stats(State(state): State<ApiState>) -> impl IntoResponse {
    let decisions_count = state.decisions.len();
    let mut action_counts: HashMap<String, usize> = HashMap::new();
    let mut scope_counts: HashMap<String, usize> = HashMap::new();

    for entry in state.decisions.iter() {
        let decision = entry.value();
        *action_counts.entry(format!("{:?}", decision.action)).or_insert(0) += 1;
        *scope_counts.entry(format!("{:?}", decision.scope)).or_insert(0) += 1;
    }

    let cutoff = chrono::Utc::now() - chrono::Duration::hours(1);
    let mut alerts_by_category: HashMap<String, usize> = HashMap::new();
    let mut alerts_by_severity: HashMap<String, usize> = HashMap::new();
    let (alerts_total, alerts_last_hour) = {
        let alerts_guard = state.alerts.read().await;
        let last_hour = alerts_guard.iter().filter(|a| a.timestamp >= cutoff).count();
        for alert in alerts_guard.iter() {
            let cat = serde_json::to_value(alert.category)
                .ok()
                .and_then(|v| v.as_str().map(str::to_string))
                .unwrap_or_else(|| format!("{:?}", alert.category).to_lowercase());
            *alerts_by_category.entry(cat).or_insert(0) += 1;
            let sev = serde_json::to_value(alert.severity)
                .ok()
                .and_then(|v| v.as_str().map(str::to_string))
                .unwrap_or_else(|| format!("{:?}", alert.severity).to_lowercase());
            *alerts_by_severity.entry(sev).or_insert(0) += 1;
        }
        (alerts_guard.len(), last_hour)
    };

    let engine_stats = state.detection_engine.stats();
    let anomaly_stats = state.anomaly_engine.stats();
    let waf_stats = state.waf_manager.stats();
    let rules = state.detection_engine.list_rules();
    let scenarios = state.detection_engine.list_scenarios();
    let rules_total = rules.len() + scenarios.len();
    let rules_enabled = rules.iter().filter(|r| r.enabled).count()
        + scenarios.iter().filter(|s| s.enabled).count();
    let events_per_sec =
        state.stats.events_per_sec_x100.load(std::sync::atomic::Ordering::Relaxed) as f64 / 100.0;
    let uptime_secs = (chrono::Utc::now() - state.stats.started_at)
        .num_seconds()
        .max(0) as u64;

    Json(serde_json::json!({
        "decisions_active": decisions_count,
        "actions": action_counts,
        "scopes": scope_counts,
        "api_requests_total": state.stats.requests_total.load(std::sync::atomic::Ordering::Relaxed),
        "api_requests_active": state.stats.requests_active.load(std::sync::atomic::Ordering::Relaxed),
        "ws_connections": state.stats.ws_connections.load(std::sync::atomic::Ordering::Relaxed),
        "events_processed": engine_stats.events_processed,
        "events_per_sec": events_per_sec,
        "alerts_generated": alerts_total.max(engine_stats.alerts_generated as usize),
        "alerts_total": alerts_total,
        "alerts_last_hour": alerts_last_hour,
        "alerts_by_category": alerts_by_category,
        "alerts_by_severity": alerts_by_severity,
        "anomalies_detected": anomaly_stats.anomalies_detected,
        "anomaly_alerts": anomaly_stats.alerts_generated,
        "metrics_tracked": anomaly_stats.metrics_tracked,
        "waf_blocked": waf_stats.requests_blocked,
        "rules_total": rules_total,
        "rules_enabled": rules_enabled,
        "uptime_secs": uptime_secs,
    }))
}

async fn list_decisions(State(state): State<ApiState>) -> impl IntoResponse {
    let mut decisions: Vec<Decision> = state.decisions.iter().map(|e| e.value().clone()).collect();
    decisions.sort_by(|a, b| b.created_at.cmp(&a.created_at));
    Json(serde_json::json!({
        "decisions": decisions,
        "total": decisions.len(),
    }))
}

#[derive(Deserialize)]
struct CreateDecisionRequest {
    action: DecisionAction,
    target: DecisionTarget,
    reason: String,
    rule_id: String,
    duration: Option<u64>, // seconds
}

async fn create_decision(
    State(state): State<ApiState>,
    Json(req): Json<CreateDecisionRequest>,
) -> Result<impl IntoResponse, (StatusCode, String)> {
    if let DecisionTarget::Cidr { cidr } = &req.target {
        cidr.parse::<ipnet::IpNet>()
            .map_err(|_| (StatusCode::BAD_REQUEST, format!("Invalid CIDR target: {}", cidr)))?;
    }
    if req.reason.trim().is_empty() {
        return Err((StatusCode::BAD_REQUEST, "Reason must not be empty".to_string()));
    }
    let scope = match &req.target {
        DecisionTarget::Ip { .. } => DecisionScope::Ip,
        DecisionTarget::Cidr { .. } => DecisionScope::Cidr,
        DecisionTarget::Asn { .. } => DecisionScope::Asn,
        DecisionTarget::Country { .. } => DecisionScope::Country,
        DecisionTarget::User { .. } => DecisionScope::User,
        DecisionTarget::Session { .. } => DecisionScope::Session,
        DecisionTarget::Container { .. } => DecisionScope::Container,
        DecisionTarget::Process { .. } => DecisionScope::Process,
        DecisionTarget::FilePath { .. } => DecisionScope::FilePath,
    };

    let decision = Decision {
        id: Uuid::new_v4(),
        alert_id: Uuid::new_v4(),
        created_at: chrono::Utc::now(),
        expires_at: req.duration.map(|d| chrono::Utc::now() + chrono::Duration::seconds(d as i64)),
        action: req.action,
        scope,
        target: req.target,
        reason: req.reason,
        rule_id: req.rule_id,
        source: aegis_common::DecisionSource::Manual,
        enforced: false,
        enforcement_results: HashMap::new(),
        metadata: HashMap::from([("site".to_string(), "manual-cli-api".to_string())]),
    };

    state.decisions.insert(decision.id, decision.clone());
    if let Some(store) = &state.state_store {
        if !matches!(decision.action, DecisionAction::Allow) {
            let _ = store.save_decision(&decision);
        }
    }

    state.decision_tx.send(decision.clone()).await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    Ok((StatusCode::CREATED, Json(decision)))
}

async fn get_decision(State(state): State<ApiState>, Path(id): Path<Uuid>) -> Result<impl IntoResponse, (StatusCode, String)> {
    state.decisions.get(&id)
        .map(|e| Json(e.value().clone()))
        .ok_or((StatusCode::NOT_FOUND, "Decision not found".to_string()))
}

async fn delete_decision(State(state): State<ApiState>, Path(id): Path<Uuid>) -> Result<impl IntoResponse, (StatusCode, String)> {
    if let Some((_, decision)) = state.decisions.remove(&id) {
        state.detection_engine.clear_target_cooldown(&decision.target);
        if let Some(store) = &state.state_store {
            let _ = store.remove_decision(id);
        }
        let _ = state.remove_decision_tx.send(decision).await;
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err((StatusCode::NOT_FOUND, "Decision not found".to_string()))
    }
}

async fn list_alerts(State(state): State<ApiState>) -> impl IntoResponse {
    let alerts_guard = state.alerts.read().await;
    let alerts: Vec<Alert> = alerts_guard.iter().rev().cloned().collect();
    Json(serde_json::json!({
        "alerts": alerts,
        "total": alerts.len(),
    }))
}

#[derive(Deserialize)]
struct RuleQuery {
    enabled: Option<bool>,
    category: Option<String>,
}

async fn list_rules(State(state): State<ApiState>, Query(query): Query<RuleQuery>) -> impl IntoResponse {
    let mut rules: Vec<serde_json::Value> = state
        .detection_engine
        .list_rules()
        .into_iter()
        .filter(|r| query.enabled.map_or(true, |en| r.enabled == en))
        .filter(|r| {
            query.category.as_ref().map_or(true, |cat| {
                format!("{:?}", r.category).eq_ignore_ascii_case(cat)
                    || serde_json::to_value(r.category)
                        .ok()
                        .and_then(|v| v.as_str().map(|s| s.eq_ignore_ascii_case(cat)))
                        .unwrap_or(false)
            })
        })
        .map(|r| {
            let cat = serde_json::to_value(r.category)
                .ok()
                .and_then(|v| v.as_str().map(str::to_string))
                .unwrap_or_else(|| format!("{:?}", r.category).to_lowercase());
            let sev = serde_json::to_value(r.severity)
                .ok()
                .and_then(|v| v.as_str().map(str::to_string))
                .unwrap_or_else(|| format!("{:?}", r.severity).to_lowercase());
            let actions: Vec<String> = r
                .actions
                .iter()
                .map(|a| {
                    serde_json::to_value(a)
                        .ok()
                        .and_then(|v| v.as_str().map(str::to_string))
                        .unwrap_or_else(|| format!("{:?}", a).to_lowercase())
                })
                .collect();
            serde_json::json!({
                "id": r.id,
                "name": r.name,
                "description": r.description,
                "category": cat,
                "severity": sev,
                "capacity": r.capacity,
                "leak_speed": r.leak_speed,
                "duration": r.duration,
                "actions": actions,
                "enabled": r.enabled,
            })
        })
        .collect();

    for s in state.detection_engine.list_scenarios() {
        if !query.enabled.map_or(true, |en| s.enabled == en) {
            continue;
        }
        if !query
            .category
            .as_ref()
            .map_or(true, |cat| "scenario".eq_ignore_ascii_case(cat))
        {
            continue;
        }
        let actions: Vec<String> = s
            .actions
            .iter()
            .map(|a| {
                serde_json::to_value(a)
                    .ok()
                    .and_then(|v| v.as_str().map(str::to_string))
                    .unwrap_or_else(|| format!("{:?}", a).to_lowercase())
            })
            .collect();
        rules.push(serde_json::json!({
            "id": s.id,
            "name": s.name,
            "description": s.description,
            "category": "scenario",
            "severity": "critical",
            "capacity": s.stages.len() as u64,
            "leak_speed": 0.0,
            "duration": s.duration,
            "actions": actions,
            "enabled": s.enabled,
        }));
    }

    rules.sort_by(|a, b| {
        a.get("id")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .cmp(b.get("id").and_then(|v| v.as_str()).unwrap_or(""))
    });

    Json(serde_json::json!({
        "rules": rules,
        "total": rules.len(),
    }))
}

async fn create_rule(
    State(state): State<ApiState>,
    Json(rule_val): Json<serde_json::Value>,
) -> Result<impl IntoResponse, (StatusCode, String)> {
    let rule: BehavioralRule = serde_json::from_value(rule_val)
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("Invalid rule: {}", e)))?;
    let id = rule.id.clone();
    state.detection_engine.add_rule(rule);
    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({"message": "Rule created", "id": id})),
    ))
}

async fn get_rule(
    State(state): State<ApiState>,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, (StatusCode, String)> {
    if let Some(rule) = state
        .detection_engine
        .list_rules()
        .into_iter()
        .find(|r| r.id == id)
    {
        return Ok(Json(serde_json::to_value(rule).map_err(|e| {
            (StatusCode::INTERNAL_SERVER_ERROR, e.to_string())
        })?));
    }
    if let Some(scenario) = state
        .detection_engine
        .list_scenarios()
        .into_iter()
        .find(|s| s.id == id)
    {
        return Ok(Json(serde_json::to_value(scenario).map_err(|e| {
            (StatusCode::INTERNAL_SERVER_ERROR, e.to_string())
        })?));
    }
    Err((StatusCode::NOT_FOUND, "Rule not found".to_string()))
}

async fn delete_rule(State(state): State<ApiState>, Path(id): Path<String>) -> impl IntoResponse {
    state.detection_engine.remove_rule(&id);
    StatusCode::NO_CONTENT
}

async fn list_anomalies(State(state): State<ApiState>) -> impl IntoResponse {
    let metrics = state.anomaly_engine.get_metrics();
    Json(serde_json::json!({
        "metrics": metrics,
        "anomaly_metrics": metrics,
        "stats": state.anomaly_engine.stats(),
    }))
}

async fn get_metrics(State(state): State<ApiState>) -> impl IntoResponse {
    let engine_stats = state.detection_engine.stats();
    let waf_stats = state.waf_manager.stats();
    let alerts_count = state.alerts.read().await.len();
    let mut metrics = format!(
        "# HELP aegiscore_decisions_active Number of active decisions\n\
         # TYPE aegiscore_decisions_active gauge\n\
         aegiscore_decisions_active {}\n\
         # HELP aegiscore_events_processed_total Total events processed\n\
         # TYPE aegiscore_events_processed_total counter\n\
         aegiscore_events_processed_total {}\n\
         # HELP aegiscore_alerts_generated_total Total alerts generated\n\
         # TYPE aegiscore_alerts_generated_total counter\n\
         aegiscore_alerts_generated_total {}\n\
         # HELP aegiscore_waf_blocked_total Total requests blocked by WAF\n\
         # TYPE aegiscore_waf_blocked_total counter\n\
         aegiscore_waf_blocked_total {}\n",
        state.decisions.len(),
        engine_stats.events_processed,
        alerts_count.max(engine_stats.alerts_generated as usize),
        waf_stats.requests_blocked,
    );
    if let Some(handle) = &state.metrics_handle {
        let extra = handle.render();
        if !extra.is_empty() {
            metrics.push_str(&extra);
        }
    }
    Response::builder()
        .header("Content-Type", "text/plain; version=0.0.4")
        .body(axum::body::Body::from(metrics))
        .unwrap()
}

async fn list_peers(State(state): State<ApiState>) -> impl IntoResponse {
    #[cfg(feature = "p2p")]
    if let Some(p2p) = &state.p2p_manager {
        let peers = p2p.get_peer_info().await;
        let listen_addrs = p2p.listen_addrs().await;
        let stats = p2p.get_stats().await;
        return Json(serde_json::json!({
            "peers": peers,
            "local_peer": {
                "peer_id": p2p.local_peer_id().to_string(),
                "listen_addrs": listen_addrs,
                "topic": p2p.topic(),
            },
            "stats": stats,
        }));
    }
    let _ = &state;
    Json(serde_json::json!({"peers": [], "local_peer": serde_json::Value::Null}))
}

fn config_response_json(cfg: &RuntimeConfig) -> serde_json::Value {
    let body = serde_json::json!({
        "mode": cfg.mode,
        "api": {
            "listen_addr": cfg.listen_addr,
        },
        "enforcement": {
            "ebpf_enabled": cfg.ebpf_enabled,
        },
        "p2p_enabled": cfg.p2p_enabled,
    });
    serde_json::json!({
        "mode": body["mode"],
        "api": body["api"],
        "enforcement": body["enforcement"],
        "p2p_enabled": body["p2p_enabled"],
        "config": body,
    })
}

async fn get_config(State(state): State<ApiState>) -> impl IntoResponse {
    let cfg = state.runtime_config.read().await.clone();
    Json(config_response_json(&cfg))
}

#[derive(Deserialize)]
#[serde(untagged)]
enum BoolOrString {
    Bool(bool),
    String(String),
}

impl BoolOrString {
    fn into_bool(self) -> Result<bool, (StatusCode, String)> {
        match self {
            BoolOrString::Bool(b) => Ok(b),
            BoolOrString::String(s) => match s.trim().to_ascii_lowercase().as_str() {
                "true" | "1" | "yes" => Ok(true),
                "false" | "0" | "no" => Ok(false),
                _ => Err((StatusCode::BAD_REQUEST, format!("Invalid boolean: {}", s))),
            },
        }
    }
}

#[derive(Deserialize)]
struct UpdateApiConfigPayload {
    listen_addr: Option<String>,
}

#[derive(Deserialize)]
struct UpdateEnforcementConfigPayload {
    ebpf_enabled: Option<BoolOrString>,
}

#[derive(Deserialize)]
struct UpdateConfigRequest {
    mode: Option<String>,
    api: Option<UpdateApiConfigPayload>,
    enforcement: Option<UpdateEnforcementConfigPayload>,
    p2p_enabled: Option<BoolOrString>,
}

async fn update_config(
    State(state): State<ApiState>,
    Json(req): Json<UpdateConfigRequest>,
) -> Result<impl IntoResponse, (StatusCode, String)> {
    let mut cfg = state.runtime_config.write().await;

    if let Some(mode) = req.mode {
        let normalized = mode.trim().to_ascii_lowercase();
        if !matches!(normalized.as_str(), "standalone" | "sensor" | "brain" | "bouncer") {
            return Err((
                StatusCode::BAD_REQUEST,
                format!("Invalid mode '{}'; expected standalone, sensor, brain, or bouncer", mode),
            ));
        }
        cfg.mode = normalized;
    }

    if let Some(api) = req.api {
        if let Some(listen_addr) = api.listen_addr {
            let trimmed = listen_addr.trim().to_string();
            trimmed
                .parse::<SocketAddr>()
                .map_err(|e| (StatusCode::BAD_REQUEST, format!("Invalid listen_addr: {}", e)))?;
            cfg.listen_addr = trimmed;
        }
    }

    if let Some(enforcement) = req.enforcement {
        if let Some(ebpf) = enforcement.ebpf_enabled {
            cfg.ebpf_enabled = ebpf.into_bool()?;
        }
    }

    if let Some(p2p) = req.p2p_enabled {
        cfg.p2p_enabled = p2p.into_bool()?;
    }

    let mut resp = config_response_json(&cfg);
    if let Some(obj) = resp.as_object_mut() {
        obj.insert("saved".to_string(), serde_json::json!(true));
    }
    Ok(Json(resp))
}

async fn websocket_handler(
    ws: WebSocketUpgrade,
    State(state): State<ApiState>,
) -> impl IntoResponse {
    state.stats.ws_connections.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    ws.on_upgrade(move |socket| handle_websocket(socket, state))
}

async fn handle_websocket(mut socket: axum::extract::ws::WebSocket, state: ApiState) {
    use axum::extract::ws::Message;
    use futures::StreamExt;

    let mut interval = interval(std::time::Duration::from_secs(1));
    
    loop {
        tokio::select! {
            _ = interval.tick() => {
                // Send periodic live telemetry
                let alerts_count = state.alerts.read().await.len();
                let engine_stats = state.detection_engine.stats();
                let anomaly_stats = state.anomaly_engine.stats();
                let waf_stats = state.waf_manager.stats();
                let eps = state.stats.events_per_sec_x100.load(std::sync::atomic::Ordering::Relaxed) as f64 / 100.0;
                let stats = serde_json::json!({
                    "type": "stats",
                    "decisions_active": state.decisions.len(),
                    "alerts_total": alerts_count,
                    "events_processed": engine_stats.events_processed,
                    "events_per_sec": eps,
                    "anomalies_detected": anomaly_stats.anomalies_detected,
                    "waf_blocked": waf_stats.requests_blocked,
                    "timestamp": chrono::Utc::now().to_rfc3339(),
                });
                if socket.send(Message::Text(stats.to_string())).await.is_err() {
                    break;
                }
            }
            msg = socket.next() => {
                match msg {
                    Some(Ok(Message::Close(_))) => break,
                    Some(Ok(Message::Ping(data))) => {
                        if socket.send(Message::Pong(data)).await.is_err() {
                            break;
                        }
                    }
                    Some(Err(_)) => break,
                    _ => {}
                }
            }
        }
    }

    state.stats.ws_connections.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
}

// Embedded UI serving
async fn serve_ui_index() -> impl IntoResponse {
    serve_asset("index.html").await
}

async fn serve_ui_asset(Path(path): Path<String>) -> impl IntoResponse {
    serve_asset(&path).await
}

async fn serve_favicon_ico() -> impl IntoResponse {
    serve_asset("favicon.ico").await
}

async fn serve_favicon_svg() -> impl IntoResponse {
    serve_asset("logo.svg").await
}

async fn serve_ui_fallback() -> impl IntoResponse {
    serve_asset("index.html").await
}

async fn serve_asset(path: &str) -> Response {
    let path = if path.is_empty() { "index.html" } else { path };
    let asset = Assets::get(path).or_else(|| Assets::get(&format!("assets/{}", path)));

    match asset {
        Some(content) => {
            let mime = mime_guess::from_path(path).first_or_octet_stream();
            let cache_control = if path.ends_with(".html") {
                "no-cache, no-store, must-revalidate"
            } else {
                "public, max-age=3600"
            };
            Response::builder()
                .header("Content-Type", mime.as_ref())
                .header("Cache-Control", cache_control)
                .body(content.data.into())
                .unwrap()
        }
        None => {
            // Try index.html for SPA routing
            if path != "index.html" {
                return match Assets::get("index.html") {
                    Some(content) => Response::builder()
                        .header("Content-Type", "text/html")
                        .header("Cache-Control", "no-cache, no-store, must-revalidate")
                        .body(axum::body::Body::from(content.data.into_owned()))
                        .unwrap(),
                    None => Response::builder()
                        .status(StatusCode::NOT_FOUND)
                        .body(axum::body::Body::from("Not found"))
                        .unwrap(),
                };
            }
            Response::builder()
                .status(StatusCode::NOT_FOUND)
                .body("Not found".into())
                .unwrap()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detection::{AnomalyConfig, AnomalyEngine, DetectionEngine, EngineConfig};
    use crate::waf::WafManager;
    use aegis_common::{ApiConfig, DaemonMode};

    async fn spawn_test_api() -> (String, Arc<ApiState>) {
        let (alert_tx, mut alert_rx) = mpsc::channel(64);
        let (decision_tx, mut decision_rx) = mpsc::channel(64);
        let (remove_decision_tx, mut remove_rx) = mpsc::channel(64);
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    Some(_) = alert_rx.recv() => {},
                    Some(_) = decision_rx.recv() => {},
                    Some(_) = remove_rx.recv() => {},
                    else => break,
                }
            }
        });
        let detection_engine = Arc::new(DetectionEngine::new(
            EngineConfig::default(),
            alert_tx.clone(),
            decision_tx.clone(),
        ));
        let anomaly_engine = Arc::new(AnomalyEngine::new(AnomalyConfig::default(), alert_tx.clone()));
        let waf_manager = Arc::new(WafManager::new(decision_tx.clone()));
        let state = ApiState {
            config: ApiConfig {
                listen_addr: "127.0.0.1:0".to_string(),
                tls_cert: None,
                tls_key: None,
                auth_token: None,
                cors_origins: vec!["*".to_string()],
            },
            daemon_mode: DaemonMode::Standalone,
            ebpf_enabled: true,
            p2p_enabled: false,
            runtime_config: Arc::new(RwLock::new(RuntimeConfig {
                mode: "standalone".to_string(),
                listen_addr: "127.0.0.1:0".to_string(),
                ebpf_enabled: true,
                p2p_enabled: false,
            })),
            decisions: Arc::new(DashMap::new()),
            alerts: Arc::new(RwLock::new(Vec::new())),
            detection_engine,
            anomaly_engine,
            waf_manager,
            stats: Arc::new(ApiStats::default()),
            alert_tx,
            decision_tx,
            remove_decision_tx,
            metrics_handle: None,
            #[cfg(feature = "p2p")]
            p2p_manager: None,
            state_store: None,
        };

        let app = create_router(state.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await;
        });

        (format!("http://{}", addr), Arc::new(state))
    }

    #[tokio::test]
    async fn api_routes_and_dashboard_html_work_end_to_end() {
        let (base_url, state) = spawn_test_api().await;
        let client = reqwest::Client::new();

        // Dashboard HTML is served with no-cache headers
        let home = client.get(format!("{}/", base_url)).send().await.unwrap();
        assert_eq!(home.status(), reqwest::StatusCode::OK);
        assert_eq!(
            home.headers()
                .get("cache-control")
                .and_then(|v| v.to_str().ok()),
            Some("no-cache, no-store, must-revalidate")
        );
        let html = home.text().await.unwrap();
        assert!(html.contains("AegisCore Dashboard"));
        assert!(!html.contains("cdn.jsdelivr.net"));

        // Unknown /api route returns 404 JSON instead of HTML
        let missing = client
            .get(format!("{}/api/v1/does-not-exist", base_url))
            .send()
            .await
            .unwrap();
        assert_eq!(missing.status(), reqwest::StatusCode::NOT_FOUND);
        let missing_json: serde_json::Value = missing.json().await.unwrap();
        assert_eq!(missing_json["error"], "API endpoint not found");

        // Create and list decision via POST/GET /api/v1/decisions
        let created = client
            .post(format!("{}/api/v1/decisions", base_url))
            .json(&serde_json::json!({
                "action": "drop",
                "target": { "type": "Ip", "ip": "198.51.100.55" },
                "reason": "Dashboard manual test",
                "rule_id": "manual",
                "duration": 3600
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(created.status(), reqwest::StatusCode::CREATED);
        let created_json: serde_json::Value = created.json().await.unwrap();
        let created_id = created_json["id"].as_str().unwrap().to_string();
        assert_eq!(state.decisions.len(), 1);

        let stats: serde_json::Value = client
            .get(format!("{}/api/v1/stats", base_url))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(stats["decisions_active"], 1);
        assert!(stats["alerts_last_hour"].is_number());
        assert!(stats["events_per_sec"].is_number());
        assert!(stats["anomalies_detected"].is_number());

        let deleted = client
            .delete(format!("{}/api/v1/decisions/{}", base_url, created_id))
            .send()
            .await
            .unwrap();
        assert_eq!(deleted.status(), reqwest::StatusCode::NO_CONTENT);
        assert_eq!(state.decisions.len(), 0);

        // PUT /api/v1/config updates runtime config cleanly
        let updated_cfg: serde_json::Value = client
            .put(format!("{}/api/v1/config", base_url))
            .json(&serde_json::json!({
                "mode": "brain",
                "enforcement": { "ebpf_enabled": "false" },
                "p2p_enabled": true
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(updated_cfg["saved"], true);
        assert_eq!(updated_cfg["mode"], "brain");
        assert_eq!(updated_cfg["enforcement"]["ebpf_enabled"], false);
        assert_eq!(updated_cfg["p2p_enabled"], true);

        // Embedded brand icons and favicon routes return 200 with expected content types
        let svg_resp = client.get(format!("{}/ui/logo.svg", base_url)).send().await.unwrap();
        assert_eq!(svg_resp.status(), reqwest::StatusCode::OK);
        assert!(svg_resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .contains("svg"));

        let fav_svg_resp = client.get(format!("{}/favicon.svg", base_url)).send().await.unwrap();
        assert_eq!(fav_svg_resp.status(), reqwest::StatusCode::OK);

        let fav_ico_resp = client.get(format!("{}/favicon.ico", base_url)).send().await.unwrap();
        assert_eq!(fav_ico_resp.status(), reqwest::StatusCode::OK);
        assert!(!fav_ico_resp.bytes().await.unwrap().is_empty());
    }
}