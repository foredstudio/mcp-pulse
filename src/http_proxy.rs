//! Streamable HTTP and Server-Sent Events (SSE) MCP transport proxy.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

use axum::body::Body;
use axum::extract::State;
use axum::http::{header, HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use bytes::Bytes;
use futures_util::StreamExt;
use tokio::sync::Mutex;
use tracing::{info, warn};

use crate::approval::{request_approval, ApprovalConfig, ApprovalOutcome};
use crate::error::PulseError;
use crate::metrics::{AuditEvent, AuditLogger, EventStatus, StatsSummary};
use crate::otlp::OtlpExporter;
use crate::policy::{PolicyConfig, PolicyDecision, PolicyEngine};
use crate::protocol::{
    build_error_response, filter_tools_list_response, inspect_request, inspect_response,
    parse_jsonrpc_line, ERR_APPROVAL_DENIED, ERR_PARSE,
};
use crate::redact::Redactor;

/// Runtime options for `mcp-pulse http`.
#[derive(Debug, Clone)]
pub struct HttpProxyOptions {
    /// Local address to bind (e.g., `127.0.0.1:8787`).
    pub listen: SocketAddr,
    /// Upstream MCP Streamable HTTP endpoint URL (e.g., `http://127.0.0.1:3000/mcp`).
    pub upstream: String,
    /// Loaded policy, redaction, and metrics configuration.
    pub config: PolicyConfig,
    /// Optional override for JSONL audit log path.
    pub audit_log_override: Option<PathBuf>,
    /// Optional override for Prometheus textfile export path.
    pub prometheus_out_override: Option<PathBuf>,
    /// Optional override for OTLP/HTTP JSON traces endpoint URL.
    pub otlp_endpoint_override: Option<String>,
}

struct AuditState {
    logger: Option<AuditLogger>,
    events: Vec<AuditEvent>,
}

impl AuditState {
    fn record(&mut self, event: AuditEvent, otlp: Option<&OtlpExporter>) {
        if let Some(exporter) = otlp {
            exporter.record(&event);
        }
        if let Some(logger) = &mut self.logger {
            if let Err(err) = logger.write_event(&event) {
                warn!("failed to write HTTP proxy audit log entry: {err}");
            }
        }
        self.events.push(event);
    }
}

/// Shared runtime state for the Streamable HTTP / SSE MCP proxy router.
pub struct HttpProxyState {
    upstream: String,
    client: reqwest::Client,
    policy: Mutex<PolicyEngine>,
    redactor: Redactor,
    approval: ApprovalConfig,
    audit: Mutex<AuditState>,
    otlp: Option<OtlpExporter>,
}

impl HttpProxyState {
    /// Initialize `HttpProxyState` from `HttpProxyOptions`, returning the shared state and
    /// optional background OTLP exporter join handle.
    pub fn from_options(
        options: &HttpProxyOptions,
    ) -> Result<(Arc<Self>, Option<tokio::task::JoinHandle<()>>), PulseError> {
        let engine = PolicyEngine::new(&options.config.policy)?;
        let redactor = Redactor::from_config(&options.config.redaction)?;

        let audit_path = options
            .audit_log_override
            .clone()
            .or_else(|| options.config.metrics.audit_log.as_ref().map(PathBuf::from));
        let logger = match audit_path {
            Some(path) => Some(AuditLogger::open(&path)?),
            None => None,
        };

        let otlp_endpoint = options
            .otlp_endpoint_override
            .clone()
            .or_else(|| options.config.metrics.otlp_endpoint.clone());
        let service_name = options
            .config
            .metrics
            .otlp_service_name
            .clone()
            .unwrap_or_else(|| "mcp-pulse".to_owned());

        let (otlp, otlp_handle) = match otlp_endpoint {
            Some(ep) => {
                let (exp, h) = OtlpExporter::spawn(ep, service_name);
                (Some(exp), Some(h))
            }
            None => (None, None),
        };

        let approval = ApprovalConfig {
            hook: options.config.policy.approval_hook.clone(),
            timeout_secs: options.config.policy.approval_timeout_secs.unwrap_or(30),
        };

        let state = Arc::new(Self {
            upstream: options.upstream.trim_end_matches('/').to_owned(),
            client: reqwest::Client::new(),
            policy: Mutex::new(engine),
            redactor,
            approval,
            audit: Mutex::new(AuditState {
                logger,
                events: Vec::new(),
            }),
            otlp,
        });

        Ok((state, otlp_handle))
    }
}

/// Construct the Axum router serving `/healthz`, `/metrics`, and Streamable HTTP / SSE MCP proxy routes.
pub fn build_router(state: Arc<HttpProxyState>) -> Router {
    Router::new()
        .route("/healthz", get(healthz_handler))
        .route("/metrics", get(metrics_handler))
        .fallback(proxy_handler)
        .with_state(state)
}

/// Bind and serve the Streamable HTTP / SSE MCP proxy until interrupted.
pub async fn run_http_proxy(options: HttpProxyOptions) -> Result<(), PulseError> {
    let (state, otlp_handle) = HttpProxyState::from_options(&options)?;
    let app = build_router(Arc::clone(&state));

    let listener = tokio::net::TcpListener::bind(options.listen).await?;
    info!(
        "mcp-pulse HTTP/SSE proxy listening on http://{} -> {}",
        options.listen, options.upstream
    );

    axum::serve(listener, app).await?;

    if let Some(prom_path) = options.prometheus_out_override.or_else(|| {
        options
            .config
            .metrics
            .prometheus_file
            .as_ref()
            .map(PathBuf::from)
    }) {
        let audit = state.audit.lock().await;
        let summary = StatsSummary::from_events(&audit.events);
        std::fs::write(&prom_path, summary.to_prometheus()).map_err(|source| {
            PulseError::IoPath {
                path: prom_path,
                source,
            }
        })?;
    }

    drop(state);
    if let Some(handle) = otlp_handle {
        let _ = handle.await;
    }

    Ok(())
}

async fn healthz_handler() -> impl IntoResponse {
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/json")],
        r#"{"status":"ok","proxy":"mcp-pulse"}"#,
    )
}

async fn metrics_handler(State(state): State<Arc<HttpProxyState>>) -> impl IntoResponse {
    let audit = state.audit.lock().await;
    let summary = StatsSummary::from_events(&audit.events);
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "text/plain; version=0.0.4")],
        summary.to_prometheus(),
    )
}

async fn proxy_handler(
    State(state): State<Arc<HttpProxyState>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let started = Instant::now();
    let target_url = build_upstream_url(&state.upstream, &uri);

    if method != Method::POST {
        return forward_passthrough(&state, method, &target_url, &headers, body).await;
    }

    let request_bytes = body.len();
    let raw_text = match std::str::from_utf8(&body) {
        Ok(s) => s,
        Err(err) => {
            let err_json = build_error_response(
                None,
                ERR_PARSE,
                &format!("Invalid UTF-8 JSON-RPC body: {err}"),
                Some("jsonrpc_parse"),
            );
            return json_response(StatusCode::BAD_REQUEST, &err_json, None);
        }
    };

    let mut parsed = match parse_jsonrpc_line(raw_text) {
        Ok(v) => v,
        Err(err) => {
            let err_json = build_error_response(
                None,
                ERR_PARSE,
                &format!("Parse error: {err}"),
                Some("jsonrpc_parse"),
            );
            return json_response(StatusCode::OK, &err_json, None);
        }
    };

    let req_meta = inspect_request(&parsed);
    let mut audit_violation_reason: Option<String> = None;

    if let Some(meta) = &req_meta {
        let decision = if let Some(tc) = &meta.tool_call {
            let mut guard = state.policy.lock().await;
            guard.evaluate_tool_call(&tc.name, &tc.arguments_json, request_bytes)
        } else {
            let guard = state.policy.lock().await;
            guard.check_payload_size(request_bytes)
        };

        match decision {
            PolicyDecision::Allow => {}
            PolicyDecision::Block { code, reason, rule } => {
                let err_resp = build_error_response(meta.id.clone(), code, &reason, Some(&rule));
                let serialized = serde_json::to_string(&err_resp).unwrap_or_default();
                let mut audit = state.audit.lock().await;
                audit.record(
                    AuditEvent {
                        timestamp: AuditEvent::now_rfc3339(),
                        request_id: meta.id.as_ref().map(ToString::to_string),
                        method: meta.method.clone(),
                        tool: meta.tool_call.as_ref().map(|t| t.name.clone()),
                        status: EventStatus::Blocked,
                        latency_us: started.elapsed().as_micros() as u64,
                        request_bytes,
                        response_bytes: serialized.len(),
                        redaction_count: 0,
                        redacted_rules: Vec::new(),
                        reason: Some(format!("{rule}: {reason}")),
                    },
                    state.otlp.as_ref(),
                );
                return json_response(StatusCode::OK, &err_resp, None);
            }
            PolicyDecision::AuditViolation { reason, rule } => {
                audit_violation_reason = Some(format!("{rule}: {reason}"));
            }
        }

        // Interactive / hook approval check for high-risk tools
        if let Some(tc) = &meta.tool_call {
            let needs_approval = {
                let guard = state.policy.lock().await;
                guard.requires_approval(&tc.name)
            };
            if needs_approval {
                if let ApprovalOutcome::Denied(reason) =
                    request_approval(&state.approval, &tc.name, &tc.arguments_json).await
                {
                    let err_resp = build_error_response(
                        meta.id.clone(),
                        ERR_APPROVAL_DENIED,
                        &reason,
                        Some("require_approval_tools"),
                    );
                    let serialized = serde_json::to_string(&err_resp).unwrap_or_default();
                    let mut audit = state.audit.lock().await;
                    audit.record(
                        AuditEvent {
                            timestamp: AuditEvent::now_rfc3339(),
                            request_id: meta.id.as_ref().map(ToString::to_string),
                            method: meta.method.clone(),
                            tool: Some(tc.name.clone()),
                            status: EventStatus::Blocked,
                            latency_us: started.elapsed().as_micros() as u64,
                            request_bytes,
                            response_bytes: serialized.len(),
                            redaction_count: 0,
                            redacted_rules: Vec::new(),
                            reason: Some(reason),
                        },
                        state.otlp.as_ref(),
                    );
                    return json_response(StatusCode::OK, &err_resp, None);
                }
            }
        }
    }

    let outgoing_body = if state.redactor.redact_requests_enabled() {
        let _ = state.redactor.redact_value(&mut parsed);
        serde_json::to_vec(&parsed).unwrap_or_else(|_| body.to_vec())
    } else {
        body.to_vec()
    };

    let mut upstream_req = state
        .client
        .post(&target_url)
        .header(header::CONTENT_TYPE, "application/json")
        .body(outgoing_body);

    for name in ["accept", "authorization", "mcp-session-id"] {
        if let Some(val) = headers.get(name) {
            if let Ok(s) = val.to_str() {
                upstream_req = upstream_req.header(name, s);
            }
        }
    }

    let upstream_resp = match upstream_req.send().await {
        Ok(r) => r,
        Err(err) => {
            let err_resp = build_error_response(
                req_meta.as_ref().and_then(|m| m.id.clone()),
                -32000,
                &format!("Upstream MCP server error: {err}"),
                Some("upstream_error"),
            );
            return json_response(StatusCode::BAD_GATEWAY, &err_resp, None);
        }
    };

    let status = StatusCode::from_u16(upstream_resp.status().as_u16())
        .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let session_id = upstream_resp
        .headers()
        .get("mcp-session-id")
        .and_then(|v| v.to_str().ok())
        .map(ToOwned::to_owned);
    let content_type = upstream_resp
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("application/json")
        .to_owned();

    let is_tools_list = req_meta
        .as_ref()
        .map(|m| m.method == "tools/list")
        .unwrap_or(false);

    if content_type.contains("text/event-stream") {
        // Stream SSE events while redacting secrets and filtering tools/list on each `data:` line
        let mut resp_bytes_total = 0usize;
        let mut total_redactions = 0usize;
        let mut out_sse = String::new();

        let mut stream = upstream_resp.bytes_stream();
        let mut buffer = String::new();
        while let Some(Ok(chunk)) = stream.next().await {
            buffer.push_str(&String::from_utf8_lossy(&chunk));
            while let Some(pos) = buffer.find('\n') {
                let line: String = buffer.drain(..=pos).collect();
                let trimmed = line.trim_end_matches(['\r', '\n']);
                if let Some(data_payload) = trimmed.strip_prefix("data:") {
                    let data_trimmed = data_payload.trim();
                    if let Ok(mut val) = parse_jsonrpc_line(data_trimmed) {
                        if is_tools_list {
                            let guard = state.policy.lock().await;
                            if guard.should_hide_denied_tools() {
                                let _ = filter_tools_list_response(&mut val, |n| {
                                    guard.is_tool_permitted(n)
                                });
                            }
                        }
                        let red = state.redactor.redact_value(&mut val);
                        total_redactions += red.count;
                        let serialized =
                            serde_json::to_string(&val).unwrap_or_else(|_| data_trimmed.to_owned());
                        let formatted = format!("data: {serialized}\n");
                        resp_bytes_total += formatted.len();
                        out_sse.push_str(&formatted);
                        continue;
                    }
                }
                resp_bytes_total += line.len();
                out_sse.push_str(&line);
            }
        }
        if !buffer.is_empty() {
            resp_bytes_total += buffer.len();
            out_sse.push_str(&buffer);
        }

        if let Some(meta) = req_meta {
            let status_ev = if total_redactions > 0 {
                EventStatus::Redacted
            } else if audit_violation_reason.is_some() {
                EventStatus::AuditViolation
            } else {
                EventStatus::Allowed
            };
            let mut audit = state.audit.lock().await;
            audit.record(
                AuditEvent {
                    timestamp: AuditEvent::now_rfc3339(),
                    request_id: meta.id.as_ref().map(ToString::to_string),
                    method: meta.method,
                    tool: meta.tool_call.map(|t| t.name),
                    status: status_ev,
                    latency_us: started.elapsed().as_micros() as u64,
                    request_bytes,
                    response_bytes: resp_bytes_total,
                    redaction_count: total_redactions,
                    redacted_rules: Vec::new(),
                    reason: audit_violation_reason,
                },
                state.otlp.as_ref(),
            );
        }

        let mut builder = Response::builder()
            .status(status)
            .header(header::CONTENT_TYPE, "text/event-stream");
        if let Some(sid) = session_id {
            builder = builder.header("mcp-session-id", sid);
        }
        return builder
            .body(Body::from(out_sse))
            .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response());
    }

    // Standard application/json MCP response
    let resp_bytes = match upstream_resp.bytes().await {
        Ok(b) => b,
        Err(err) => {
            let err_resp = build_error_response(
                req_meta.as_ref().and_then(|m| m.id.clone()),
                -32000,
                &format!("Failed reading upstream response: {err}"),
                Some("upstream_error"),
            );
            return json_response(StatusCode::BAD_GATEWAY, &err_resp, session_id.as_deref());
        }
    };

    let mut redaction_count = 0usize;
    let mut redacted_rules = Vec::new();
    let mut is_rpc_error = false;
    let mut rpc_err_msg = None;

    let final_bytes = match serde_json::from_slice::<serde_json::Value>(&resp_bytes) {
        Ok(mut val) => {
            if is_tools_list {
                let guard = state.policy.lock().await;
                if guard.should_hide_denied_tools() {
                    let _ = filter_tools_list_response(&mut val, |n| guard.is_tool_permitted(n));
                }
            }
            let red = state.redactor.redact_value(&mut val);
            redaction_count = red.count;
            redacted_rules = red.rules;
            if let Some(rm) = inspect_response(&val) {
                is_rpc_error = rm.is_error;
                rpc_err_msg = rm.error_message;
            }
            serde_json::to_vec(&val).unwrap_or_else(|_| resp_bytes.to_vec())
        }
        Err(_) => resp_bytes.to_vec(),
    };

    if let Some(meta) = req_meta {
        let (ev_status, reason) = if is_rpc_error {
            (EventStatus::Error, rpc_err_msg)
        } else if redaction_count > 0 {
            (
                EventStatus::Redacted,
                audit_violation_reason
                    .or_else(|| Some(format!("redacted {redaction_count} secret(s)"))),
            )
        } else if let Some(v) = audit_violation_reason {
            (EventStatus::AuditViolation, Some(v))
        } else {
            (EventStatus::Allowed, None)
        };

        let mut audit = state.audit.lock().await;
        audit.record(
            AuditEvent {
                timestamp: AuditEvent::now_rfc3339(),
                request_id: meta.id.as_ref().map(ToString::to_string),
                method: meta.method,
                tool: meta.tool_call.map(|t| t.name),
                status: ev_status,
                latency_us: started.elapsed().as_micros() as u64,
                request_bytes,
                response_bytes: final_bytes.len(),
                redaction_count,
                redacted_rules,
                reason,
            },
            state.otlp.as_ref(),
        );
    }

    let mut builder = Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, content_type);
    if let Some(sid) = session_id {
        if let Ok(val) = HeaderValue::from_str(&sid) {
            builder = builder.header(HeaderName::from_static("mcp-session-id"), val);
        }
    }
    builder
        .body(Body::from(final_bytes))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

async fn forward_passthrough(
    state: &HttpProxyState,
    method: Method,
    target_url: &str,
    headers: &HeaderMap,
    body: Bytes,
) -> Response {
    let req_method =
        reqwest::Method::from_bytes(method.as_str().as_bytes()).unwrap_or(reqwest::Method::GET);
    let mut req = state.client.request(req_method, target_url).body(body);
    for name in ["accept", "authorization", "mcp-session-id", "content-type"] {
        if let Some(val) = headers.get(name) {
            if let Ok(s) = val.to_str() {
                req = req.header(name, s);
            }
        }
    }
    match req.send().await {
        Ok(resp) => {
            let status = StatusCode::from_u16(resp.status().as_u16())
                .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
            let ct = resp
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("application/octet-stream")
                .to_owned();
            let bytes = resp.bytes().await.unwrap_or_default();
            Response::builder()
                .status(status)
                .header(header::CONTENT_TYPE, ct)
                .body(Body::from(bytes))
                .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
        }
        Err(_) => StatusCode::BAD_GATEWAY.into_response(),
    }
}

fn build_upstream_url(base: &str, uri: &Uri) -> String {
    let path = uri.path();
    if path == "/" || path.is_empty() || base.ends_with(path) {
        if let Some(q) = uri.query() {
            format!("{base}?{q}")
        } else {
            base.to_owned()
        }
    } else if let Some(q) = uri.query() {
        format!("{base}{path}?{q}")
    } else {
        format!("{base}{path}")
    }
}

fn json_response(
    status: StatusCode,
    value: &serde_json::Value,
    session_id: Option<&str>,
) -> Response {
    let body = serde_json::to_vec(value).unwrap_or_default();
    let mut builder = Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json");
    if let Some(sid) = session_id {
        builder = builder.header("mcp-session-id", sid);
    }
    builder
        .body(Body::from(body))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}
