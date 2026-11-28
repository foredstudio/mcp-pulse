//! Transparent bidirectional JSON-RPC 2.0 `stdio` proxy for MCP servers.

use std::collections::HashMap;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::Arc;
use std::time::Instant;

use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::Command;
use tokio::sync::Mutex;
use tracing::{debug, warn};

use crate::approval::{request_approval, ApprovalConfig, ApprovalOutcome};
use crate::error::PulseError;
use crate::metrics::{AuditEvent, AuditLogger, EventStatus, StatsSummary};
use crate::otlp::OtlpExporter;
use crate::policy::{PolicyConfig, PolicyDecision, PolicyEngine};
use crate::protocol::{
    build_error_response, filter_tools_list_response, id_key, inspect_request, inspect_response,
    parse_jsonrpc_line, ERR_APPROVAL_DENIED, ERR_PARSE,
};
use crate::redact::Redactor;

/// Runtime options for executing `mcp-pulse wrap`.
#[derive(Debug, Clone)]
pub struct ProxyOptions {
    /// Target MCP server executable.
    pub command: String,
    /// Arguments passed to the target MCP server.
    pub args: Vec<String>,
    /// Loaded policy, redaction, and metrics configuration.
    pub config: PolicyConfig,
    /// Optional override for the JSONL audit log path.
    pub audit_log_override: Option<PathBuf>,
    /// Optional override for the Prometheus textfile output path.
    pub prometheus_out_override: Option<PathBuf>,
    /// Optional override for the OTLP/HTTP JSON traces endpoint URL.
    pub otlp_endpoint_override: Option<String>,
}

struct InFlight {
    method: String,
    tool: Option<String>,
    started_at: Instant,
    request_bytes: usize,
    audit_violation: Option<String>,
}

struct SharedState {
    in_flight: HashMap<String, InFlight>,
    audit_logger: Option<AuditLogger>,
    otlp: Option<OtlpExporter>,
    events: Vec<AuditEvent>,
}

impl SharedState {
    fn record_event(&mut self, event: AuditEvent) {
        if let Some(exporter) = &self.otlp {
            exporter.record(&event);
        }
        if let Some(logger) = &mut self.audit_logger {
            if let Err(err) = logger.write_event(&event) {
                warn!("failed to write audit log entry: {err}");
            }
        }
        self.events.push(event);
    }
}

/// Spawn the wrapped MCP server and proxy `stdin`/`stdout` JSON-RPC 2.0 streams.
/// Returns the child process exit code (or `0` if terminated cleanly on EOF).
pub async fn run_proxy(options: ProxyOptions) -> Result<i32, PulseError> {
    let policy_engine = Arc::new(Mutex::new(PolicyEngine::new(&options.config.policy)?));
    let redactor = Arc::new(Redactor::from_config(&options.config.redaction)?);

    let audit_path = options
        .audit_log_override
        .or_else(|| options.config.metrics.audit_log.as_ref().map(PathBuf::from));
    let prom_path = options.prometheus_out_override.or_else(|| {
        options
            .config
            .metrics
            .prometheus_file
            .as_ref()
            .map(PathBuf::from)
    });

    let audit_logger = match audit_path {
        Some(path) => Some(AuditLogger::open(&path)?),
        None => None,
    };

    let otlp_endpoint = options
        .otlp_endpoint_override
        .or_else(|| options.config.metrics.otlp_endpoint.clone());
    let otlp_service = options
        .config
        .metrics
        .otlp_service_name
        .clone()
        .unwrap_or_else(|| "mcp-pulse".to_owned());
    let (otlp, otlp_handle) = match otlp_endpoint {
        Some(ep) => {
            let (exp, h) = OtlpExporter::spawn(ep, otlp_service);
            (Some(exp), Some(h))
        }
        None => (None, None),
    };

    let approval_cfg = Arc::new(ApprovalConfig {
        hook: options.config.policy.approval_hook.clone(),
        timeout_secs: options.config.policy.approval_timeout_secs.unwrap_or(30),
    });

    let shared = Arc::new(Mutex::new(SharedState {
        in_flight: HashMap::new(),
        audit_logger,
        otlp,
        events: Vec::new(),
    }));

    let mut child = Command::new(&options.command)
        .args(&options.args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(|source| PulseError::Spawn {
            command: options.command.clone(),
            source,
        })?;

    let mut child_stdin = child
        .stdin
        .take()
        .ok_or_else(|| std::io::Error::other("failed to capture child stdin"))?;
    let child_stdout = child
        .stdout
        .take()
        .ok_or_else(|| std::io::Error::other("failed to capture child stdout"))?;

    let client_stdout = Arc::new(Mutex::new(tokio::io::stdout()));

    // Task A: Client stdin -> PolicyGuard -> (optional Request Redactor) -> Child stdin
    let c2s_policy = Arc::clone(&policy_engine);
    let c2s_redactor = Arc::clone(&redactor);
    let c2s_approval = Arc::clone(&approval_cfg);
    let c2s_shared = Arc::clone(&shared);
    let c2s_client_out = Arc::clone(&client_stdout);

    let client_to_server = tokio::spawn(async move {
        let mut reader = BufReader::new(tokio::io::stdin());
        let mut line = String::new();

        loop {
            line.clear();
            let bytes_read = match reader.read_line(&mut line).await {
                Ok(0) => break,
                Ok(n) => n,
                Err(err) => {
                    warn!("error reading client stdin: {err}");
                    break;
                }
            };

            let trimmed = line.trim_end_matches(['\r', '\n']);
            if trimmed.is_empty() {
                continue;
            }

            let mut parsed = match parse_jsonrpc_line(trimmed) {
                Ok(v) => v,
                Err(err) => {
                    warn!("malformed JSON from client: {err}");
                    let err_resp = build_error_response(
                        None,
                        ERR_PARSE,
                        &format!("Parse error: {err}"),
                        Some("jsonrpc_parse"),
                    );
                    if let Ok(serialized) = serde_json::to_string(&err_resp) {
                        let mut out = c2s_client_out.lock().await;
                        let _ = out.write_all(serialized.as_bytes()).await;
                        let _ = out.write_all(b"\n").await;
                        let _ = out.flush().await;
                    }
                    let mut st = c2s_shared.lock().await;
                    st.record_event(AuditEvent {
                        timestamp: AuditEvent::now_rfc3339(),
                        request_id: None,
                        method: "<invalid_json>".to_owned(),
                        tool: None,
                        status: EventStatus::Error,
                        latency_us: 0,
                        request_bytes: bytes_read,
                        response_bytes: 0,
                        redaction_count: 0,
                        redacted_rules: Vec::new(),
                        reason: Some(format!("malformed client JSON: {err}")),
                    });
                    continue;
                }
            };

            let mut audit_violation_reason: Option<String> = None;

            if let Some(meta) = inspect_request(&parsed) {
                let decision = if let Some(tc) = &meta.tool_call {
                    let mut guard = c2s_policy.lock().await;
                    guard.evaluate_tool_call(&tc.name, &tc.arguments_json, trimmed.len())
                } else {
                    let guard = c2s_policy.lock().await;
                    guard.check_payload_size(trimmed.len())
                };

                match decision {
                    PolicyDecision::Allow => {}
                    PolicyDecision::Block { code, reason, rule } => {
                        debug!("blocking request method={} rule={}", meta.method, rule);
                        let err_resp =
                            build_error_response(meta.id.clone(), code, &reason, Some(&rule));
                        let serialized = serde_json::to_string(&err_resp).unwrap_or_default();
                        {
                            let mut out = c2s_client_out.lock().await;
                            let _ = out.write_all(serialized.as_bytes()).await;
                            let _ = out.write_all(b"\n").await;
                            let _ = out.flush().await;
                        }
                        let mut st = c2s_shared.lock().await;
                        st.record_event(AuditEvent {
                            timestamp: AuditEvent::now_rfc3339(),
                            request_id: meta.id.as_ref().map(ToString::to_string),
                            method: meta.method,
                            tool: meta.tool_call.map(|tc| tc.name),
                            status: EventStatus::Blocked,
                            latency_us: 0,
                            request_bytes: trimmed.len(),
                            response_bytes: serialized.len(),
                            redaction_count: 0,
                            redacted_rules: Vec::new(),
                            reason: Some(format!("{rule}: {reason}")),
                        });
                        continue;
                    }
                    PolicyDecision::AuditViolation { reason, rule } => {
                        audit_violation_reason = Some(format!("{rule}: {reason}"));
                    }
                }

                // Interactive / hook approval check for high-risk tools
                if let Some(tc) = &meta.tool_call {
                    let needs_approval = {
                        let guard = c2s_policy.lock().await;
                        guard.requires_approval(&tc.name)
                    };
                    if needs_approval {
                        if let ApprovalOutcome::Denied(reason) =
                            request_approval(&c2s_approval, &tc.name, &tc.arguments_json).await
                        {
                            let err_resp = build_error_response(
                                meta.id.clone(),
                                ERR_APPROVAL_DENIED,
                                &reason,
                                Some("require_approval_tools"),
                            );
                            let serialized = serde_json::to_string(&err_resp).unwrap_or_default();
                            {
                                let mut out = c2s_client_out.lock().await;
                                let _ = out.write_all(serialized.as_bytes()).await;
                                let _ = out.write_all(b"\n").await;
                                let _ = out.flush().await;
                            }
                            let mut st = c2s_shared.lock().await;
                            st.record_event(AuditEvent {
                                timestamp: AuditEvent::now_rfc3339(),
                                request_id: meta.id.as_ref().map(ToString::to_string),
                                method: meta.method,
                                tool: Some(tc.name.clone()),
                                status: EventStatus::Blocked,
                                latency_us: 0,
                                request_bytes: trimmed.len(),
                                response_bytes: serialized.len(),
                                redaction_count: 0,
                                redacted_rules: Vec::new(),
                                reason: Some(reason),
                            });
                            continue;
                        }
                    }
                }

                if let Some(id) = &meta.id {
                    let mut st = c2s_shared.lock().await;
                    st.in_flight.insert(
                        id_key(id),
                        InFlight {
                            method: meta.method,
                            tool: meta.tool_call.map(|tc| tc.name),
                            started_at: Instant::now(),
                            request_bytes: trimmed.len(),
                            audit_violation: audit_violation_reason,
                        },
                    );
                }
            }

            let outgoing_req = if c2s_redactor.redact_requests_enabled() {
                let req_redaction = c2s_redactor.redact_value(&mut parsed);
                if req_redaction.count > 0 {
                    debug!(
                        "redacted {} secret(s) from outgoing request",
                        req_redaction.count
                    );
                }
                serde_json::to_string(&parsed).unwrap_or_else(|_| trimmed.to_owned())
            } else {
                trimmed.to_owned()
            };

            if let Err(err) = child_stdin.write_all(outgoing_req.as_bytes()).await {
                warn!("failed writing to child stdin: {err}");
                break;
            }
            if let Err(err) = child_stdin.write_all(b"\n").await {
                warn!("failed writing newline to child stdin: {err}");
                break;
            }
            if let Err(err) = child_stdin.flush().await {
                warn!("failed flushing child stdin: {err}");
                break;
            }
        }

        // Dropping child_stdin closes the pipe FD so the child MCP server sees EOF cleanly.
        drop(child_stdin);
    });

    // Task B: Child stdout -> tools/list Policy Filter -> Secret Redactor -> Metrics -> Client stdout
    let s2c_policy = Arc::clone(&policy_engine);
    let s2c_redactor = Arc::clone(&redactor);
    let s2c_shared = Arc::clone(&shared);
    let s2c_client_out = Arc::clone(&client_stdout);

    let server_to_client = tokio::spawn(async move {
        let mut reader = BufReader::new(child_stdout);
        let mut line = String::new();

        loop {
            line.clear();
            match reader.read_line(&mut line).await {
                Ok(0) => break,
                Ok(_) => {}
                Err(err) => {
                    warn!("error reading child stdout: {err}");
                    break;
                }
            }

            let trimmed = line.trim_end_matches(['\r', '\n']);
            if trimmed.is_empty() {
                continue;
            }

            let mut parsed = match parse_jsonrpc_line(trimmed) {
                Ok(v) => v,
                Err(err) => {
                    warn!("malformed JSON from MCP server (passing through redacted): {err}");
                    let (redacted_raw, _) = s2c_redactor.redact_str(trimmed);
                    let mut out = s2c_client_out.lock().await;
                    let _ = out.write_all(redacted_raw.as_bytes()).await;
                    let _ = out.write_all(b"\n").await;
                    let _ = out.flush().await;
                    continue;
                }
            };

            let resp_meta = inspect_response(&parsed);
            let matched_req = if let Some(meta) = &resp_meta {
                let key = id_key(&meta.id);
                let mut st = s2c_shared.lock().await;
                st.in_flight.remove(&key)
            } else {
                None
            };

            let mut hidden_tools_count = 0usize;
            if let Some(req) = &matched_req {
                if req.method == "tools/list" {
                    let guard = s2c_policy.lock().await;
                    if guard.should_hide_denied_tools() {
                        hidden_tools_count = filter_tools_list_response(&mut parsed, |name| {
                            guard.is_tool_permitted(name)
                        });
                    }
                }
            }

            let redaction = s2c_redactor.redact_value(&mut parsed);
            let outgoing = match serde_json::to_string(&parsed) {
                Ok(s) => s,
                Err(err) => {
                    warn!("failed to serialize redacted response: {err}");
                    continue;
                }
            };

            if let (Some(resp_meta), Some(req)) = (resp_meta, matched_req) {
                let latency_us = req.started_at.elapsed().as_micros() as u64;
                let (status, reason) = if resp_meta.is_error {
                    (EventStatus::Error, resp_meta.error_message)
                } else if redaction.count > 0 {
                    (
                        EventStatus::Redacted,
                        req.audit_violation
                            .or_else(|| Some(format!("redacted {} secret(s)", redaction.count))),
                    )
                } else if let Some(violation) = req.audit_violation {
                    (EventStatus::AuditViolation, Some(violation))
                } else if hidden_tools_count > 0 {
                    (
                        EventStatus::Allowed,
                        Some(format!(
                            "filtered {hidden_tools_count} denied tool(s) from tools/list"
                        )),
                    )
                } else {
                    (EventStatus::Allowed, None)
                };

                let mut st = s2c_shared.lock().await;
                st.record_event(AuditEvent {
                    timestamp: AuditEvent::now_rfc3339(),
                    request_id: Some(resp_meta.id.to_string()),
                    method: req.method,
                    tool: req.tool,
                    status,
                    latency_us,
                    request_bytes: req.request_bytes,
                    response_bytes: outgoing.len(),
                    redaction_count: redaction.count,
                    redacted_rules: redaction.rules,
                    reason,
                });
            }

            let mut out = s2c_client_out.lock().await;
            if let Err(err) = out.write_all(outgoing.as_bytes()).await {
                warn!("failed writing to client stdout: {err}");
                break;
            }
            if let Err(err) = out.write_all(b"\n").await {
                warn!("failed writing newline to client stdout: {err}");
                break;
            }
            if let Err(err) = out.flush().await {
                warn!("failed flushing client stdout: {err}");
                break;
            }
        }
    });

    let _ = client_to_server.await;
    let _ = server_to_client.await;

    let exit_status = child.wait().await?;

    if let Some(prom_file) = prom_path {
        let st = shared.lock().await;
        let summary = StatsSummary::from_events(&st.events);
        std::fs::write(&prom_file, summary.to_prometheus()).map_err(|source| {
            PulseError::IoPath {
                path: prom_file,
                source,
            }
        })?;
    }

    // Drop shared OTLP sender so background exporter flushes remaining spans before exit.
    {
        let mut st = shared.lock().await;
        st.otlp = None;
    }
    if let Some(handle) = otlp_handle {
        let _ = handle.await;
    }

    Ok(exit_status.code().unwrap_or(0))
}
