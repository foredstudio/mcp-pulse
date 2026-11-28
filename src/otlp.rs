//! Non-blocking OpenTelemetry (OTLP/HTTP JSON) span exporter for MCP tool calls.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::{json, Value};
use tokio::sync::mpsc;
use tracing::warn;

use crate::metrics::{AuditEvent, EventStatus};

static SPAN_SEQ: AtomicU64 = AtomicU64::new(1);

/// Lightweight span payload queued for asynchronous OTLP/HTTP JSON export.
#[derive(Debug, Clone)]
pub struct SpanRecord {
    /// 16-byte trace ID encoded as 32 lowercase hex characters.
    pub trace_id: String,
    /// 8-byte span ID encoded as 16 lowercase hex characters.
    pub span_id: String,
    /// Span operation name (e.g., `"mcp.tools.call:fs_read"`).
    pub name: String,
    /// Start timestamp in Unix nanoseconds.
    pub start_time_unix_nano: u128,
    /// End timestamp in Unix nanoseconds.
    pub end_time_unix_nano: u128,
    /// Underlying audit event carrying MCP semantic attributes.
    pub event: AuditEvent,
}

impl SpanRecord {
    /// Construct a `SpanRecord` from a completed `AuditEvent`.
    pub fn from_event(event: &AuditEvent) -> Self {
        let end_ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or(Duration::ZERO)
            .as_nanos();
        let dur_ns = u128::from(event.latency_us) * 1_000;
        let start_ns = end_ns.saturating_sub(dur_ns);

        let seq = SPAN_SEQ.fetch_add(1, Ordering::Relaxed);
        let trace_hi = (end_ns as u64) ^ seq.wrapping_mul(0x9E37_79B9_7F4A_7C15);
        let trace_lo = seq.wrapping_mul(0xBF58_476D_1CE4_E5B9) ^ ((end_ns >> 32) as u64);
        let span_id_num = trace_hi ^ trace_lo.rotate_left(17);

        let name = match &event.tool {
            Some(tool) => format!("mcp.tools.call:{tool}"),
            None => format!("mcp.{}", event.method),
        };

        Self {
            trace_id: format!("{trace_hi:016x}{trace_lo:016x}"),
            span_id: format!("{span_id_num:016x}"),
            name,
            start_time_unix_nano: start_ns,
            end_time_unix_nano: end_ns,
            event: event.clone(),
        }
    }
}

/// Build an OpenTelemetry OTLP/HTTP JSON `ExportTraceServiceRequest` payload.
pub fn build_otlp_payload(service_name: &str, record: &SpanRecord) -> Value {
    let status_code = match record.event.status {
        EventStatus::Error | EventStatus::Blocked => 2, // STATUS_CODE_ERROR
        _ => 1,                                         // STATUS_CODE_OK
    };
    let status_label = match record.event.status {
        EventStatus::Allowed => "allowed",
        EventStatus::Blocked => "blocked",
        EventStatus::Redacted => "redacted",
        EventStatus::AuditViolation => "audit_violation",
        EventStatus::Error => "error",
    };

    let mut attributes = vec![
        json!({"key": "mcp.method", "value": {"stringValue": record.event.method}}),
        json!({"key": "mcp.status", "value": {"stringValue": status_label}}),
        json!({"key": "mcp.request_bytes", "value": {"intValue": record.event.request_bytes.to_string()}}),
        json!({"key": "mcp.response_bytes", "value": {"intValue": record.event.response_bytes.to_string()}}),
        json!({"key": "mcp.redaction_count", "value": {"intValue": record.event.redaction_count.to_string()}}),
    ];

    if let Some(tool) = &record.event.tool {
        attributes.push(json!({"key": "mcp.tool", "value": {"stringValue": tool}}));
    }
    if let Some(reason) = &record.event.reason {
        attributes.push(json!({"key": "mcp.reason", "value": {"stringValue": reason}}));
    }

    json!({
        "resourceSpans": [
            {
                "resource": {
                    "attributes": [
                        {"key": "service.name", "value": {"stringValue": service_name}},
                        {"key": "telemetry.sdk.name", "value": {"stringValue": "mcp-pulse"}},
                        {"key": "telemetry.sdk.version", "value": {"stringValue": env!("CARGO_PKG_VERSION")}}
                    ]
                },
                "scopeSpans": [
                    {
                        "scope": {
                            "name": "mcp-pulse",
                            "version": env!("CARGO_PKG_VERSION")
                        },
                        "spans": [
                            {
                                "traceId": record.trace_id,
                                "spanId": record.span_id,
                                "name": record.name,
                                "kind": 3,
                                "startTimeUnixNano": record.start_time_unix_nano.to_string(),
                                "endTimeUnixNano": record.end_time_unix_nano.to_string(),
                                "attributes": attributes,
                                "status": {
                                    "code": status_code,
                                    "message": record.event.reason.clone().unwrap_or_default()
                                }
                            }
                        ]
                    }
                ]
            }
        ]
    })
}

/// Asynchronous, fire-and-forget OTLP/HTTP JSON span exporter handle.
#[derive(Clone)]
pub struct OtlpExporter {
    tx: mpsc::Sender<SpanRecord>,
}

impl OtlpExporter {
    /// Spawn a background OTLP/HTTP JSON exporter task posting to `endpoint` (e.g. `http://127.0.0.1:4318/v1/traces`).
    pub fn spawn(endpoint: String, service_name: String) -> (Self, tokio::task::JoinHandle<()>) {
        let (tx, mut rx) = mpsc::channel::<SpanRecord>(512);
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());

        let handle = tokio::spawn(async move {
            while let Some(record) = rx.recv().await {
                let payload = build_otlp_payload(&service_name, &record);
                if let Err(err) = client.post(&endpoint).json(&payload).send().await {
                    warn!("OTLP span export to {endpoint} failed: {err}");
                }
            }
        });

        (Self { tx }, handle)
    }

    /// Queue an `AuditEvent` for non-blocking OTLP span export.
    pub fn record(&self, event: &AuditEvent) {
        let span = SpanRecord::from_event(event);
        if self.tx.try_send(span).is_err() {
            warn!("OTLP export queue full; dropping span");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_spec_compliant_otlp_json_payload() {
        let ev = AuditEvent {
            timestamp: AuditEvent::now_rfc3339(),
            request_id: Some("42".to_owned()),
            method: "tools/call".to_owned(),
            tool: Some("fs_read".to_owned()),
            status: EventStatus::Allowed,
            latency_us: 1_500,
            request_bytes: 128,
            response_bytes: 512,
            redaction_count: 0,
            redacted_rules: Vec::new(),
            reason: None,
        };
        let record = SpanRecord::from_event(&ev);
        assert_eq!(record.trace_id.len(), 32);
        assert_eq!(record.span_id.len(), 16);
        assert_eq!(record.name, "mcp.tools.call:fs_read");

        let payload = build_otlp_payload("mcp-pulse-test", &record);
        let span = &payload["resourceSpans"][0]["scopeSpans"][0]["spans"][0];
        assert_eq!(span["name"], "mcp.tools.call:fs_read");
        assert_eq!(span["kind"], 3);
        assert_eq!(span["status"]["code"], 1);
    }
}
