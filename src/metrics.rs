//! Structured JSONL audit logging, latency percentiles, and Prometheus metrics export.

use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::Path;

use chrono::{SecondsFormat, Utc};
use serde::{Deserialize, Serialize};

use crate::error::PulseError;

/// Execution outcome of an MCP request observed by the proxy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventStatus {
    Allowed,
    Blocked,
    Redacted,
    AuditViolation,
    Error,
}

/// Single JSONL audit record emitted per tracked JSON-RPC request.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEvent {
    /// UTC RFC-3339 timestamp.
    pub timestamp: String,
    /// JSON-RPC request identifier (stringified), if present.
    pub request_id: Option<String>,
    /// JSON-RPC method (e.g., `"tools/call"`).
    pub method: String,
    /// MCP tool name when `method == "tools/call"`.
    pub tool: Option<String>,
    /// Final disposition of the call.
    pub status: EventStatus,
    /// End-to-end latency in microseconds.
    pub latency_us: u64,
    /// Incoming request payload size in bytes.
    pub request_bytes: usize,
    /// Outgoing response payload size in bytes.
    pub response_bytes: usize,
    /// Number of secret matches redacted from the response.
    pub redaction_count: usize,
    /// Names of redaction rules triggered.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub redacted_rules: Vec<String>,
    /// Optional policy rule or error reason.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl AuditEvent {
    /// Helper to stamp the current UTC time in RFC-3339 format.
    pub fn now_rfc3339() -> String {
        Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true)
    }

    /// Format a single audit event as a concise human-readable line for `mcp-pulse tail`.
    pub fn format_compact_line(&self) -> String {
        let status_tag = match self.status {
            EventStatus::Allowed => "ALLOW  ",
            EventStatus::Blocked => "BLOCK  ",
            EventStatus::Redacted => "REDACT ",
            EventStatus::AuditViolation => "AUDIT  ",
            EventStatus::Error => "ERROR  ",
        };
        let target = self.tool.as_deref().unwrap_or(&self.method);
        let latency_ms = self.latency_us as f64 / 1000.0;
        let extra = match &self.reason {
            Some(r) => format!(" | {r}"),
            None => String::new(),
        };
        format!(
            "{} [{}] {:<20} {:>7.2}ms  in={}B out={}B{}",
            self.timestamp,
            status_tag,
            target,
            latency_ms,
            self.request_bytes,
            self.response_bytes,
            extra
        )
    }
}

/// Append-only JSONL audit writer.
pub struct AuditLogger {
    file: File,
}

impl AuditLogger {
    /// Open or create a JSONL audit log file in append mode.
    pub fn open(path: &Path) -> Result<Self, PulseError> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).map_err(|source| PulseError::IoPath {
                    path: parent.to_path_buf(),
                    source,
                })?;
            }
        }
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .map_err(|source| PulseError::IoPath {
                path: path.to_path_buf(),
                source,
            })?;
        Ok(Self { file })
    }

    /// Write one `AuditEvent` as a single JSON line and flush immediately.
    pub fn write_event(&mut self, event: &AuditEvent) -> Result<(), PulseError> {
        let line = serde_json::to_string(event)?;
        writeln!(self.file, "{line}")?;
        self.file.flush()?;
        Ok(())
    }
}

/// Per-tool aggregated metrics.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolStats {
    pub tool: String,
    pub calls: u64,
    pub blocked: u64,
    pub redacted: u64,
    pub errors: u64,
    pub p50_ms: f64,
    pub p95_ms: f64,
    pub max_ms: f64,
    pub total_bytes: u64,
}

/// Aggregated statistics across an entire JSONL audit log.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StatsSummary {
    pub total_events: u64,
    pub tool_calls: u64,
    pub allowed: u64,
    pub blocked: u64,
    pub redacted: u64,
    pub audit_violations: u64,
    pub errors: u64,
    pub total_redactions: u64,
    pub total_request_bytes: u64,
    pub total_response_bytes: u64,
    pub p50_ms: f64,
    pub p95_ms: f64,
    pub max_ms: f64,
    pub tools: Vec<ToolStats>,
}

impl StatsSummary {
    /// Load and aggregate statistics from a JSONL file on disk.
    pub fn from_file(path: &Path) -> Result<Self, PulseError> {
        let file = File::open(path).map_err(|source| PulseError::IoPath {
            path: path.to_path_buf(),
            source,
        })?;
        Self::from_reader(BufReader::new(file))
    }

    /// Aggregate statistics from any buffered reader yielding JSONL `AuditEvent` records.
    pub fn from_reader<R: BufRead>(reader: R) -> Result<Self, PulseError> {
        let mut events = Vec::new();
        for line in reader.lines() {
            let line = line?;
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let ev: AuditEvent = serde_json::from_str(trimmed)?;
            events.push(ev);
        }
        Ok(Self::from_events(&events))
    }

    /// Compute summary metrics from an in-memory slice of `AuditEvent`s.
    pub fn from_events(events: &[AuditEvent]) -> Self {
        let mut total_events = 0u64;
        let mut tool_calls = 0u64;
        let mut allowed = 0u64;
        let mut blocked = 0u64;
        let mut redacted = 0u64;
        let mut audit_violations = 0u64;
        let mut errors = 0u64;
        let mut total_redactions = 0u64;
        let mut total_request_bytes = 0u64;
        let mut total_response_bytes = 0u64;
        let mut all_latencies: Vec<u64> = Vec::with_capacity(events.len());

        struct ToolAccum {
            calls: u64,
            blocked: u64,
            redacted: u64,
            errors: u64,
            latencies: Vec<u64>,
            total_bytes: u64,
        }
        let mut by_tool: BTreeMap<String, ToolAccum> = BTreeMap::new();

        for ev in events {
            total_events += 1;
            total_request_bytes += ev.request_bytes as u64;
            total_response_bytes += ev.response_bytes as u64;
            total_redactions += ev.redaction_count as u64;
            all_latencies.push(ev.latency_us);

            match ev.status {
                EventStatus::Allowed => allowed += 1,
                EventStatus::Blocked => blocked += 1,
                EventStatus::Redacted => redacted += 1,
                EventStatus::AuditViolation => audit_violations += 1,
                EventStatus::Error => errors += 1,
            }

            if let Some(tool_name) = &ev.tool {
                tool_calls += 1;
                let entry = by_tool
                    .entry(tool_name.clone())
                    .or_insert_with(|| ToolAccum {
                        calls: 0,
                        blocked: 0,
                        redacted: 0,
                        errors: 0,
                        latencies: Vec::new(),
                        total_bytes: 0,
                    });
                entry.calls += 1;
                if ev.status == EventStatus::Blocked {
                    entry.blocked += 1;
                }
                if ev.status == EventStatus::Redacted || ev.redaction_count > 0 {
                    entry.redacted += 1;
                }
                if ev.status == EventStatus::Error {
                    entry.errors += 1;
                }
                entry.latencies.push(ev.latency_us);
                entry.total_bytes += (ev.request_bytes + ev.response_bytes) as u64;
            }
        }

        let (p50_ms, p95_ms, max_ms) = latency_percentiles_ms(&mut all_latencies);

        let mut tools: Vec<ToolStats> = by_tool
            .into_iter()
            .map(|(tool, mut acc)| {
                let (tp50, tp95, tmax) = latency_percentiles_ms(&mut acc.latencies);
                ToolStats {
                    tool,
                    calls: acc.calls,
                    blocked: acc.blocked,
                    redacted: acc.redacted,
                    errors: acc.errors,
                    p50_ms: tp50,
                    p95_ms: tp95,
                    max_ms: tmax,
                    total_bytes: acc.total_bytes,
                }
            })
            .collect();

        tools.sort_by(|a, b| b.calls.cmp(&a.calls).then_with(|| a.tool.cmp(&b.tool)));

        Self {
            total_events,
            tool_calls,
            allowed,
            blocked,
            redacted,
            audit_violations,
            errors,
            total_redactions,
            total_request_bytes,
            total_response_bytes,
            p50_ms,
            p95_ms,
            max_ms,
            tools,
        }
    }

    /// Format a readable terminal summary table for `mcp-pulse stats`.
    pub fn format_table(&self) -> String {
        let mut out = String::new();
        out.push_str("mcp-pulse Audit Summary\n");
        out.push_str("========================================================================\n");
        out.push_str(&format!(
            "Total events: {:<8} | Tool calls: {:<8} | Allowed: {}\n",
            self.total_events, self.tool_calls, self.allowed
        ));
        out.push_str(&format!(
            "Blocked:      {:<8} | Redacted:   {:<8} | Errors:  {}\n",
            self.blocked, self.redacted, self.errors
        ));
        if self.audit_violations > 0 {
            out.push_str(&format!("Audit flags:  {}\n", self.audit_violations));
        }
        out.push_str(&format!(
            "Secrets masked: {:<6} | Traffic:    {} B in / {} B out\n",
            self.total_redactions, self.total_request_bytes, self.total_response_bytes
        ));
        out.push_str(&format!(
            "Latency (ms): p50={:.2}  p95={:.2}  max={:.2}\n",
            self.p50_ms, self.p95_ms, self.max_ms
        ));

        if !self.tools.is_empty() {
            out.push_str(
                "\nTool Breakdown\n------------------------------------------------------------------------\n",
            );
            out.push_str(&format!(
                "{:<24} {:>6} {:>7} {:>8} {:>8} {:>8} {:>8}\n",
                "TOOL", "CALLS", "BLOCKED", "REDACTED", "P50(ms)", "P95(ms)", "MAX(ms)"
            ));
            out.push_str(
                "------------------------------------------------------------------------\n",
            );
            for t in &self.tools {
                let name = if t.tool.len() > 24 {
                    format!("{}...", &t.tool[..21])
                } else {
                    t.tool.clone()
                };
                out.push_str(&format!(
                    "{:<24} {:>6} {:>7} {:>8} {:>8.2} {:>8.2} {:>8.2}\n",
                    name, t.calls, t.blocked, t.redacted, t.p50_ms, t.p95_ms, t.max_ms
                ));
            }
        }

        out
    }

    /// Render summary metrics in Prometheus text exposition format.
    pub fn to_prometheus(&self) -> String {
        let mut out = String::new();
        out.push_str("# HELP mcp_pulse_events_total Total MCP JSON-RPC events observed.\n");
        out.push_str("# TYPE mcp_pulse_events_total counter\n");
        out.push_str(&format!(
            "mcp_pulse_events_total{{status=\"allowed\"}} {}\n",
            self.allowed
        ));
        out.push_str(&format!(
            "mcp_pulse_events_total{{status=\"blocked\"}} {}\n",
            self.blocked
        ));
        out.push_str(&format!(
            "mcp_pulse_events_total{{status=\"redacted\"}} {}\n",
            self.redacted
        ));
        out.push_str(&format!(
            "mcp_pulse_events_total{{status=\"audit_violation\"}} {}\n",
            self.audit_violations
        ));
        out.push_str(&format!(
            "mcp_pulse_events_total{{status=\"error\"}} {}\n",
            self.errors
        ));
        out.push_str("# HELP mcp_pulse_secrets_redacted_total Total secret matches redacted.\n");
        out.push_str("# TYPE mcp_pulse_secrets_redacted_total counter\n");
        out.push_str(&format!(
            "mcp_pulse_secrets_redacted_total {}\n",
            self.total_redactions
        ));
        out.push_str("# HELP mcp_pulse_bytes_total Total JSON-RPC bytes transferred.\n");
        out.push_str("# TYPE mcp_pulse_bytes_total counter\n");
        out.push_str(&format!(
            "mcp_pulse_bytes_total{{direction=\"request\"}} {}\n",
            self.total_request_bytes
        ));
        out.push_str(&format!(
            "mcp_pulse_bytes_total{{direction=\"response\"}} {}\n",
            self.total_response_bytes
        ));
        out.push_str("# HELP mcp_pulse_latency_ms Latency summary in milliseconds.\n");
        out.push_str("# TYPE mcp_pulse_latency_ms gauge\n");
        out.push_str(&format!(
            "mcp_pulse_latency_ms{{quantile=\"0.5\"}} {:.3}\n",
            self.p50_ms
        ));
        out.push_str(&format!(
            "mcp_pulse_latency_ms{{quantile=\"0.95\"}} {:.3}\n",
            self.p95_ms
        ));
        out.push_str(&format!(
            "mcp_pulse_latency_ms{{quantile=\"1.0\"}} {:.3}\n",
            self.max_ms
        ));
        for t in &self.tools {
            let escaped = t.tool.replace('\\', "\\\\").replace('"', "\\\"");
            out.push_str(&format!(
                "mcp_pulse_tool_calls_total{{tool=\"{escaped}\"}} {}\n",
                t.calls
            ));
        }
        out
    }
}

fn latency_percentiles_ms(samples_us: &mut [u64]) -> (f64, f64, f64) {
    if samples_us.is_empty() {
        return (0.0, 0.0, 0.0);
    }
    samples_us.sort_unstable();
    let p50 = percentile(samples_us, 0.50) as f64 / 1000.0;
    let p95 = percentile(samples_us, 0.95) as f64 / 1000.0;
    let max = *samples_us.last().unwrap_or(&0) as f64 / 1000.0;
    (p50, p95, max)
}

fn percentile(sorted: &[u64], pct: f64) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let idx = ((sorted.len() as f64 - 1.0) * pct).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_event(
        tool: &str,
        status: EventStatus,
        latency_us: u64,
        redactions: usize,
    ) -> AuditEvent {
        AuditEvent {
            timestamp: AuditEvent::now_rfc3339(),
            request_id: Some("1".to_owned()),
            method: "tools/call".to_owned(),
            tool: Some(tool.to_owned()),
            status,
            latency_us,
            request_bytes: 120,
            response_bytes: 240,
            redaction_count: redactions,
            redacted_rules: Vec::new(),
            reason: None,
        }
    }

    #[test]
    fn computes_percentiles_and_tool_breakdown() {
        let events = vec![
            sample_event("fs_read", EventStatus::Allowed, 1_000, 0),
            sample_event("fs_read", EventStatus::Redacted, 2_000, 2),
            sample_event("fs_read", EventStatus::Allowed, 10_000, 0),
            sample_event("shell_exec", EventStatus::Blocked, 50, 0),
        ];

        let summary = StatsSummary::from_events(&events);
        assert_eq!(summary.total_events, 4);
        assert_eq!(summary.tool_calls, 4);
        assert_eq!(summary.allowed, 2);
        assert_eq!(summary.redacted, 1);
        assert_eq!(summary.blocked, 1);
        assert_eq!(summary.total_redactions, 2);
        assert!((summary.max_ms - 10.0).abs() < 0.01);
        assert_eq!(summary.tools.len(), 2);
        assert_eq!(summary.tools[0].tool, "fs_read");
        assert_eq!(summary.tools[0].calls, 3);
        assert_eq!(summary.tools[1].tool, "shell_exec");
        assert_eq!(summary.tools[1].blocked, 1);

        let table = summary.format_table();
        assert!(table.contains("fs_read"));
        assert!(table.contains("shell_exec"));

        let prom = summary.to_prometheus();
        assert!(prom.contains("mcp_pulse_events_total{status=\"blocked\"} 1"));
        assert!(prom.contains("mcp_pulse_secrets_redacted_total 2"));
    }
}
