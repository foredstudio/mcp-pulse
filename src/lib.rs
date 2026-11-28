//! `mcp-pulse` — Lightweight, high-performance security and observability proxy
//! for Model Context Protocol (MCP) `stdio` and Streamable HTTP/SSE servers.
//!
//! # Modules
//! - [`protocol`] — JSON-RPC 2.0 message inspection, `tools/list` filtering, and error construction.
//! - [`policy`] — Declarative TOML policy guard (`allow_tools`, `deny_tools`, `read_only`,
//!   `hide_denied_tools`, `require_approval_tools`, argument regexes, payload caps, rate limits).
//! - [`approval`] — Interactive `/dev/tty` and external hook approval workflow for high-risk tools.
//! - [`redact`] — Bidirectional secret detection and redaction (12 built-in + custom regexes).
//! - [`metrics`] — Structured JSONL audit logging, latency percentiles, and Prometheus export.
//! - [`otlp`] — Non-blocking OpenTelemetry OTLP/HTTP JSON span exporter.
//! - [`proxy`] — Transparent bidirectional `stdio` proxy runner.
//! - [`http_proxy`] — Streamable HTTP / SSE MCP reverse proxy with `/healthz` and `/metrics`.
//! - [`tui`] — Live terminal TUI dashboard (`mcp-pulse top`).

pub mod approval;
pub mod error;
pub mod http_proxy;
pub mod metrics;
pub mod otlp;
pub mod policy;
pub mod protocol;
pub mod proxy;
pub mod redact;
pub mod tui;
