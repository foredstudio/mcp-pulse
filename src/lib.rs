//! `mcp-pulse` — Lightweight, high-performance security and observability proxy
//! for Model Context Protocol (MCP) `stdio` servers.
//!
//! # Modules
//! - [`protocol`] — JSON-RPC 2.0 message inspection and error response construction.
//! - [`policy`] — Declarative TOML policy guard (`allow_tools`, `deny_tools`, `read_only`,
//!   argument regex blocking, payload caps, and rolling-window rate limiting).
//! - [`redact`] — Automatic secret detection and redaction for MCP responses.
//! - [`metrics`] — Structured JSONL audit logging, latency percentiles, and Prometheus export.
//! - [`proxy`] — Transparent bidirectional `stdio` proxy runner.

pub mod error;
pub mod metrics;
pub mod policy;
pub mod protocol;
pub mod proxy;
pub mod redact;
