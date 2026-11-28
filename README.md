# mcp-pulse

[![CI](https://github.com/foredstudio/mcp-pulse/actions/workflows/ci.yml/badge.svg)](https://github.com/foredstudio/mcp-pulse/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/foredstudio/mcp-pulse/badge)](https://scorecard.dev/viewer/?uri=github.com/foredstudio/mcp-pulse)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/rust-1.80%2B-orange.svg)](Cargo.toml)

**A lightweight, sub-millisecond Rust security and observability proxy for Model Context Protocol (MCP) `stdio` and Streamable HTTP/SSE servers.**

Wrap any existing MCP server without changing a single line of its code to add declarative TOML access policies, interactive approval hooks, automatic secret redaction, OpenTelemetry (OTLP) tracing, a live `ratatui` TUI dashboard, and Prometheus metrics.

---

## Why This Exists

Developers increasingly connect dozens of third-party `stdio` MCP servers to **Claude Desktop**, **Claude Code**, and autonomous IDE agents. Out of the box, MCP `stdio` servers lack a shared defense-in-depth and telemetry layer:

1. **Secret exfiltration into LLM context:** A single file-read or shell-output tool call can accidentally return AWS keys, Anthropic/OpenAI API keys, GitHub tokens, JWTs, or PEM private keys directly into model context and logs.
2. **No declarative guardrails:** Most MCP servers expose broad toolsets with no built-in way to enforce read-only mode, wildcard allow/deny lists, argument-level regex blocks (e.g., blocking `.env`, `/etc/shadow`, or `rm -rf`), payload caps, or per-minute rate limits.
3. **Zero observability:** When an agent stalls or burns tokens, there is no standard visibility into per-tool call latency (p50/p95/max), payload byte volume, error rates, or policy violations.

`mcp-pulse` solves this as a transparent JSON-RPC 2.0 `stdio` wrapper written in Rust (~3 MB static-friendly binary, ~90 µs median overhead).

---

## Architecture

```mermaid
flowchart LR
    C[MCP Client<br/>Claude Code / Claude Desktop / IDE] -->|JSON-RPC 2.0 stdin| P

    subgraph P[mcp-pulse Proxy]
        direction TB
        G[Policy Guard<br/>allow/deny globs · read_only<br/>arg regex · rate & payload limits]
        R[Secret Redactor<br/>AWS · Anthropic · OpenAI · GitHub<br/>JWT · PEM · Bearer · Custom regex]
        M[Metrics & Audit<br/>JSONL audit log · p50/p95/max<br/>Prometheus textfile export]
    end

    P -->|Allowed requests| S[Target MCP Server<br/>unchanged stdio child process]
    S -->|JSON-RPC 2.0 stdout| R
    R -->|Redacted responses| C
    G -.->|Blocked: JSON-RPC -32001 error| C
    G --> M
    R --> M
```

---

## Features

- **Transparent `stdio` & Streamable HTTP / SSE Proxies:**
  - `mcp-pulse wrap` — spawns any `stdio` MCP server as a child process, streaming JSON-RPC 2.0 bidirectionally with `stderr` untouched.
  - `mcp-pulse http` — runs a Streamable HTTP / SSE MCP reverse proxy (`POST`/`GET`/`DELETE`, `Mcp-Session-Id` preservation, real-time SSE `data:` secret redaction) with built-in `/healthz` and live `/metrics` Prometheus scrape endpoints.
- **Declarative TOML Policy Guard & Approval Hooks:**
  - `mode = "enforce"` (blocks with valid JSON-RPC error `-32001` without dropping the session) or `mode = "audit"` (logs violations non-destructively).
  - Wildcard `allow_tools` / `deny_tools` (`fs_*`, `git_*`), `read_only = true` safety mode, and automatic **`tools/list` filtering** (`hide_denied_tools = true`) so LLMs never waste context tokens on forbidden tools.
  - **Interactive & Hook-Based Approvals (`require_approval_tools`):** Gate high-risk tools (e.g., `git_push`, `db_migrate`, `deploy_*`) via an external `approval_hook` script (receives `MCP_PULSE_TOOL`, `MCP_PULSE_ARGS`, and JSON on stdin) or an interactive `/dev/tty` prompt with fail-closed timeout (`-32004` on denial).
  - Regex argument inspection (`deny_arg_patterns`), rolling 60-second `rate_limit_per_minute`, and `max_payload_bytes` caps.
- **Bidirectional Secret Redaction (12 Built-In Detectors):** Scans MCP server responses (and optionally outgoing tool arguments via `redact_requests = true`) replacing matches with `[REDACTED:<TYPE>]` — covering AWS keys, Anthropic/OpenAI keys, GitHub tokens, Slack tokens, Stripe keys, Google API keys, database URLs with passwords, JWTs, PEM private keys, Bearer tokens, and custom regexes.
- **OpenTelemetry (OTLP) Tracing & Live TUI:**
  - **OTLP/HTTP JSON Span Export (`--otlp-endpoint` / `metrics.otlp_endpoint`):** Non-blocking background export of semantic MCP spans (`mcp.method`, `mcp.tool`, `mcp.status`, bytes, redaction counts) to Jaeger, Grafana Tempo, Honeycomb, or any OpenTelemetry Collector.
  - **`mcp-pulse top <audit.jsonl>`:** Real-time `ratatui` terminal dashboard showing KPI counters, per-tool latency table, and color-coded scrollable audit stream (`j`/`k` scroll, `f` filter, `q` quit).
  - **`mcp-pulse stats` / `tail` / `init` / `check` / `snippet`:** Full CLI ergonomics for policy generation, validation, live log tailing, and `claude_desktop_config.json` / `.mcp.json` snippet generation.

---

## Quick Start

### Install

Build from source (Rust 1.75+):

```bash
git clone https://github.com/foredstudio/mcp-pulse.git
cd mcp-pulse
cargo install --path .
```

Or download a prebuilt binary from [GitHub Releases](https://github.com/foredstudio/mcp-pulse/releases).

### 1. Generate and Validate a Policy

```bash
mcp-pulse init --output policy.toml
mcp-pulse check policy.toml
```

### 2. Wrap a `stdio` MCP Server or Proxy Streamable HTTP / SSE

```bash
# Wrap any stdio MCP server with OTLP tracing enabled
mcp-pulse wrap --config policy.toml --audit-log audit.jsonl \
  --otlp-endpoint http://127.0.0.1:4318/v1/traces -- \
  npx -y @modelcontextprotocol/server-filesystem /path/to/workspace

# Or run as a Streamable HTTP / SSE reverse proxy (exposes /healthz and /metrics)
mcp-pulse http --listen 127.0.0.1:8787 --upstream http://127.0.0.1:3000/mcp \
  --config policy.toml --audit-log audit.jsonl

# Launch the live terminal dashboard in another pane
mcp-pulse top audit.jsonl
```

### 3. Integrate with Claude Desktop / Claude Code

Update your `claude_desktop_config.json` (or `.mcp.json` for Claude Code) by prefixing the server command with `mcp-pulse wrap`:

```json
{
  "mcpServers": {
    "filesystem": {
      "command": "mcp-pulse",
      "args": [
        "wrap",
        "--config",
        "/path/to/policy.toml",
        "--audit-log",
        "/path/to/mcp-audit.jsonl",
        "--",
        "npx",
        "-y",
        "@modelcontextprotocol/server-filesystem",
        "/path/to/workspace"
      ]
    }
  }
}
```

### Example `policy.toml`

```toml
[policy]
mode = "enforce"
allow_tools = ["fs_*", "git_*"]
deny_tools = ["fs_delete", "shell_*"]
read_only = false
max_payload_bytes = 1048576
rate_limit_per_minute = 120

[[policy.deny_arg_patterns]]
name = "sensitive_env_file"
pattern = '(?i)(^|[/\\"\s])\.env(\.|$|["\s])'

[[policy.deny_arg_patterns]]
name = "destructive_rm_rf"
pattern = '\brm\s+(-[a-zA-Z]*r[a-zA-Z]*f|-[a-zA-Z]*f[a-zA-Z]*r|--recursive\s+--force)\b'

[redaction]
enabled = true
builtins = true

[metrics]
audit_log = "mcp-pulse-audit.jsonl"
```

See [`examples/strict-readonly.toml`](examples/strict-readonly.toml) and [`examples/claude-code-dev.toml`](examples/claude-code-dev.toml) for ready-to-use profiles.

---

## Observability Output

Run `mcp-pulse stats audit.jsonl` (or `--format prometheus` / `--format json`):

```text
mcp-pulse Audit Summary
========================================================================
Total events: 7        | Tool calls: 5        | Allowed: 3
Blocked:      2        | Redacted:   1        | Errors:  1
Secrets masked: 4      | Traffic:    612 B in / 948 B out
Latency (ms): p50=0.42  p95=1.18  max=1.34

Tool Breakdown
------------------------------------------------------------------------
TOOL                      CALLS BLOCKED REDACTED  P50(ms)  P95(ms)  MAX(ms)
------------------------------------------------------------------------
fs_read                       2       1        0     0.38     0.72     0.72
fs_delete                     1       1        0     0.00     0.00     0.00
fs_list                       1       0        0     0.45     0.45     0.45
leak_secrets                  1       0        1     1.18     1.18     1.18
```

---

## Performance Overhead

Measured across 500 sequential JSON-RPC 2.0 `tools/call` round-trips over `stdio` on ARM64 Linux (`aarch64`, release build with policy evaluation + 8 built-in secret regex detectors + synchronous JSONL audit flush enabled):

| Mode | p50 Latency | Mean Latency | Binary Size (stripped) |
| :--- | ---: | ---: | ---: |
| Direct `stdio` server | 22.8 µs | 37.0 µs | — |
| Wrapped with `mcp-pulse` | 112.9 µs | 176.6 µs | 3.1 MB |
| **Net Proxy Overhead** | **~90.1 µs (0.09 ms)** | **~139.6 µs (0.14 ms)** | — |

---

## Roadmap

- [x] Streamable HTTP / SSE MCP transport proxy support (`v0.3.0`)
- [x] OpenTelemetry (OTLP) span export for distributed agent tracing (`v0.3.0`)
- [x] Live terminal TUI dashboard (`mcp-pulse top`) (`v0.3.0`)
- [x] Interactive approval hooks for high-risk tool invocations (`v0.3.0`)
- [ ] Publish crate to `crates.io`
- [ ] Policy hot-reloading on `SIGHUP` / file change

---

## Contributing & Security

- Please read [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request.
- To report a security vulnerability, see [SECURITY.md](SECURITY.md).
- Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT License](LICENSE-MIT) at your option.
