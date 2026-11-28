# Changelog

All notable changes to `mcp-pulse` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.0] - 2026-11-29

### Added
- **`tools/list` Policy Filtering (`hide_denied_tools = true`):** Automatically removes tools blocked by `deny_tools`, `read_only`, or `allow_tools` from `tools/list` responses in `enforce` mode, saving LLM context tokens and preventing futile tool calls.
- **Bidirectional Secret Redaction (`redact_requests = true`):** Optional request-side secret scanning to redact sensitive tokens from outgoing `tools/call` arguments before they reach third-party MCP servers.
- **Expanded Secret Detectors (12 built-in rules):** Added built-in detection and redaction for Slack tokens (`xox[baprs]-...`), Stripe API keys (`sk_live_...` / `rk_live_...`), Google API keys (`AIza...`), and database connection strings with embedded passwords (`postgres://`, `mysql://`, `mongodb://`, `redis://`).
- **`mcp-pulse tail <audit.jsonl>`:** Compact, filterable audit event viewer (`--status`, `--limit`, `--follow`) for live debugging of Claude Code and Claude Desktop MCP sessions.
- **`mcp-pulse snippet`:** Generates ready-to-paste `claude_desktop_config.json` / `.mcp.json` configuration blocks for wrapping any MCP server.
- **Multi-Platform Release Matrix:** Added prebuilt release binaries for macOS `x86_64-apple-darwin` and Windows `x86_64-pc-windows-msvc` alongside Linux `x86_64`, Linux `aarch64`, and macOS `aarch64`.

### Security & CI
- Pinned all GitHub Actions workflows to immutable 40-character commit SHAs for OpenSSF Scorecard supply-chain hardening.
- Added `.github/dependabot.yml` for automated weekly Cargo and GitHub Actions security updates.
- Added `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps` verification to CI.

## [0.1.0] - 2026-11-29

### Added
- Transparent bidirectional `stdio` JSON-RPC 2.0 MCP proxy (`mcp-pulse wrap`).
- Declarative TOML policy engine with `enforce` and `audit` modes, wildcard `allow_tools` / `deny_tools`, `read_only` mode, argument regex blocking (`deny_arg_patterns`), payload size caps (`max_payload_bytes`), and rolling 60-second rate limiting (`rate_limit_per_minute`).
- Automatic response secret detection and redaction engine covering AWS keys, Anthropic/OpenAI API keys, GitHub tokens, JWTs, PEM private keys, Bearer tokens, and custom TOML regex rules.
- Structured JSONL audit logging with per-call latency (microseconds), byte counts, and policy/redaction metadata.
- `mcp-pulse stats` command supporting terminal summary tables (p50/p95/max latency, per-tool breakdown), JSON, and Prometheus text exposition output.
- `mcp-pulse init` and `mcp-pulse check` commands for generating and validating `policy.toml` files.
- Unit test suite and end-to-end `stdio` integration test suite.
