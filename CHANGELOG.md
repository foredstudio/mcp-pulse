# Changelog

All notable changes to `mcp-pulse` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-11-29

### Added
- Transparent bidirectional `stdio` JSON-RPC 2.0 MCP proxy (`mcp-pulse wrap`).
- Declarative TOML policy engine with `enforce` and `audit` modes, wildcard `allow_tools` / `deny_tools`, `read_only` mode, argument regex blocking (`deny_arg_patterns`), payload size caps (`max_payload_bytes`), and rolling 60-second rate limiting (`rate_limit_per_minute`).
- Automatic response secret detection and redaction engine covering AWS keys, Anthropic/OpenAI API keys, GitHub tokens, JWTs, PEM private keys, Bearer tokens, and custom TOML regex rules.
- Structured JSONL audit logging with per-call latency (microseconds), byte counts, and policy/redaction metadata.
- `mcp-pulse stats` command supporting terminal summary tables (p50/p95/max latency, per-tool breakdown), JSON, and Prometheus text exposition output.
- `mcp-pulse init` and `mcp-pulse check` commands for generating and validating `policy.toml` files.
- Unit test suite and end-to-end `stdio` integration test suite.
