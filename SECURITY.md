# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 0.1.x   | Yes       |

## Reporting a Vulnerability

Because `mcp-pulse` acts as a security boundary in front of MCP servers, we take security issues seriously—especially policy bypasses, secret-redaction evasions, or JSON-RPC framing bugs.

**Please do not report security vulnerabilities through public GitHub issues.**

Instead, please use GitHub's private **Security Advisories** feature on this repository (`Security` -> `Advisories` -> `Report a vulnerability`).

Include:
- A clear description of the vulnerability and its impact.
- Minimal reproduction steps (e.g., `policy.toml` snippet and JSON-RPC payload).
- Affected version and platform.

We aim to acknowledge reports within 48 hours and provide a coordinated remediation timeline.
