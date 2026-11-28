//! Declarative TOML policy engine for MCP tool access control and rate limiting.

use std::collections::{HashSet, VecDeque};
use std::path::Path;
use std::time::{Duration, Instant};

use regex::Regex;
use serde::{Deserialize, Serialize};

use crate::error::PulseError;
use crate::protocol::{ERR_PAYLOAD_TOO_LARGE, ERR_POLICY_DENIED, ERR_RATE_LIMITED};

/// Built-in mutating tool patterns blocked when `read_only = true`.
const READ_ONLY_DENY_PATTERNS: &[&str] = &[
    "*write*",
    "*delete*",
    "*remove*",
    "*rm_*",
    "*exec*",
    "*shell*",
    "*run_command*",
    "*create*",
    "*update*",
    "*patch*",
    "*modify*",
    "*drop*",
    "*kill*",
    "*deploy*",
    "*push*",
];

/// Enforcement mode for policy violations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    /// Block violating calls and return a JSON-RPC 2.0 error response.
    #[default]
    Enforce,
    /// Log policy violations to the audit log but allow calls through.
    Audit,
}

/// Top-level `policy.toml` configuration.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyConfig {
    /// Access control, argument inspection, payload limits, and rate limits.
    #[serde(default)]
    pub policy: PolicySection,
    /// Secret scanning and redaction settings.
    #[serde(default)]
    pub redaction: RedactionSection,
    /// Audit logging and metrics export settings.
    #[serde(default)]
    pub metrics: MetricsSection,
}

/// Policy rules section in `policy.toml`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicySection {
    /// `"enforce"` (default) or `"audit"`.
    #[serde(default)]
    pub mode: Mode,
    /// Optional allow-list of tool glob patterns (e.g. `fs_*`). Empty means all tools allowed unless denied.
    #[serde(default)]
    pub allow_tools: Vec<String>,
    /// Deny-list of tool glob patterns. Takes precedence over `allow_tools`.
    #[serde(default)]
    pub deny_tools: Vec<String>,
    /// Convenience flag that denies common write/exec/mutating tool patterns.
    #[serde(default)]
    pub read_only: bool,
    /// Hide denied/unallowed tools from `tools/list` responses so clients never see forbidden tools.
    #[serde(default = "default_true")]
    pub hide_denied_tools: bool,
    /// Maximum allowed JSON-RPC message size in bytes.
    #[serde(default)]
    pub max_payload_bytes: Option<usize>,
    /// Maximum number of `tools/call` invocations per rolling 60-second window.
    #[serde(default)]
    pub rate_limit_per_minute: Option<u32>,
    /// Regex rules matched against serialized `tools/call` arguments.
    #[serde(default)]
    pub deny_arg_patterns: Vec<ArgPatternRule>,
    /// Tool glob patterns requiring interactive or hook-based approval before execution.
    #[serde(default)]
    pub require_approval_tools: Vec<String>,
    /// Optional external shell command/script invoked to approve high-risk tool calls.
    #[serde(default)]
    pub approval_hook: Option<String>,
    /// Timeout in seconds for interactive/hook approval (defaults to 30s, fail-closed).
    #[serde(default)]
    pub approval_timeout_secs: Option<u64>,
}

/// Regex rule that blocks a tool call when its arguments match `pattern`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArgPatternRule {
    /// Human-readable rule identifier reported in errors and audit logs.
    pub name: String,
    /// Regular expression tested against serialized tool arguments.
    pub pattern: String,
    /// Optional list of tool glob patterns this rule applies to (empty = all tools).
    #[serde(default)]
    pub tools: Vec<String>,
}

/// Secret redaction settings in `policy.toml`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RedactionSection {
    /// Enable secret redaction (default `true`).
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Enable built-in secret detectors (AWS, Anthropic, OpenAI, GitHub, Slack, Stripe, Google, DB URLs, JWT, PEM, Bearer).
    #[serde(default = "default_true")]
    pub builtins: bool,
    /// Also redact secrets in outgoing `tools/call` arguments before forwarding to the MCP server (default `false`).
    #[serde(default)]
    pub redact_requests: bool,
    /// Additional user-defined secret regex rules.
    #[serde(default)]
    pub custom_patterns: Vec<CustomRedactionRule>,
}

impl Default for RedactionSection {
    fn default() -> Self {
        Self {
            enabled: true,
            builtins: true,
            redact_requests: false,
            custom_patterns: Vec::new(),
        }
    }
}

/// User-defined regex rule for secret redaction.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CustomRedactionRule {
    /// Label inserted into `[REDACTED:<NAME>]`.
    pub name: String,
    /// Regular expression matching sensitive values.
    pub pattern: String,
}

/// Audit log and metrics settings in `policy.toml`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MetricsSection {
    /// Path to write structured JSONL audit events.
    #[serde(default)]
    pub audit_log: Option<String>,
    /// Optional path to write Prometheus textfile metrics on shutdown.
    #[serde(default)]
    pub prometheus_file: Option<String>,
    /// Optional OpenTelemetry OTLP/HTTP JSON traces endpoint (e.g. `http://127.0.0.1:4318/v1/traces`).
    #[serde(default)]
    pub otlp_endpoint: Option<String>,
    /// Service name reported in OTLP resource attributes (defaults to `"mcp-pulse"`).
    #[serde(default)]
    pub otlp_service_name: Option<String>,
}

fn default_true() -> bool {
    true
}

/// Outcome of evaluating a single `tools/call` against the policy engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyDecision {
    /// Request is permitted to proceed to the MCP server.
    Allow,
    /// Request is blocked in `enforce` mode.
    Block {
        code: i64,
        reason: String,
        rule: String,
    },
    /// Request violated a policy rule in `audit` mode (allowed through, logged as violation).
    AuditViolation { reason: String, rule: String },
}

/// Validation findings produced by `mcp-pulse check`.
#[derive(Debug, Clone, Default)]
pub struct ValidationReport {
    /// Fatal configuration errors that prevent running the proxy.
    pub errors: Vec<String>,
    /// Non-fatal warnings (e.g., overlapping allow/deny rules).
    pub warnings: Vec<String>,
}

impl ValidationReport {
    /// Returns `true` when there are no fatal validation errors.
    pub fn is_valid(&self) -> bool {
        self.errors.is_empty()
    }
}

impl PolicyConfig {
    /// Load and parse a `policy.toml` file from disk.
    pub fn from_file(path: &Path) -> Result<Self, PulseError> {
        let raw = std::fs::read_to_string(path).map_err(|source| PulseError::IoPath {
            path: path.to_path_buf(),
            source,
        })?;
        Self::from_toml_str(&raw)
    }

    /// Parse a `PolicyConfig` from a TOML string.
    pub fn from_toml_str(raw: &str) -> Result<Self, PulseError> {
        Ok(toml::from_str(raw)?)
    }

    /// Validate syntax, regex compilation, numeric bounds, and rule conflicts.
    pub fn validate(&self) -> ValidationReport {
        let mut report = ValidationReport::default();

        if let Some(0) = self.policy.max_payload_bytes {
            report
                .errors
                .push("policy.max_payload_bytes must be greater than 0".to_owned());
        }
        if let Some(0) = self.policy.rate_limit_per_minute {
            report
                .errors
                .push("policy.rate_limit_per_minute must be greater than 0".to_owned());
        }

        // Check duplicate or empty patterns in allow/deny lists
        let allow_set: HashSet<&str> = self.policy.allow_tools.iter().map(String::as_str).collect();
        for deny in &self.policy.deny_tools {
            if deny.trim().is_empty() {
                report
                    .errors
                    .push("policy.deny_tools contains an empty pattern".to_owned());
            }
            if allow_set.contains(deny.as_str()) {
                report.warnings.push(format!(
                    "tool pattern `{deny}` appears in both allow_tools and deny_tools (deny_tools takes precedence)"
                ));
            }
        }
        for allow in &self.policy.allow_tools {
            if allow.trim().is_empty() {
                report
                    .errors
                    .push("policy.allow_tools contains an empty pattern".to_owned());
            }
            if self.policy.read_only
                && READ_ONLY_DENY_PATTERNS
                    .iter()
                    .any(|p| wildcard_match(p, allow))
            {
                report.warnings.push(format!(
                    "allow_tools entry `{allow}` conflicts with policy.read_only = true (read_only deny takes precedence)"
                ));
            }
        }

        // Compile all argument regex patterns
        for rule in &self.policy.deny_arg_patterns {
            if rule.name.trim().is_empty() {
                report
                    .errors
                    .push("policy.deny_arg_patterns rule has an empty name".to_owned());
            }
            if let Err(err) = Regex::new(&rule.pattern) {
                report.errors.push(format!(
                    "invalid regex in deny_arg_patterns `{}`: {err}",
                    rule.name
                ));
            }
        }

        // Compile all custom redaction regex patterns
        for rule in &self.redaction.custom_patterns {
            if rule.name.trim().is_empty() {
                report
                    .errors
                    .push("redaction.custom_patterns rule has an empty name".to_owned());
            }
            if let Err(err) = Regex::new(&rule.pattern) {
                report.errors.push(format!(
                    "invalid regex in redaction.custom_patterns `{}`: {err}",
                    rule.name
                ));
            }
        }

        report
    }

    /// Generate a well-documented starter `policy.toml` template for `mcp-pulse init`.
    pub fn default_template() -> &'static str {
        r#"# mcp-pulse policy configuration
# Validate with: mcp-pulse check policy.toml

[policy]
# "enforce" blocks violating calls with a JSON-RPC error; "audit" logs violations without blocking.
mode = "enforce"

# Optional allow-list of tool names (supports '*' and '?' wildcards).
# Leave empty to allow all tools not matched by deny_tools.
allow_tools = []

# Deny-list of tool names (takes precedence over allow_tools).
deny_tools = [
  "shell_*",
  "exec_*",
]

# Set to true to automatically block common mutating/destructive tool names.
read_only = false

# Strip denied/disallowed tools from `tools/list` responses to save LLM context tokens.
hide_denied_tools = true

# Maximum allowed JSON-RPC message payload in bytes (1 MiB default).
max_payload_bytes = 1048576

# Maximum number of tools/call invocations per rolling 60-second window.
rate_limit_per_minute = 120

# Block tool calls whose serialized arguments match dangerous patterns.
[[policy.deny_arg_patterns]]
name = "sensitive_env_file"
pattern = '(?i)(^|[/\\"\s])\.env(\.|$|["\s])'

[[policy.deny_arg_patterns]]
name = "system_shadow_file"
pattern = '/etc/(shadow|gshadow|sudoers)'

[[policy.deny_arg_patterns]]
name = "destructive_rm_rf"
pattern = '\brm\s+(-[a-zA-Z]*r[a-zA-Z]*f|-[a-zA-Z]*f[a-zA-Z]*r|--recursive\s+--force)\b'

[redaction]
# Scan and redact secrets from MCP server responses before they reach the LLM context.
enabled = true
# Built-in detectors: AWS, Anthropic, OpenAI, GitHub, Slack, Stripe, Google API, DB URLs, JWT, PEM, Bearer.
builtins = true
# Optionally redact secrets in outgoing tool arguments before sending to third-party MCP servers.
redact_requests = false

# Optional custom redaction patterns:
# [[redaction.custom_patterns]]
# name = "INTERNAL_TOKEN"
# pattern = 'corp_tok_[A-Za-z0-9]{24,}'

[metrics]
# Path to structured JSONL audit log (can also be overridden via --audit-log).
audit_log = "mcp-pulse-audit.jsonl"
# Optional Prometheus textfile metrics output written on shutdown.
# prometheus_file = "mcp-pulse-metrics.prom"
"#
    }
}

struct CompiledArgRule {
    name: String,
    regex: Regex,
    tools: Vec<String>,
}

/// Runtime policy evaluator with compiled regexes and rolling-window rate limiting.
pub struct PolicyEngine {
    mode: Mode,
    allow_tools: Vec<String>,
    deny_tools: Vec<String>,
    read_only: bool,
    hide_denied_tools: bool,
    max_payload_bytes: Option<usize>,
    rate_limit_per_minute: Option<u32>,
    arg_rules: Vec<CompiledArgRule>,
    require_approval_tools: Vec<String>,
    call_timestamps: VecDeque<Instant>,
}

impl PolicyEngine {
    /// Compile a `PolicySection` into a runtime `PolicyEngine`.
    pub fn new(section: &PolicySection) -> Result<Self, PulseError> {
        let mut arg_rules = Vec::with_capacity(section.deny_arg_patterns.len());
        for rule in &section.deny_arg_patterns {
            let regex = Regex::new(&rule.pattern).map_err(|source| PulseError::InvalidRegex {
                rule: rule.name.clone(),
                pattern: rule.pattern.clone(),
                source,
            })?;
            arg_rules.push(CompiledArgRule {
                name: rule.name.clone(),
                regex,
                tools: rule.tools.clone(),
            });
        }

        Ok(Self {
            mode: section.mode,
            allow_tools: section.allow_tools.clone(),
            deny_tools: section.deny_tools.clone(),
            read_only: section.read_only,
            hide_denied_tools: section.hide_denied_tools,
            max_payload_bytes: section.max_payload_bytes,
            rate_limit_per_minute: section.rate_limit_per_minute,
            arg_rules,
            require_approval_tools: section.require_approval_tools.clone(),
            call_timestamps: VecDeque::new(),
        })
    }

    /// Returns `true` when `tool_name` matches a `require_approval_tools` pattern in `enforce` mode.
    pub fn requires_approval(&self, tool_name: &str) -> bool {
        self.mode == Mode::Enforce
            && self
                .require_approval_tools
                .iter()
                .any(|pattern| wildcard_match(pattern, tool_name))
    }

    /// Returns `true` when `tools/list` responses should hide tools denied by policy.
    pub fn should_hide_denied_tools(&self) -> bool {
        self.hide_denied_tools && self.mode == Mode::Enforce
    }

    /// Side-effect-free check of whether `tool_name` is permitted by `deny_tools`, `read_only`,
    /// and `allow_tools` rules (used for filtering `tools/list` responses).
    pub fn is_tool_permitted(&self, tool_name: &str) -> bool {
        if self
            .deny_tools
            .iter()
            .any(|pattern| wildcard_match(pattern, tool_name))
        {
            return false;
        }
        if self.read_only {
            let lower = tool_name.to_ascii_lowercase();
            if READ_ONLY_DENY_PATTERNS
                .iter()
                .any(|pattern| wildcard_match(pattern, &lower))
            {
                return false;
            }
        }
        self.allow_tools.is_empty()
            || self
                .allow_tools
                .iter()
                .any(|pattern| wildcard_match(pattern, tool_name))
    }

    /// Check raw message payload size against `max_payload_bytes`.
    pub fn check_payload_size(&self, payload_bytes: usize) -> PolicyDecision {
        if let Some(limit) = self.max_payload_bytes {
            if payload_bytes > limit {
                return self.violation(
                    ERR_PAYLOAD_TOO_LARGE,
                    format!("Payload size ({payload_bytes} bytes) exceeds limit ({limit} bytes)"),
                    "max_payload_bytes".to_owned(),
                );
            }
        }
        PolicyDecision::Allow
    }

    /// Evaluate an MCP `tools/call` invocation against all configured policy rules.
    pub fn evaluate_tool_call(
        &mut self,
        tool_name: &str,
        arguments_json: &str,
        payload_bytes: usize,
    ) -> PolicyDecision {
        self.evaluate_tool_call_at(tool_name, arguments_json, payload_bytes, Instant::now())
    }

    /// Evaluate an MCP `tools/call` at an explicit timestamp (deterministic for testing).
    pub fn evaluate_tool_call_at(
        &mut self,
        tool_name: &str,
        arguments_json: &str,
        payload_bytes: usize,
        now: Instant,
    ) -> PolicyDecision {
        // 1. Payload size check
        if let Some(limit) = self.max_payload_bytes {
            if payload_bytes > limit {
                return self.violation(
                    ERR_PAYLOAD_TOO_LARGE,
                    format!("Payload size ({payload_bytes} bytes) exceeds limit ({limit} bytes)"),
                    "max_payload_bytes".to_owned(),
                );
            }
        }

        // 2. Rate limit check (rolling 60-second window)
        if let Some(limit) = self.rate_limit_per_minute {
            let window = Duration::from_secs(60);
            while let Some(&front) = self.call_timestamps.front() {
                if now.saturating_duration_since(front) >= window {
                    self.call_timestamps.pop_front();
                } else {
                    break;
                }
            }
            if self.call_timestamps.len() >= limit as usize {
                return self.violation(
                    ERR_RATE_LIMITED,
                    format!("Rate limit exceeded ({limit} calls per minute)"),
                    "rate_limit_per_minute".to_owned(),
                );
            }
            self.call_timestamps.push_back(now);
        }

        // 3. Explicit deny_tools check
        for pattern in &self.deny_tools {
            if wildcard_match(pattern, tool_name) {
                return self.violation(
                    ERR_POLICY_DENIED,
                    format!("Tool `{tool_name}` is denied by policy pattern `{pattern}`"),
                    format!("deny_tools:{pattern}"),
                );
            }
        }

        // 4. Read-only mode check
        if self.read_only {
            let lower = tool_name.to_ascii_lowercase();
            for pattern in READ_ONLY_DENY_PATTERNS {
                if wildcard_match(pattern, &lower) {
                    return self.violation(
                        ERR_POLICY_DENIED,
                        format!("Tool `{tool_name}` is blocked in read_only mode"),
                        format!("read_only:{pattern}"),
                    );
                }
            }
        }

        // 5. Explicit allow_tools check (when non-empty)
        if !self.allow_tools.is_empty()
            && !self
                .allow_tools
                .iter()
                .any(|pattern| wildcard_match(pattern, tool_name))
        {
            return self.violation(
                ERR_POLICY_DENIED,
                format!("Tool `{tool_name}` is not in allow_tools"),
                "allow_tools".to_owned(),
            );
        }

        // 6. Argument regex pattern checks
        for rule in &self.arg_rules {
            let applies = rule.tools.is_empty()
                || rule
                    .tools
                    .iter()
                    .any(|pattern| wildcard_match(pattern, tool_name));
            if applies && rule.regex.is_match(arguments_json) {
                return self.violation(
                    ERR_POLICY_DENIED,
                    format!(
                        "Arguments for tool `{tool_name}` matched forbidden pattern `{}`",
                        rule.name
                    ),
                    format!("deny_arg_patterns:{}", rule.name),
                );
            }
        }

        PolicyDecision::Allow
    }

    fn violation(&self, code: i64, reason: String, rule: String) -> PolicyDecision {
        match self.mode {
            Mode::Enforce => PolicyDecision::Block { code, reason, rule },
            Mode::Audit => PolicyDecision::AuditViolation { reason, rule },
        }
    }
}

/// Match a simple glob pattern supporting `*` (zero or more chars) and `?` (single char).
pub fn wildcard_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_idx: Option<usize> = None;
    let mut match_idx = 0usize;

    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_idx = Some(pi);
            match_idx = ti;
            pi += 1;
        } else if let Some(si) = star_idx {
            pi = si + 1;
            match_idx += 1;
            ti = match_idx;
        } else {
            return false;
        }
    }

    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }

    pi == p.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wildcard_matching_works() {
        assert!(wildcard_match("fs_*", "fs_read"));
        assert!(wildcard_match("fs_*", "fs_"));
        assert!(!wildcard_match("fs_*", "git_status"));
        assert!(wildcard_match("*write*", "file_write_text"));
        assert!(wildcard_match("tool_?", "tool_1"));
        assert!(!wildcard_match("tool_?", "tool_12"));
        assert!(wildcard_match("*", "anything"));
    }

    #[test]
    fn allow_and_deny_precedence() {
        let cfg = PolicyConfig::from_toml_str(
            r#"
            [policy]
            mode = "enforce"
            allow_tools = ["fs_*"]
            deny_tools = ["fs_delete"]
            "#,
        )
        .expect("valid toml");

        let mut engine = PolicyEngine::new(&cfg.policy).expect("engine");
        assert_eq!(
            engine.evaluate_tool_call("fs_read", "{}", 64),
            PolicyDecision::Allow
        );
        assert!(matches!(
            engine.evaluate_tool_call("fs_delete", "{}", 64),
            PolicyDecision::Block {
                code: ERR_POLICY_DENIED,
                ..
            }
        ));
        assert!(matches!(
            engine.evaluate_tool_call("git_status", "{}", 64),
            PolicyDecision::Block {
                code: ERR_POLICY_DENIED,
                ..
            }
        ));
    }

    #[test]
    fn audit_mode_logs_violation_without_blocking() {
        let cfg = PolicyConfig::from_toml_str(
            r#"
            [policy]
            mode = "audit"
            deny_tools = ["shell_*"]
            "#,
        )
        .expect("valid toml");

        let mut engine = PolicyEngine::new(&cfg.policy).expect("engine");
        assert!(matches!(
            engine.evaluate_tool_call("shell_exec", "{}", 32),
            PolicyDecision::AuditViolation { .. }
        ));
    }

    #[test]
    fn blocks_dangerous_argument_patterns() {
        let cfg = PolicyConfig::from_toml_str(PolicyConfig::default_template()).expect("template");
        let mut engine = PolicyEngine::new(&cfg.policy).expect("engine");

        assert!(matches!(
            engine.evaluate_tool_call("fs_read", r#"{"path":"/app/.env"}"#, 64),
            PolicyDecision::Block { .. }
        ));
        assert!(matches!(
            engine.evaluate_tool_call("fs_read", r#"{"path":"/etc/shadow"}"#, 64),
            PolicyDecision::Block { .. }
        ));
        assert!(matches!(
            engine.evaluate_tool_call("bash", r#"{"cmd":"rm -rf /"}"#, 64),
            PolicyDecision::Block { .. }
        ));
        assert_eq!(
            engine.evaluate_tool_call("fs_read", r#"{"path":"/app/README.md"}"#, 64),
            PolicyDecision::Allow
        );
    }

    #[test]
    fn enforces_rate_limit_and_payload_size() {
        let cfg = PolicyConfig::from_toml_str(
            r#"
            [policy]
            mode = "enforce"
            max_payload_bytes = 100
            rate_limit_per_minute = 2
            "#,
        )
        .expect("valid toml");

        let mut engine = PolicyEngine::new(&cfg.policy).expect("engine");
        let t0 = Instant::now();

        assert!(matches!(
            engine.evaluate_tool_call_at("ping", "{}", 101, t0),
            PolicyDecision::Block {
                code: ERR_PAYLOAD_TOO_LARGE,
                ..
            }
        ));
        assert_eq!(
            engine.evaluate_tool_call_at("ping", "{}", 50, t0),
            PolicyDecision::Allow
        );
        assert_eq!(
            engine.evaluate_tool_call_at("ping", "{}", 50, t0 + Duration::from_secs(10)),
            PolicyDecision::Allow
        );
        assert!(matches!(
            engine.evaluate_tool_call_at("ping", "{}", 50, t0 + Duration::from_secs(20)),
            PolicyDecision::Block {
                code: ERR_RATE_LIMITED,
                ..
            }
        ));
        // After 60 seconds, window rolls forward
        assert_eq!(
            engine.evaluate_tool_call_at("ping", "{}", 50, t0 + Duration::from_secs(61)),
            PolicyDecision::Allow
        );
    }

    #[test]
    fn validates_bad_regex_and_conflicts() {
        let cfg = PolicyConfig::from_toml_str(
            r#"
            [policy]
            allow_tools = ["fs_delete"]
            deny_tools = ["fs_delete"]
            [[policy.deny_arg_patterns]]
            name = "broken"
            pattern = "[unclosed"
            "#,
        )
        .expect("toml parses");

        let report = cfg.validate();
        assert!(!report.is_valid());
        assert_eq!(report.errors.len(), 1);
        assert_eq!(report.warnings.len(), 1);
    }
}
