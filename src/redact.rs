//! Secret detection and redaction engine for MCP responses.

use std::collections::BTreeSet;

use regex::Regex;
use serde_json::Value;

use crate::error::PulseError;
use crate::policy::RedactionSection;

struct RedactionRule {
    name: String,
    regex: Regex,
    replacement: String,
}

/// Summary of redactions applied to a JSON-RPC payload.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RedactionSummary {
    /// Total number of secret matches replaced.
    pub count: usize,
    /// Distinct rule names that matched.
    pub rules: Vec<String>,
}

/// Compiled secret redaction engine.
pub struct Redactor {
    enabled: bool,
    redact_requests: bool,
    rules: Vec<RedactionRule>,
}

impl Redactor {
    /// Build a `Redactor` from configuration.
    pub fn from_config(cfg: &RedactionSection) -> Result<Self, PulseError> {
        let mut rules = Vec::new();

        if cfg.builtins {
            for (name, pattern, replacement) in builtin_patterns() {
                let regex = Regex::new(pattern).map_err(|source| PulseError::InvalidRegex {
                    rule: name.to_owned(),
                    pattern: pattern.to_owned(),
                    source,
                })?;
                rules.push(RedactionRule {
                    name: name.to_owned(),
                    regex,
                    replacement: replacement.to_owned(),
                });
            }
        }

        for custom in &cfg.custom_patterns {
            let regex = Regex::new(&custom.pattern).map_err(|source| PulseError::InvalidRegex {
                rule: custom.name.clone(),
                pattern: custom.pattern.clone(),
                source,
            })?;
            let label = custom.name.to_ascii_uppercase();
            rules.push(RedactionRule {
                name: label.clone(),
                regex,
                replacement: format!("[REDACTED:{label}]"),
            });
        }

        Ok(Self {
            enabled: cfg.enabled,
            redact_requests: cfg.enabled && cfg.redact_requests,
            rules,
        })
    }

    /// Returns `true` when outgoing tool-call requests should also be scanned and redacted.
    pub fn redact_requests_enabled(&self) -> bool {
        self.redact_requests
    }

    /// Redact all string fields inside a `serde_json::Value` in place.
    pub fn redact_value(&self, value: &mut Value) -> RedactionSummary {
        if !self.enabled || self.rules.is_empty() {
            return RedactionSummary::default();
        }
        let mut total_count = 0usize;
        let mut matched_rules = BTreeSet::new();
        self.visit_value(value, &mut total_count, &mut matched_rules);
        RedactionSummary {
            count: total_count,
            rules: matched_rules.into_iter().collect(),
        }
    }

    /// Redact secrets inside a plain text string.
    pub fn redact_str(&self, input: &str) -> (String, RedactionSummary) {
        if !self.enabled || self.rules.is_empty() {
            return (input.to_owned(), RedactionSummary::default());
        }
        let mut current = input.to_owned();
        let mut total_count = 0usize;
        let mut matched_rules = BTreeSet::new();

        for rule in &self.rules {
            let matches = rule.regex.find_iter(&current).count();
            if matches > 0 {
                total_count += matches;
                matched_rules.insert(rule.name.clone());
                current = rule
                    .regex
                    .replace_all(&current, rule.replacement.as_str())
                    .into_owned();
            }
        }

        (
            current,
            RedactionSummary {
                count: total_count,
                rules: matched_rules.into_iter().collect(),
            },
        )
    }

    fn visit_value(
        &self,
        value: &mut Value,
        total_count: &mut usize,
        matched_rules: &mut BTreeSet<String>,
    ) {
        match value {
            Value::String(s) => {
                let (redacted, summary) = self.redact_str(s);
                if summary.count > 0 {
                    *s = redacted;
                    *total_count += summary.count;
                    for r in summary.rules {
                        matched_rules.insert(r);
                    }
                }
            }
            Value::Array(items) => {
                for item in items {
                    self.visit_value(item, total_count, matched_rules);
                }
            }
            Value::Object(map) => {
                for val in map.values_mut() {
                    self.visit_value(val, total_count, matched_rules);
                }
            }
            Value::Null | Value::Bool(_) | Value::Number(_) => {}
        }
    }
}

fn builtin_patterns() -> Vec<(&'static str, &'static str, &'static str)> {
    vec![
        (
            "PRIVATE_KEY",
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
            "[REDACTED:PRIVATE_KEY]",
        ),
        (
            "ANTHROPIC_API_KEY",
            r"\bsk-ant-(?:api\d{2}-)?[A-Za-z0-9\-_]{20,}\b",
            "[REDACTED:ANTHROPIC_API_KEY]",
        ),
        (
            "OPENAI_API_KEY",
            r"\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9\-_]{20,}\b",
            "[REDACTED:OPENAI_API_KEY]",
        ),
        (
            "AWS_ACCESS_KEY",
            r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b",
            "[REDACTED:AWS_ACCESS_KEY]",
        ),
        (
            "AWS_SECRET_KEY",
            r"(?i)(aws_secret_access_key\s*[:=]\s*['\x22]?)[A-Za-z0-9/+=]{40}(['\x22]?)",
            "${1}[REDACTED:AWS_SECRET_KEY]${2}",
        ),
        (
            "GITHUB_TOKEN",
            r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})\b",
            "[REDACTED:GITHUB_TOKEN]",
        ),
        (
            "SLACK_TOKEN",
            r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b",
            "[REDACTED:SLACK_TOKEN]",
        ),
        (
            "STRIPE_KEY",
            r"\b[sr]k_(?:live|test)_[0-9A-Za-z]{20,}\b",
            "[REDACTED:STRIPE_KEY]",
        ),
        (
            "GOOGLE_API_KEY",
            r"\bAIza[0-9A-Za-z\-_]{35}\b",
            "[REDACTED:GOOGLE_API_KEY]",
        ),
        (
            "DATABASE_URL",
            r"(?i)\b((?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?)://[^:\s/@\x22']+:)(?:[^@\s/\x22']+)(@)",
            "${1}[REDACTED:DATABASE_PASSWORD]${2}",
        ),
        (
            "JWT",
            r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b",
            "[REDACTED:JWT]",
        ),
        (
            "BEARER_TOKEN",
            r"(?i)\bBearer\s+[A-Za-z0-9\-._~+/]{20,}=*",
            "Bearer [REDACTED:BEARER_TOKEN]",
        ),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::CustomRedactionRule;
    use serde_json::json;

    #[test]
    fn redacts_all_builtin_secret_types() {
        let redactor = Redactor::from_config(&RedactionSection::default()).expect("redactor");

        // Construct realistic synthetic test fixtures dynamically so no static scanner flags them.
        let aws_key = format!("{}IOSFODNN7EXAMPLE", "AKIA");
        let ant_key = format!("{}-api03-abcdefghijklmnopqrstuvwxyz0123456789", "sk-ant");
        let oai_key = format!("{}proj-abcdefghijklmnopqrstuvwxyz0123456789", "sk-");
        let gh_tok = format!("{}_1234567890abcdefghijklmnopqrstuvwxyzABCD", "ghp");
        let jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IlRlc3QifQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
        let pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEAtestkeydata\n-----END RSA PRIVATE KEY-----";
        let bearer = "Authorization: Bearer abcdefghijklmnopqrstuvwxyz0123456789";

        let mut payload = json!({
            "content": [
                { "type": "text", "text": format!("aws={aws_key} ant={ant_key} oai={oai_key}") },
                { "type": "text", "text": format!("gh={gh_tok} jwt={jwt}") },
                { "type": "text", "text": pem },
                { "type": "text", "text": bearer }
            ]
        });

        let summary = redactor.redact_value(&mut payload);
        assert_eq!(summary.count, 7);

        let serialized = payload.to_string();
        assert!(serialized.contains("[REDACTED:AWS_ACCESS_KEY]"));
        assert!(serialized.contains("[REDACTED:ANTHROPIC_API_KEY]"));
        assert!(serialized.contains("[REDACTED:OPENAI_API_KEY]"));
        assert!(serialized.contains("[REDACTED:GITHUB_TOKEN]"));
        assert!(serialized.contains("[REDACTED:JWT]"));
        assert!(serialized.contains("[REDACTED:PRIVATE_KEY]"));
        assert!(serialized.contains("Bearer [REDACTED:BEARER_TOKEN]"));
        assert!(!serialized.contains(&aws_key));
        assert!(!serialized.contains(&ant_key));
        assert!(!serialized.contains(&gh_tok));
    }

    #[test]
    fn no_false_positives_on_normal_text() {
        let redactor = Redactor::from_config(&RedactionSection::default()).expect("redactor");
        let normal = "Hello world! Commit 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b, UUID 550e8400-e29b-41d4-a716-446655440000, docs at https://modelcontextprotocol.io/specification.";
        let (out, summary) = redactor.redact_str(normal);
        assert_eq!(summary.count, 0);
        assert_eq!(out, normal);
    }

    #[test]
    fn supports_custom_redaction_patterns() {
        let cfg = RedactionSection {
            enabled: true,
            builtins: false,
            redact_requests: false,
            custom_patterns: vec![CustomRedactionRule {
                name: "acme_secret".to_owned(),
                pattern: r"acme_[0-9]{8}".to_owned(),
            }],
        };
        let redactor = Redactor::from_config(&cfg).expect("redactor");
        let (out, summary) = redactor.redact_str("token=acme_12345678");
        assert_eq!(out, "token=[REDACTED:ACME_SECRET]");
        assert_eq!(summary.count, 1);
        assert_eq!(summary.rules, vec!["ACME_SECRET".to_owned()]);
    }

    #[test]
    fn redacts_slack_stripe_google_and_database_urls() {
        let redactor = Redactor::from_config(&RedactionSection::default()).expect("redactor");
        let slack = format!("{}-123456789012-abcdefghijkl", "xoxb");
        let stripe = format!("{}live_1234567890abcdefghijklMNOP", "sk_");
        let gapi = format!("{}SyDaGmWKa4JsXZ-HjUFqIXFp01234567890", "AIza");
        let db = "postgres://appuser:Sup3rS3cretPass@db.internal:5432/prod";

        let input = format!("slack={slack} stripe={stripe} gapi={gapi} db={db}");
        let (out, summary) = redactor.redact_str(&input);
        assert_eq!(summary.count, 4);
        assert!(out.contains("[REDACTED:SLACK_TOKEN]"));
        assert!(out.contains("[REDACTED:STRIPE_KEY]"));
        assert!(out.contains("[REDACTED:GOOGLE_API_KEY]"));
        assert!(
            out.contains("postgres://appuser:[REDACTED:DATABASE_PASSWORD]@db.internal:5432/prod")
        );
        assert!(!out.contains("Sup3rS3cretPass"));
    }
}
