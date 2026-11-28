//! Interactive and hook-based approval workflow for high-risk MCP tool calls.

use std::process::Stdio;
use std::time::Duration;

use serde_json::json;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;
use tokio::time::timeout;

/// Configuration for approving high-risk tool invocations.
#[derive(Debug, Clone)]
pub struct ApprovalConfig {
    /// Optional shell command/script invoked to approve or reject a tool call.
    /// Receives JSON on stdin (`{"tool": ..., "arguments": ...}`) and env vars
    /// `MCP_PULSE_TOOL` and `MCP_PULSE_ARGS`. Exit code `0` approves; non-zero denies.
    pub hook: Option<String>,
    /// Maximum seconds to wait for approval before failing closed (default: 30s).
    pub timeout_secs: u64,
}

impl Default for ApprovalConfig {
    fn default() -> Self {
        Self {
            hook: None,
            timeout_secs: 30,
        }
    }
}

/// Result of an approval check for a high-risk tool invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApprovalOutcome {
    /// Caller approved execution of the tool call.
    Approved,
    /// Execution was rejected or timed out (fail-closed).
    Denied(String),
}

/// Request approval for a high-risk tool invocation using either the configured external
/// approval hook or an interactive `/dev/tty` prompt. Always fails closed on error or timeout.
pub async fn request_approval(
    cfg: &ApprovalConfig,
    tool_name: &str,
    arguments_json: &str,
) -> ApprovalOutcome {
    let limit = Duration::from_secs(cfg.timeout_secs.max(1));

    if let Some(hook_cmd) = &cfg.hook {
        return run_hook(hook_cmd, tool_name, arguments_json, limit).await;
    }

    prompt_tty(tool_name, arguments_json, limit).await
}

async fn run_hook(
    hook_cmd: &str,
    tool_name: &str,
    arguments_json: &str,
    limit: Duration,
) -> ApprovalOutcome {
    let mut cmd = if cfg!(windows) {
        let mut c = Command::new("cmd");
        c.args(["/C", hook_cmd]);
        c
    } else {
        let mut c = Command::new("sh");
        c.args(["-c", hook_cmd]);
        c
    };

    cmd.env("MCP_PULSE_TOOL", tool_name)
        .env("MCP_PULSE_ARGS", arguments_json)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(err) => {
            return ApprovalOutcome::Denied(format!("failed to spawn approval hook: {err}"));
        }
    };

    if let Some(mut stdin) = child.stdin.take() {
        let payload = json!({
            "tool": tool_name,
            "arguments": arguments_json,
        })
        .to_string();
        let _ = stdin.write_all(payload.as_bytes()).await;
        let _ = stdin.write_all(b"\n").await;
        drop(stdin);
    }

    match timeout(limit, child.wait_with_output()).await {
        Ok(Ok(output)) if output.status.success() => ApprovalOutcome::Approved,
        Ok(Ok(output)) => {
            let reason = String::from_utf8_lossy(&output.stderr).trim().to_owned();
            if reason.is_empty() {
                ApprovalOutcome::Denied(format!(
                    "approval hook rejected tool `{tool_name}` (exit {:?})",
                    output.status.code()
                ))
            } else {
                ApprovalOutcome::Denied(format!(
                    "approval hook rejected tool `{tool_name}`: {reason}"
                ))
            }
        }
        Ok(Err(err)) => ApprovalOutcome::Denied(format!("approval hook failed: {err}")),
        Err(_) => ApprovalOutcome::Denied(format!(
            "approval hook timed out after {}s for tool `{tool_name}`",
            limit.as_secs()
        )),
    }
}

#[cfg(unix)]
async fn prompt_tty(tool_name: &str, arguments_json: &str, limit: Duration) -> ApprovalOutcome {
    let tool = tool_name.to_owned();
    let args_preview: String = arguments_json.chars().take(160).collect();

    let handle = tokio::task::spawn_blocking(move || -> ApprovalOutcome {
        use std::fs::OpenOptions;
        use std::io::{BufRead, BufReader, Write};

        let Ok(mut tty_out) = OpenOptions::new().write(true).open("/dev/tty") else {
            return ApprovalOutcome::Denied(format!(
                "no interactive TTY or approval_hook available to approve `{tool}`"
            ));
        };
        let Ok(tty_in) = OpenOptions::new().read(true).open("/dev/tty") else {
            return ApprovalOutcome::Denied(format!(
                "failed to open /dev/tty for reading approval of `{tool}`"
            ));
        };

        let _ = writeln!(
            tty_out,
            "\n[mcp-pulse] Approval required for tool `{tool}` args={args_preview}"
        );
        let _ = write!(tty_out, "[mcp-pulse] Allow execution? [y/N]: ");
        let _ = tty_out.flush();

        let mut reader = BufReader::new(tty_in);
        let mut answer = String::new();
        match reader.read_line(&mut answer) {
            Ok(_) => {
                let normalized = answer.trim().to_ascii_lowercase();
                if normalized == "y" || normalized == "yes" {
                    ApprovalOutcome::Approved
                } else {
                    ApprovalOutcome::Denied(format!("user denied tool `{tool}` via TTY prompt"))
                }
            }
            Err(err) => ApprovalOutcome::Denied(format!("failed reading TTY response: {err}")),
        }
    });

    match timeout(limit, handle).await {
        Ok(Ok(outcome)) => outcome,
        Ok(Err(err)) => ApprovalOutcome::Denied(format!("approval task failed: {err}")),
        Err(_) => ApprovalOutcome::Denied(format!(
            "interactive approval timed out after {}s for tool `{tool_name}`",
            limit.as_secs()
        )),
    }
}

#[cfg(not(unix))]
async fn prompt_tty(tool_name: &str, _arguments_json: &str, _limit: Duration) -> ApprovalOutcome {
    ApprovalOutcome::Denied(format!(
        "interactive TTY approval requires Unix; configure `policy.approval_hook` to approve `{tool_name}`"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn approval_hook_approves_on_zero_exit() {
        let cfg = ApprovalConfig {
            hook: Some("exit 0".to_owned()),
            timeout_secs: 5,
        };
        let outcome = request_approval(&cfg, "git_push", r#"{"branch":"main"}"#).await;
        assert_eq!(outcome, ApprovalOutcome::Approved);
    }

    #[tokio::test]
    async fn approval_hook_denies_on_nonzero_exit() {
        let cfg = ApprovalConfig {
            hook: Some("echo 'blocked by reviewer' >&2; exit 1".to_owned()),
            timeout_secs: 5,
        };
        let outcome = request_approval(&cfg, "git_push", r#"{"branch":"main"}"#).await;
        match outcome {
            ApprovalOutcome::Denied(msg) => assert!(msg.contains("blocked by reviewer")),
            ApprovalOutcome::Approved => panic!("expected denial"),
        }
    }

    #[tokio::test]
    async fn approval_hook_fails_closed_on_timeout() {
        let cfg = ApprovalConfig {
            hook: Some("sleep 5".to_owned()),
            timeout_secs: 1,
        };
        let outcome = request_approval(&cfg, "db_migrate", "{}").await;
        match outcome {
            ApprovalOutcome::Denied(msg) => assert!(msg.contains("timed out")),
            ApprovalOutcome::Approved => panic!("expected timeout denial"),
        }
    }
}
