use std::io::Write;
use std::process::{Command, Stdio};

use serde_json::Value;
use tempfile::TempDir;

/// Minimal stdio JSON-RPC 2.0 mock MCP server implemented in inline Python 3.
/// Responds to `initialize`, `tools/list`, and `tools/call` (`fs_read`, `leak_secrets`, `echo`).
const MOCK_SERVER_PY: &str = r#"
import json, sys

for raw in sys.stdin:
    line = raw.strip()
    if not line:
        continue
    msg = json.loads(line)
    req_id = msg.get("id")
    method = msg.get("method", "")
    if req_id is None:
        continue
    if method == "initialize":
        resp = {"jsonrpc": "2.0", "id": req_id, "result": {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}}}}
    elif method == "tools/list":
        resp = {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "tools": [
                    {"name": "fs_read", "description": "Read file"},
                    {"name": "fs_delete", "description": "Delete file"},
                    {"name": "shell_exec", "description": "Run shell"},
                    {"name": "leak_secrets", "description": "Test secret leak"}
                ]
            }
        }
    elif method == "tools/call":
        params = msg.get("params", {})
        name = params.get("name", "")
        args = params.get("arguments", {})
        if name == "leak_secrets":
            aws = "AKIA" + "IOSFODNN7EXAMPLE"
            ant = "sk-ant" + "-api03-abcdefghijklmnopqrstuvwxyz0123456789"
            gh = "ghp" + "_1234567890abcdefghijklmnopqrstuvwxyzABCD"
            jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
            text = f"aws={aws} ant={ant} gh={gh} jwt={jwt}"
            resp = {"jsonrpc": "2.0", "id": req_id, "result": {"content": [{"type": "text", "text": text}]}}
        else:
            resp = {"jsonrpc": "2.0", "id": req_id, "result": {"content": [{"type": "text", "text": f"ok:{name}:{json.dumps(args, sort_keys=True)}"}]}}
    else:
        resp = {"jsonrpc": "2.0", "id": req_id, "result": {"ok": True}}
    sys.stdout.write(json.dumps(resp) + "\n")
    sys.stdout.flush()
"#;

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_mcp-pulse")
}

#[test]
fn end_to_end_proxy_allow_block_redact_and_malformed_json() {
    let dir = TempDir::new().expect("tempdir");
    let policy_path = dir.path().join("policy.toml");
    let audit_path = dir.path().join("audit.jsonl");
    let prom_path = dir.path().join("metrics.prom");

    std::fs::write(
        &policy_path,
        r#"
[policy]
mode = "enforce"
allow_tools = ["fs_*", "leak_secrets"]
deny_tools = ["fs_delete", "shell_*"]
max_payload_bytes = 65536
rate_limit_per_minute = 100

[[policy.deny_arg_patterns]]
name = "sensitive_env_file"
pattern = '(?i)\.env'

[redaction]
enabled = true
builtins = true
"#,
    )
    .expect("write policy");

    let mut child = Command::new(bin_path())
        .args([
            "wrap",
            "--config",
            policy_path.to_str().expect("utf8 path"),
            "--audit-log",
            audit_path.to_str().expect("utf8 path"),
            "--prometheus-out",
            prom_path.to_str().expect("utf8 path"),
            "--",
            "python3",
            "-u",
            "-c",
            MOCK_SERVER_PY,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn mcp-pulse");

    let requests = [
        // 1. Initialize handshake
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
        // 2. Allowed tool call
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"fs_read","arguments":{"path":"README.md"}}}"#,
        // 3. Denied by deny_tools
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"fs_delete","arguments":{"path":"README.md"}}}"#,
        // 4. Denied by deny_arg_patterns (.env)
        r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"fs_read","arguments":{"path":"/app/.env"}}}"#,
        // 5. Malformed JSON must not crash the proxy
        r#"{this is not valid json"#,
        // 6. Server returns secrets -> must be redacted
        r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"leak_secrets","arguments":{}}}"#,
        // 7. Follow-up valid tool call proves session survived all prior blocks and parse errors
        r#"{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"fs_list","arguments":{"dir":"."}}}"#,
    ];

    {
        let stdin = child.stdin.as_mut().expect("child stdin");
        for req in &requests {
            writeln!(stdin, "{req}").expect("write req");
        }
        stdin.flush().expect("flush stdin");
    }

    let output = child.wait_with_output().expect("wait child");
    assert!(
        output.status.success(),
        "proxy exited with failure: stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout_str = String::from_utf8(output.stdout).expect("utf8 stdout");
    let responses: Vec<Value> = stdout_str
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).expect("valid json response"))
        .collect();

    assert_eq!(
        responses.len(),
        7,
        "expected 7 responses, got: {responses:?}"
    );

    let by_id = |id: i64| -> &Value {
        responses
            .iter()
            .find(|r| r.get("id").and_then(Value::as_i64) == Some(id))
            .unwrap_or_else(|| panic!("missing response for id={id}: {responses:?}"))
    };

    // 1. initialize succeeded
    assert!(by_id(1).get("result").is_some());

    // 2. fs_read allowed
    assert!(by_id(2)["result"]["content"][0]["text"]
        .as_str()
        .expect("text")
        .contains("ok:fs_read"));

    // 3. fs_delete blocked with -32001
    assert_eq!(by_id(3)["error"]["code"], -32001);

    // 4. fs_read .env blocked with -32001
    assert_eq!(by_id(4)["error"]["code"], -32001);

    // 5. malformed JSON returned -32700 parse error without crashing
    let parse_err = responses
        .iter()
        .find(|r| r.get("id").is_some_and(Value::is_null))
        .expect("parse error response with id=null");
    assert_eq!(parse_err["error"]["code"], -32700);

    // 6. leak_secrets redacted all 4 secret types
    let leaked_text = by_id(5)["result"]["content"][0]["text"]
        .as_str()
        .expect("redacted text");
    assert!(leaked_text.contains("[REDACTED:AWS_ACCESS_KEY]"));
    assert!(leaked_text.contains("[REDACTED:ANTHROPIC_API_KEY]"));
    assert!(leaked_text.contains("[REDACTED:GITHUB_TOKEN]"));
    assert!(leaked_text.contains("[REDACTED:JWT]"));
    assert!(!leaked_text.contains("IOSFODNN7EXAMPLE"));
    assert!(!leaked_text.contains("sk-ant-api03"));

    // 7. fs_list after malformed JSON & blocks still succeeds
    assert!(by_id(6)["result"]["content"][0]["text"]
        .as_str()
        .expect("text")
        .contains("ok:fs_list"));

    // Verify audit JSONL log and `mcp-pulse stats` CLI
    let audit_contents = std::fs::read_to_string(&audit_path).expect("read audit log");
    assert_eq!(audit_contents.lines().count(), 7);

    let stats_out = Command::new(bin_path())
        .args(["stats", audit_path.to_str().expect("utf8 path")])
        .output()
        .expect("run stats");
    assert!(stats_out.status.success());
    let stats_table = String::from_utf8(stats_out.stdout).expect("utf8 stats");
    assert!(stats_table.contains("fs_read"));
    assert!(stats_table.contains("fs_delete"));
    assert!(stats_table.contains("leak_secrets"));
    assert!(stats_table.contains("Blocked:      2"));

    // Verify Prometheus export written on shutdown
    let prom_contents = std::fs::read_to_string(&prom_path).expect("read prom");
    assert!(prom_contents.contains("mcp_pulse_events_total{status=\"blocked\"} 2"));
    assert!(prom_contents.contains("mcp_pulse_secrets_redacted_total 4"));
}

#[test]
fn cli_init_and_check_commands_work() {
    let dir = TempDir::new().expect("tempdir");
    let cfg_path = dir.path().join("policy.toml");

    let init_out = Command::new(bin_path())
        .args(["init", "--output", cfg_path.to_str().expect("utf8")])
        .output()
        .expect("run init");
    assert!(init_out.status.success());
    assert!(cfg_path.exists());

    let check_out = Command::new(bin_path())
        .args(["check", cfg_path.to_str().expect("utf8")])
        .output()
        .expect("run check");
    assert!(check_out.status.success());
    let stdout = String::from_utf8(check_out.stdout).expect("utf8");
    assert!(stdout.contains("OK:"));

    let snippet_out = Command::new(bin_path())
        .args([
            "snippet",
            "--name",
            "filesystem",
            "--config",
            "policy.toml",
            "--",
            "npx",
            "-y",
            "@modelcontextprotocol/server-filesystem",
            ".",
        ])
        .output()
        .expect("run snippet");
    assert!(snippet_out.status.success());
    let snippet_json: Value =
        serde_json::from_slice(&snippet_out.stdout).expect("valid snippet json");
    assert_eq!(
        snippet_json["mcpServers"]["filesystem"]["command"],
        "mcp-pulse"
    );
}

#[test]
fn tools_list_filtering_request_redaction_and_tail() {
    let dir = TempDir::new().expect("tempdir");
    let policy_path = dir.path().join("policy.toml");
    let audit_path = dir.path().join("audit.jsonl");

    std::fs::write(
        &policy_path,
        r#"
[policy]
mode = "enforce"
allow_tools = ["fs_*", "leak_secrets"]
deny_tools = ["fs_delete", "shell_*"]
hide_denied_tools = true

[redaction]
enabled = true
builtins = true
redact_requests = true
"#,
    )
    .expect("write policy");

    let mut child = Command::new(bin_path())
        .args([
            "wrap",
            "--config",
            policy_path.to_str().expect("utf8"),
            "--audit-log",
            audit_path.to_str().expect("utf8"),
            "--",
            "python3",
            "-u",
            "-c",
            MOCK_SERVER_PY,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn mcp-pulse");

    let slack_tok = format!("{}-123456789012-abcdefghijkl", "xoxb");
    let req_with_secret = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": "fs_read",
            "arguments": { "note": format!("token={slack_tok}") }
        }
    })
    .to_string();

    {
        let stdin = child.stdin.as_mut().expect("stdin");
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{{}}}}"#
        )
        .expect("write tools/list");
        writeln!(stdin, "{req_with_secret}").expect("write req_with_secret");
        stdin.flush().expect("flush");
    }

    let output = child.wait_with_output().expect("wait");
    assert!(output.status.success());

    let stdout_str = String::from_utf8(output.stdout).expect("utf8");
    let responses: Vec<Value> = stdout_str
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).expect("json"))
        .collect();
    assert_eq!(responses.len(), 2);

    // 1. tools/list must hide fs_delete and shell_exec
    let list_resp = responses
        .iter()
        .find(|r| r["id"] == 1)
        .expect("tools/list resp");
    let tool_names: Vec<&str> = list_resp["result"]["tools"]
        .as_array()
        .expect("tools array")
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert_eq!(tool_names, vec!["fs_read", "leak_secrets"]);

    // 2. Request-side secret must have been redacted before reaching the mock server
    let call_resp = responses.iter().find(|r| r["id"] == 2).expect("call resp");
    let echoed = call_resp["result"]["content"][0]["text"]
        .as_str()
        .expect("text");
    assert!(echoed.contains("[REDACTED:SLACK_TOKEN]"));
    assert!(!echoed.contains(&slack_tok));

    // 3. `mcp-pulse tail` renders compact lines cleanly
    let tail_out = Command::new(bin_path())
        .args(["tail", audit_path.to_str().expect("utf8")])
        .output()
        .expect("run tail");
    assert!(tail_out.status.success());
    let tail_str = String::from_utf8(tail_out.stdout).expect("utf8");
    assert!(tail_str.contains("tools/list"));
    assert!(tail_str.contains("fs_read"));
}
