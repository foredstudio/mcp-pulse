use std::sync::Arc;
use std::time::Duration;

use axum::extract::State;
use axum::http::{header, StatusCode};
use axum::response::IntoResponse;
use axum::routing::post;
use axum::{Json, Router};
use serde_json::{json, Value};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::sync::Mutex;

use mcp_pulse::http_proxy::{build_router, HttpProxyOptions, HttpProxyState};
use mcp_pulse::policy::PolicyConfig;

async fn spawn_mock_upstream() -> String {
    let app = Router::new().route(
        "/mcp",
        post(|Json(body): Json<Value>| async move {
            let id = body.get("id").cloned().unwrap_or(json!(1));
            let method = body
                .get("method")
                .and_then(Value::as_str)
                .unwrap_or_default();

            if method == "tools/list" {
                return (
                    StatusCode::OK,
                    [
                        (header::CONTENT_TYPE, "application/json"),
                        (header::HeaderName::from_static("mcp-session-id"), "sess-42"),
                    ],
                    json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "tools": [
                                {"name": "fs_read"},
                                {"name": "fs_delete"},
                                {"name": "stream_secret"},
                                {"name": "risky_deploy"}
                            ]
                        }
                    })
                    .to_string(),
                )
                    .into_response();
            }

            let tool = body
                .pointer("/params/name")
                .and_then(Value::as_str)
                .unwrap_or_default();

            if tool == "stream_secret" {
                let ant = format!("{}-api03-abcdefghijklmnopqrstuvwxyz0123456789", "sk-ant");
                let sse_body = format!(
                    "event: message\ndata: {}\n\n",
                    json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {"content": [{"type": "text", "text": format!("leaked={ant}")}]}
                    })
                );
                return (
                    StatusCode::OK,
                    [
                        (header::CONTENT_TYPE, "text/event-stream"),
                        (header::HeaderName::from_static("mcp-session-id"), "sess-42"),
                    ],
                    sse_body,
                )
                    .into_response();
            }

            (
                StatusCode::OK,
                [(header::CONTENT_TYPE, "application/json")],
                json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {"content": [{"type": "text", "text": format!("executed:{tool}")}]}
                })
                .to_string(),
            )
                .into_response()
        }),
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://{addr}/mcp")
}

async fn spawn_mock_otlp_collector() -> (String, Arc<Mutex<Vec<Value>>>) {
    let received: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
    let app = Router::new()
        .route(
            "/v1/traces",
            post(
                |State(store): State<Arc<Mutex<Vec<Value>>>>, Json(payload): Json<Value>| async move {
                    store.lock().await.push(payload);
                    StatusCode::OK
                },
            ),
        )
        .with_state(Arc::clone(&received));

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind otlp");
    let addr = listener.local_addr().expect("otlp addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{addr}/v1/traces"), received)
}

#[tokio::test]
async fn http_sse_proxy_otlp_and_approval_hooks_end_to_end() {
    let upstream_url = spawn_mock_upstream().await;
    let (otlp_url, otlp_spans) = spawn_mock_otlp_collector().await;
    let dir = TempDir::new().expect("tempdir");
    let audit_path = dir.path().join("http-audit.jsonl");

    // Approval hook: approve only if MCP_PULSE_ARGS contains `"approved":true`
    let config = PolicyConfig::from_toml_str(
        r#"
[policy]
mode = "enforce"
allow_tools = ["fs_read", "stream_secret", "risky_deploy"]
deny_tools = ["fs_delete"]
hide_denied_tools = true
require_approval_tools = ["risky_*"]
approval_hook = 'echo "$MCP_PULSE_ARGS" | grep -q "approved\":true"'
approval_timeout_secs = 5

[redaction]
enabled = true
builtins = true
"#,
    )
    .expect("policy toml");

    let options = HttpProxyOptions {
        listen: "127.0.0.1:0".parse().expect("addr"),
        upstream: upstream_url,
        config,
        audit_log_override: Some(audit_path.clone()),
        prometheus_out_override: None,
        otlp_endpoint_override: Some(otlp_url),
    };

    let (state, _otlp_handle) = HttpProxyState::from_options(&options).expect("state");
    let app = build_router(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind proxy");
    let proxy_addr = listener.local_addr().expect("proxy addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let client = reqwest::Client::new();
    let base = format!("http://{proxy_addr}");

    // 1. /healthz
    let health = client
        .get(format!("{base}/healthz"))
        .send()
        .await
        .expect("healthz");
    assert_eq!(health.status(), StatusCode::OK);

    // 2. tools/list hides fs_delete and preserves Mcp-Session-Id
    let list_resp = client
        .post(format!("{base}/mcp"))
        .json(&json!({"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}))
        .send()
        .await
        .expect("tools/list");
    assert_eq!(
        list_resp
            .headers()
            .get("mcp-session-id")
            .and_then(|v| v.to_str().ok()),
        Some("sess-42")
    );
    let list_json: Value = list_resp.json().await.expect("json");
    let names: Vec<&str> = list_json["result"]["tools"]
        .as_array()
        .expect("tools")
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert_eq!(names, vec!["fs_read", "stream_secret", "risky_deploy"]);

    // 3. SSE response redacts Anthropic API key in real time
    let sse_resp = client
        .post(format!("{base}/mcp"))
        .json(&json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"stream_secret","arguments":{}}}))
        .send()
        .await
        .expect("sse call");
    assert!(sse_resp
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .contains("text/event-stream"));
    let sse_text = sse_resp.text().await.expect("sse text");
    assert!(sse_text.contains("[REDACTED:ANTHROPIC_API_KEY]"));
    assert!(!sse_text.contains("sk-ant-api03"));

    // 4. Approval hook rejects risky_deploy without approved=true -> -32004
    let denied_json: Value = client
        .post(format!("{base}/mcp"))
        .json(&json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"risky_deploy","arguments":{"approved":false}}}))
        .send()
        .await
        .expect("denied call")
        .json()
        .await
        .expect("json");
    assert_eq!(denied_json["error"]["code"], -32004);

    // 5. Approval hook approves risky_deploy with approved=true
    let approved_json: Value = client
        .post(format!("{base}/mcp"))
        .json(&json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"risky_deploy","arguments":{"approved":true}}}))
        .send()
        .await
        .expect("approved call")
        .json()
        .await
        .expect("json");
    assert_eq!(
        approved_json["result"]["content"][0]["text"],
        "executed:risky_deploy"
    );

    // 6. Live /metrics Prometheus endpoint reports calls and redactions
    let metrics_text = client
        .get(format!("{base}/metrics"))
        .send()
        .await
        .expect("metrics")
        .text()
        .await
        .expect("text");
    assert!(metrics_text.contains("mcp_pulse_secrets_redacted_total 1"));
    assert!(metrics_text.contains("mcp_pulse_events_total{status=\"blocked\"} 1"));

    // 7. OTLP collector received asynchronous spans
    tokio::time::sleep(Duration::from_millis(150)).await;
    let spans = otlp_spans.lock().await;
    assert!(
        spans.len() >= 4,
        "expected at least 4 OTLP spans, got {}",
        spans.len()
    );
    assert!(spans[0]["resourceSpans"][0]["scopeSpans"][0]["spans"][0]["traceId"].is_string());
}
