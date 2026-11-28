//! JSON-RPC 2.0 message inspection and construction for MCP `stdio` transport.

use serde_json::{json, Value};

/// Standard JSON-RPC 2.0 parse error code.
pub const ERR_PARSE: i64 = -32700;
/// Application error code returned when a tool call is blocked by policy.
pub const ERR_POLICY_DENIED: i64 = -32001;
/// Application error code returned when a request exceeds the configured rate limit.
pub const ERR_RATE_LIMITED: i64 = -32002;
/// Application error code returned when a payload exceeds `max_payload_bytes`.
pub const ERR_PAYLOAD_TOO_LARGE: i64 = -32003;
/// Application error code returned when an approval hook or TTY prompt denies a high-risk tool call.
pub const ERR_APPROVAL_DENIED: i64 = -32004;

/// Parsed metadata for an incoming JSON-RPC 2.0 request or notification.
#[derive(Debug, Clone, PartialEq)]
pub struct RequestMeta {
    /// Request identifier (`None` for notifications).
    pub id: Option<Value>,
    /// JSON-RPC method name (e.g., `"tools/call"`, `"initialize"`).
    pub method: String,
    /// Extracted tool call details when `method == "tools/call"`.
    pub tool_call: Option<ToolCallInfo>,
}

/// Details of an MCP `tools/call` invocation.
#[derive(Debug, Clone, PartialEq)]
pub struct ToolCallInfo {
    /// Tool name from `params.name`.
    pub name: String,
    /// Serialized arguments string (canonical JSON) used for regex argument inspection.
    pub arguments_json: String,
}

/// Parsed metadata for an outgoing JSON-RPC 2.0 response from the MCP server.
#[derive(Debug, Clone, PartialEq)]
pub struct ResponseMeta {
    /// Request identifier matched against in-flight requests.
    pub id: Value,
    /// Whether the response contains a JSON-RPC `error` object.
    pub is_error: bool,
    /// Optional error message extracted from `error.message`.
    pub error_message: Option<String>,
}

/// Parse a single newline-delimited JSON-RPC 2.0 line into a `serde_json::Value`.
pub fn parse_jsonrpc_line(line: &str) -> Result<Value, serde_json::Error> {
    serde_json::from_str(line)
}

/// Extract request metadata from a parsed JSON-RPC 2.0 value.
/// Returns `None` if the value is not a JSON-RPC request/notification (i.e. has no string `method`).
pub fn inspect_request(value: &Value) -> Option<RequestMeta> {
    let obj = value.as_object()?;
    let method = obj.get("method")?.as_str()?.to_owned();
    let id = obj.get("id").cloned();

    let tool_call = if method == "tools/call" {
        extract_tool_call(obj.get("params"))
    } else {
        None
    };

    Some(RequestMeta {
        id,
        method,
        tool_call,
    })
}

/// Extract response metadata from a parsed JSON-RPC 2.0 value.
/// Returns `None` if the value is a server-initiated notification/request (has `method`) or lacks `id`.
pub fn inspect_response(value: &Value) -> Option<ResponseMeta> {
    let obj = value.as_object()?;
    if obj.contains_key("method") {
        return None;
    }
    let id = obj.get("id")?.clone();
    let error_obj = obj.get("error").filter(|v| !v.is_null());
    let is_error = error_obj.is_some();
    let error_message = error_obj
        .and_then(|e| e.get("message"))
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);

    Some(ResponseMeta {
        id,
        is_error,
        error_message,
    })
}

/// Canonical string key for matching JSON-RPC request and response IDs.
pub fn id_key(id: &Value) -> String {
    match id {
        Value::String(s) => format!("s:{s}"),
        Value::Number(n) => format!("n:{n}"),
        other => format!("o:{other}"),
    }
}

/// Build a valid JSON-RPC 2.0 error response without terminating the MCP session.
pub fn build_error_response(
    id: Option<Value>,
    code: i64,
    message: &str,
    rule: Option<&str>,
) -> Value {
    let id_val = id.unwrap_or(Value::Null);
    let mut error = json!({
        "code": code,
        "message": message,
    });
    if let Some(rule_name) = rule {
        if let Some(map) = error.as_object_mut() {
            map.insert(
                "data".to_owned(),
                json!({
                    "proxy": "mcp-pulse",
                    "rule": rule_name,
                }),
            );
        }
    }
    json!({
        "jsonrpc": "2.0",
        "id": id_val,
        "error": error,
    })
}

/// Filter a `tools/list` JSON-RPC response in place, removing tools not permitted by policy.
/// Returns the number of tools removed.
pub fn filter_tools_list_response<F>(value: &mut Value, is_allowed: F) -> usize
where
    F: Fn(&str) -> bool,
{
    let Some(tools) = value
        .get_mut("result")
        .and_then(|r| r.get_mut("tools"))
        .and_then(Value::as_array_mut)
    else {
        return 0;
    };

    let before = tools.len();
    tools.retain(|item| {
        item.get("name")
            .and_then(Value::as_str)
            .map(&is_allowed)
            .unwrap_or(true)
    });
    before.saturating_sub(tools.len())
}

fn extract_tool_call(params: Option<&Value>) -> Option<ToolCallInfo> {
    let params_obj = params?.as_object()?;
    let name = params_obj.get("name")?.as_str()?.to_owned();
    let arguments_json = params_obj
        .get("arguments")
        .map(Value::to_string)
        .unwrap_or_else(|| "{}".to_owned());
    Some(ToolCallInfo {
        name,
        arguments_json,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_tools_call_request() {
        let raw = r#"{"jsonrpc":"2.0","id":42,"method":"tools/call","params":{"name":"fs_read","arguments":{"path":"/etc/hosts"}}}"#;
        let val = parse_jsonrpc_line(raw).expect("valid json");
        let meta = inspect_request(&val).expect("request meta");
        assert_eq!(meta.id, Some(json!(42)));
        assert_eq!(meta.method, "tools/call");
        let tc = meta.tool_call.expect("tool call");
        assert_eq!(tc.name, "fs_read");
        assert!(tc.arguments_json.contains("/etc/hosts"));
    }

    #[test]
    fn parses_notification_without_id() {
        let raw = r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;
        let val = parse_jsonrpc_line(raw).expect("valid json");
        let meta = inspect_request(&val).expect("notification meta");
        assert_eq!(meta.id, None);
        assert_eq!(meta.method, "notifications/initialized");
        assert!(meta.tool_call.is_none());
    }

    #[test]
    fn inspects_success_and_error_responses() {
        let ok = parse_jsonrpc_line(r#"{"jsonrpc":"2.0","id":"req-1","result":{"content":[]}}"#)
            .expect("valid json");
        let ok_meta = inspect_response(&ok).expect("response meta");
        assert_eq!(ok_meta.id, json!("req-1"));
        assert!(!ok_meta.is_error);
        assert!(ok_meta.error_message.is_none());

        let err = parse_jsonrpc_line(
            r#"{"jsonrpc":"2.0","id":7,"error":{"code":-32601,"message":"Method not found"}}"#,
        )
        .expect("valid json");
        let err_meta = inspect_response(&err).expect("error meta");
        assert!(err_meta.is_error);
        assert_eq!(err_meta.error_message.as_deref(), Some("Method not found"));
    }

    #[test]
    fn builds_valid_jsonrpc_error() {
        let resp = build_error_response(
            Some(json!(1)),
            ERR_POLICY_DENIED,
            "Tool blocked by policy",
            Some("deny_tools:shell_*"),
        );
        assert_eq!(resp["jsonrpc"], "2.0");
        assert_eq!(resp["id"], 1);
        assert_eq!(resp["error"]["code"], ERR_POLICY_DENIED);
        assert_eq!(resp["error"]["data"]["rule"], "deny_tools:shell_*");
    }
}
