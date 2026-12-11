// Copyright 2026 The ai-user-quarantine authors. Licensed under Apache-2.0.
//! Protocol detection and protocol-aware denial bodies (pure).
//! Denials never reveal which list matched, the internal reason (unless showReason) or other users.

use serde_json::{json, Value};

use crate::settings::Settings;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Proto {
    Mcp,
    A2a,
    LlmOpenAi,
    LlmAnthropic,
    Http,
}

impl Proto {
    pub fn as_str(&self) -> &'static str {
        match self {
            Proto::Mcp => "mcp",
            Proto::A2a => "a2a",
            Proto::LlmOpenAi | Proto::LlmAnthropic => "llm",
            Proto::Http => "http",
        }
    }
}

pub struct ReqView<'a> {
    pub path: &'a str,
    pub mcp_header: bool,
    pub a2a_header: bool,
    /// JSON-RPC `method` from a bounded body peek (None when the body was not read).
    pub rpc_method: Option<&'a str>,
}

/// Classify a JSON-RPC method name: MCP, A2A v0.3 (slash style) or A2A v1.0 (PascalCase).
pub fn proto_of_rpc_method(m: &str) -> Option<Proto> {
    const MCP_PREFIX: [&str; 9] = [
        "tools/",
        "resources/",
        "prompts/",
        "notifications/",
        "completion/",
        "logging/",
        "sampling/",
        "elicitation/",
        "roots/",
    ];
    const A2A_V1: [&str; 11] = [
        "SendMessage",
        "SendStreamingMessage",
        "GetTask",
        "ListTasks",
        "CancelTask",
        "SubscribeToTask",
        "CreateTaskPushNotificationConfig",
        "GetTaskPushNotificationConfig",
        "ListTaskPushNotificationConfig",
        "DeleteTaskPushNotificationConfig",
        "GetExtendedAgentCard",
    ];
    if m == "initialize" || m == "ping" || MCP_PREFIX.iter().any(|p| m.starts_with(p)) {
        Some(Proto::Mcp)
    } else if m.starts_with("message/")
        || m.starts_with("tasks/")
        || m.starts_with("agent/")
        || A2A_V1.contains(&m)
    {
        Some(Proto::A2a)
    } else {
        None
    }
}

/// Decide from headers alone whether a bounded JSON-RPC body peek is worth it (Tommaso #2/#3):
/// only POST, only JSON, never a declared Content-Length over the cap, never for LLM paths.
/// Uploads, non-JSON and LLM traffic stay on the headers-only path.
pub fn should_peek(
    configured: &str,
    rpc_aware: bool,
    method: &str,
    ctype: &str,
    content_length: Option<usize>,
    path: &str,
    cap: usize,
) -> bool {
    if !rpc_aware
        || !method.eq_ignore_ascii_case("POST")
        || !ctype.to_ascii_lowercase().contains("json")
    {
        return false;
    }
    // No Content-Length (chunked / HTTP/2) is still peeked: JSON-RPC needs the method, and the
    // buffered size is re-checked against the cap. A declared length over the cap is not read.
    match content_length {
        Some(0) => return false,
        Some(n) if n > cap => return false,
        _ => {}
    }
    match configured {
        "mcp" | "a2a" => true,
        "auto" => !looks_llm(&path.to_ascii_lowercase()),
        _ => false,
    }
}

fn llm_flavour(path: &str) -> Proto {
    if path.contains("/messages") && !path.contains("/chat/") {
        Proto::LlmAnthropic
    } else {
        Proto::LlmOpenAi
    }
}

fn looks_llm(p: &str) -> bool {
    [
        "/chat/completions",
        "/completions",
        "/responses",
        "/embeddings",
        "/v1/messages",
        ":generatecontent",
        "/converse",
    ]
    .iter()
    .any(|m| p.contains(m))
}

pub fn detect(configured: &str, r: &ReqView) -> Proto {
    let p = r.path.to_ascii_lowercase();
    match configured {
        "mcp" => Proto::Mcp,
        "a2a" => Proto::A2a,
        "llm" => llm_flavour(&p),
        "http" => Proto::Http,
        _ => {
            if r.mcp_header || p.ends_with("/mcp") || p.contains("/mcp/") || p.ends_with("/sse") {
                Proto::Mcp
            } else if r.a2a_header || p.contains("/.well-known/agent") {
                Proto::A2a
            } else if looks_llm(&p) {
                llm_flavour(&p)
            } else if let Some(pr) = r.rpc_method.and_then(proto_of_rpc_method) {
                pr
            } else {
                Proto::Http
            }
        }
    }
}

/// JSON-RPC id of a single request (string/number only; batches and garbage -> null).
pub fn rpc_id(body: Option<&Value>) -> Value {
    match body.and_then(|b| b.get("id")) {
        Some(v @ (Value::String(_) | Value::Number(_))) => v.clone(),
        _ => Value::Null,
    }
}

pub fn rpc_method(body: Option<&Value>) -> Option<String> {
    body.and_then(|b| b.get("method"))
        .and_then(Value::as_str)
        .map(|m| crate::util::safe(m, 64))
}

/// MCP tools/call tool name, A2A has none.
pub fn tool_name(body: Option<&Value>) -> Option<String> {
    let b = body?;
    if b.get("method").and_then(Value::as_str) != Some("tools/call") {
        return None;
    }
    b.get("params")
        .and_then(|p| p.get("name"))
        .and_then(Value::as_str)
        .map(|n| crate::util::safe(n, 64))
}

pub struct Denial {
    pub status: u32,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

pub enum Why<'a> {
    Quarantined {
        reference: &'a str,
        reason: Option<&'a str>,
    },
    Unidentified,
    UntrustedToken,
}

pub fn deny(s: &Settings, proto: Proto, body: Option<&Value>, why: Why) -> Denial {
    let (title, code, reference, reason) = match why {
        Why::Quarantined { reference, reason } => (
            "Access suspended",
            "user_quarantined",
            Some(reference),
            reason,
        ),
        Why::Unidentified => (
            "User identity required",
            "user_identity_required",
            None,
            None,
        ),
        Why::UntrustedToken => (
            "User identity not trusted",
            "user_identity_invalid",
            None,
            None,
        ),
    };
    let message = match code {
        "user_identity_required" => "This AI service requires an identified end user.".to_string(),
        "user_identity_invalid" => "The end-user token could not be verified.".to_string(),
        _ => s.message.clone(),
    };
    let reason = if s.show_reason { reason } else { None };
    let contact = (!s.contact_url.is_empty()).then(|| s.contact_url.clone());
    let status = s.deny_status;

    let (ctype, body) = match proto {
        Proto::Mcp | Proto::A2a if !matches!(body, Some(Value::Array(_))) || body.is_none() => {
            let mut data = json!({ "code": code });
            if let Some(r) = reference {
                data["reference"] = json!(r);
            }
            if let Some(c) = &contact {
                data["contact"] = json!(c);
            }
            if let Some(r) = reason {
                data["reason"] = json!(r);
            }
            (
                "application/json",
                json!({ "jsonrpc": "2.0", "id": rpc_id(body), "error": { "code": -32001, "message": message, "data": data } }),
            )
        }
        Proto::LlmOpenAi => {
            let mut m = message.clone();
            if let Some(r) = reference {
                m = format!("{m} Reference: {r}");
            }
            (
                "application/json",
                json!({ "error": { "message": m, "type": "permission_error", "code": code, "param": null } }),
            )
        }
        Proto::LlmAnthropic => {
            let mut m = message.clone();
            if let Some(r) = reference {
                m = format!("{m} Reference: {r}");
            }
            (
                "application/json",
                json!({ "type": "error", "error": { "type": "permission_error", "message": m } }),
            )
        }
        _ => {
            let mut p = json!({
                "type": format!("urn:ai-user-quarantine:{code}"),
                "title": title, "status": status, "detail": message, "code": code
            });
            if let Some(r) = reference {
                p["reference"] = json!(r);
            }
            if let Some(c) = &contact {
                p["contact"] = json!(c);
            }
            if let Some(r) = reason {
                p["reason"] = json!(r);
            }
            ("application/problem+json", p)
        }
    };
    let bytes = body.to_string().into_bytes();
    let mut headers = vec![
        ("content-type".into(), ctype.into()),
        ("cache-control".into(), "no-store".into()),
        ("x-content-type-options".into(), "nosniff".into()),
        ("content-length".into(), bytes.len().to_string()),
    ];
    if let Some(v) = &s.config_error_header {
        headers.push((crate::CONFIG_ERROR_HEADER.into(), v.clone()));
    }
    Denial {
        status,
        headers,
        body: bytes,
    }
}
