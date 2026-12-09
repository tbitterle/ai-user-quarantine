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
    pub fn is_rpc(&self) -> bool {
        matches!(self, Proto::Mcp | Proto::A2a)
    }
}

pub struct ReqView<'a> {
    pub path: &'a str,
    pub mcp_header: bool,
    pub a2a_header: bool,
}

fn llm_flavour(path: &str) -> Proto {
    if path.contains("/messages") && !path.contains("/chat/") {
        Proto::LlmAnthropic
    } else {
        Proto::LlmOpenAi
    }
}

fn looks_llm(p: &str) -> bool {
    ["/chat/completions", "/completions", "/responses", "/embeddings", "/v1/messages", ":generatecontent", "/converse"]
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
    body.and_then(|b| b.get("method")).and_then(Value::as_str).map(|m| crate::util::safe(m, 64))
}

/// MCP tools/call tool name, A2A has none.
pub fn tool_name(body: Option<&Value>) -> Option<String> {
    let b = body?;
    if b.get("method").and_then(Value::as_str) != Some("tools/call") {
        return None;
    }
    b.get("params").and_then(|p| p.get("name")).and_then(Value::as_str).map(|n| crate::util::safe(n, 64))
}

pub struct Denial {
    pub status: u32,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

pub enum Why<'a> {
    Quarantined { reference: &'a str, reason: Option<&'a str> },
    Unidentified,
    UntrustedToken,
}

pub fn deny(s: &Settings, proto: Proto, body: Option<&Value>, why: Why) -> Denial {
    let (title, code, reference, reason) = match why {
        Why::Quarantined { reference, reason } => ("Access suspended", "user_quarantined", Some(reference), reason),
        Why::Unidentified => ("User identity required", "user_identity_required", None, None),
        Why::UntrustedToken => ("User identity not trusted", "user_identity_invalid", None, None),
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
            if let Some(r) = reference { data["reference"] = json!(r); }
            if let Some(c) = &contact { data["contact"] = json!(c); }
            if let Some(r) = reason { data["reason"] = json!(r); }
            (
                "application/json",
                json!({ "jsonrpc": "2.0", "id": rpc_id(body), "error": { "code": -32001, "message": message, "data": data } }),
            )
        }
        Proto::LlmOpenAi => {
            let mut m = message.clone();
            if let Some(r) = reference { m = format!("{m} Reference: {r}"); }
            ("application/json", json!({ "error": { "message": m, "type": "permission_error", "code": code, "param": null } }))
        }
        Proto::LlmAnthropic => {
            let mut m = message.clone();
            if let Some(r) = reference { m = format!("{m} Reference: {r}"); }
            ("application/json", json!({ "type": "error", "error": { "type": "permission_error", "message": m } }))
        }
        _ => {
            let mut p = json!({
                "type": format!("urn:ai-user-quarantine:{code}"),
                "title": title, "status": status, "detail": message, "code": code
            });
            if let Some(r) = reference { p["reference"] = json!(r); }
            if let Some(c) = &contact { p["contact"] = json!(c); }
            if let Some(r) = reason { p["reason"] = json!(r); }
            ("application/problem+json", p)
        }
    };
    let bytes = body.to_string().into_bytes();
    Denial {
        status,
        headers: vec![
            ("content-type".into(), ctype.into()),
            ("cache-control".into(), "no-store".into()),
            ("x-content-type-options".into(), "nosniff".into()),
            ("content-length".into(), bytes.len().to_string()),
        ],
        body: bytes,
    }
}
