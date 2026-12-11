// Copyright 2026 The ai-user-quarantine authors. Licensed under Apache-2.0.
//! Pseudonymised, structured audit lines ("uq.v1"). One schema for every API instance, so a
//! single Log Search / SIEM query on `user` returns the user's activity across all agents,
//! MCP servers, LLM routes and APIs. No bodies, tokens or query strings are ever logged.

use hmac::{Hmac, Mac};
use serde_json::{json, Value};
use sha2::Sha256;

use crate::util::safe;

pub const SCHEMA: &str = "uq.v1";
pub const LOG_PREFIX: &str = "[ai-user-quarantine]";

/// 'p:' + first 16 bytes (hex) of HMAC-SHA256(salt, key). Stable across instances with the same salt.
pub fn pseudonym(salt: &str, key: &str) -> String {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(salt.as_bytes())
        .expect("hmac accepts any key length");
    mac.update(key.as_bytes());
    let out = mac.finalize().into_bytes();
    let hex: String = out.iter().take(16).map(|b| format!("{b:02x}")).collect();
    format!("p:{hex}")
}

/// Short, user-facing reference derived from the pseudonym (lets the service desk find the
/// audit trail without exposing the identity).
pub fn reference(pseudo: &str) -> String {
    let h = pseudo.trim_start_matches("p:");
    format!("UQ-{}", &h[..h.len().min(12)].to_ascii_uppercase())
}

#[derive(Default, Clone, Debug)]
pub struct Line {
    pub event: &'static str,
    pub user: Option<String>,
    pub idp: Option<String>,
    pub id_source: Option<&'static str>,
    pub agent: Option<String>,
    pub client_id: Option<String>,
    pub api: Option<String>,
    pub proto: Option<&'static str>,
    pub method: Option<String>,
    pub path: Option<String>,
    pub rpc: Option<String>,
    pub tool: Option<String>,
    pub status: Option<u32>,
    pub rule: Option<&'static str>,
    pub reference: Option<String>,
    pub reason: Option<String>,
    pub corr: Option<String>,
    pub trace: Option<String>,
    pub mode: Option<&'static str>,
    pub detail: Option<String>,
}

impl Line {
    pub fn to_json(&self) -> Value {
        let s = |v: &Option<String>, n: usize| v.as_deref().map(|x| safe(x, n));
        let mut o = json!({
            "v": SCHEMA,
            "event": self.event,
            "user": s(&self.user, 80),
            "idp": s(&self.idp, 40),
            "idSource": self.id_source,
            "agent": s(&self.agent, 128),
            "clientId": s(&self.client_id, 128),
            "api": s(&self.api, 128),
            "proto": self.proto,
            "method": s(&self.method, 10),
            "path": s(&self.path, 200),
            "rpc": s(&self.rpc, 64),
            "tool": s(&self.tool, 64),
            "status": self.status,
            "rule": self.rule,
            "ref": s(&self.reference, 64),
            "reason": s(&self.reason, 200),
            "corr": s(&self.corr, 128),
            "trace": s(&self.trace, 128),
            "mode": self.mode,
            "detail": s(&self.detail, 200),
        });
        if let Some(m) = o.as_object_mut() {
            m.retain(|_, v| !v.is_null());
        }
        o
    }

    /// serde_json escapes CR/LF/quotes, so a crafted claim cannot forge extra log lines.
    pub fn render(&self) -> String {
        format!("{LOG_PREFIX} {}", self.to_json())
    }
}
