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
    /// Structured payload for non-request events (registry_loaded, config_invalid).
    pub data: Option<Value>,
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
            "data": self.data,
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

/// Max users listed per bucket in a `registry_loaded` line (the counts are always exact).
pub const MAX_LISTED: usize = 20;

fn listed(keys: &[String], p: &dyn Fn(&str) -> String) -> Vec<String> {
    keys.iter().take(MAX_LISTED).map(|k| p(k)).collect()
}

/// Facts about the loaded registry document.
#[derive(Clone, Copy, Debug, Default)]
pub struct LoadInfo<'a> {
    pub entries: usize,
    pub releases: usize,
    pub skipped: usize,
    pub version: Option<&'a str>,
    pub etag: Option<&'a str>,
}

/// Audit line for an applied registry change. `p` pseudonymises a user key (or returns it as is
/// when `pseudonymizeUsers` is off). `etag` / `version` identify the source document.
pub fn registry_loaded(
    api: Option<String>,
    c: &crate::rules::RegChange,
    info: &LoadInfo,
    p: &dyn Fn(&str) -> String,
) -> Line {
    let LoadInfo {
        entries,
        releases,
        skipped,
        version,
        etag,
    } = *info;
    let data = json!({
        "first": c.first,
        "version": version.map(|v| safe(v, 64)),
        "etag": etag.map(|v| safe(v, 64)),
        "entries": entries,
        "releases": releases,
        "skipped": skipped,
        "addedCount": c.added.len(),
        "removedCount": c.removed.len(),
        "changedCount": c.changed.len(),
        "newReleasesCount": c.new_releases.len(),
        "added": listed(&c.added, p),
        "removed": listed(&c.removed, p),
        "changed": listed(&c.changed, p),
        "newReleases": listed(&c.new_releases, p),
        "truncated": c.added.len().max(c.removed.len()).max(c.changed.len()).max(c.new_releases.len()) > MAX_LISTED,
    });
    Line {
        event: "registry_loaded",
        api,
        data: Some(data),
        ..Default::default()
    }
}

/// Audit line for a refused registry document (the last known list stays in force).
pub fn registry_rejected(api: Option<String>, r: &crate::rules::RegistryReject) -> Line {
    Line {
        event: "registry_rejected",
        api,
        reason: Some(r.kind.to_string()),
        detail: Some(format!("{}; keeping last known list", r.detail)),
        ..Default::default()
    }
}

/// Start-up line listing invalid configuration values: field and reason code only, never the value.
/// None when the configuration is clean.
pub fn config_invalid(errs: &[crate::settings::ConfigError]) -> Option<Line> {
    if errs.is_empty() {
        return None;
    }
    let items: Vec<Value> = errs
        .iter()
        .take(MAX_LISTED)
        .map(|e| json!({"field": safe(&e.field, 80), "reason": e.reason}))
        .collect();
    Some(Line {
        event: "config_invalid",
        detail: Some(format!(
            "{} invalid value(s); documented fail behaviour applies",
            errs.len()
        )),
        data: Some(
            json!({"count": errs.len(), "errors": items, "truncated": errs.len() > MAX_LISTED}),
        ),
        ..Default::default()
    })
}
