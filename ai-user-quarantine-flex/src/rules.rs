// Copyright 2026 The ai-user-quarantine authors. Licensed under Apache-2.0.
//! Quarantine entries, O(1) indexed lookup, registry document parsing.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::util::{norm_id, norm_key, safe};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Source {
    Static,
    Registry,
    Auto,
}

impl Source {
    pub fn as_str(&self) -> &'static str {
        match self {
            Source::Static => "static",
            Source::Registry => "registry",
            Source::Auto => "auto",
        }
    }
}

/// Sentinel for an MCP request whose tool name could not be read (oversize / unparseable body).
pub const UNKNOWN_TOOL: &str = "\u{0}unknown-tool";

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Entry {
    /// Normalised '<alias>|<id>' or '*|<id>'.
    pub user: String,
    /// Normalised agent scope; empty = all.
    pub agents: Vec<String>,
    /// Agents/APIs where the user keeps working although the entry applies elsewhere (wins over `agents`).
    #[serde(default)]
    pub except_agents: Vec<String>,
    /// Graduated quarantine: only these MCP tools (lowercase); empty = everything.
    #[serde(default)]
    pub tools: Vec<String>,
    /// Epoch seconds; None = until removed.
    pub until: Option<i64>,
    pub reason: Option<String>,
    pub incident: Option<String>,
    pub source: Source,
}

pub const MAX_AGENTS_PER_ENTRY: usize = 100;

impl Entry {
    /// Returns the entry plus an optional warning. Errors only for unusable user keys.
    #[allow(clippy::too_many_arguments)] // one call site per config source; a struct would only rename them
    pub fn parse(
        user: &str,
        agents: &[String],
        tools: &[String],
        until: Option<&str>,
        reason: Option<String>,
        incident: Option<String>,
        source: Source,
        ci: bool,
    ) -> Result<(Entry, Option<String>), String> {
        let key = norm_key(user, ci);
        let (alias, id) = match key.split_once('|') {
            Some((a, i)) if !a.is_empty() && !i.is_empty() => (a.to_string(), i.to_string()),
            _ => {
                return Err(format!(
                    "quarantine entry '{}' must be '<alias>|<id>' or '*|<id>'",
                    safe(user, 64)
                ))
            }
        };
        let mut warn = None;
        let until = match until.map(str::trim).filter(|s| !s.is_empty()) {
            None => None,
            Some(t) => match DateTime::parse_from_rfc3339(t) {
                Ok(d) => Some(d.with_timezone(&Utc).timestamp()),
                Err(_) => {
                    // Fail SAFE: an unreadable end date keeps the user quarantined.
                    warn = Some(format!(
                        "entry '{}': invalid 'until' '{}', treated as indefinite",
                        safe(user, 64),
                        safe(t, 40)
                    ));
                    None
                }
            },
        };
        let agents: Vec<String> = agents
            .iter()
            .take(MAX_AGENTS_PER_ENTRY)
            .map(|a| norm_id(a, true))
            .filter(|a| !a.is_empty())
            .collect();
        let tools: Vec<String> = tools
            .iter()
            .take(MAX_AGENTS_PER_ENTRY)
            .map(|t| norm_id(t, true))
            .filter(|t| !t.is_empty())
            .collect();
        Ok((
            Entry {
                user: format!("{alias}|{id}"),
                agents,
                except_agents: Vec::new(),
                tools,
                until,
                reason: reason.map(|r| safe(&r, 200)).filter(|r| !r.is_empty()),
                incident: incident.map(|r| safe(&r, 64)).filter(|r| !r.is_empty()),
                source,
            },
            warn,
        ))
    }

    /// Builder: add exceptions (normalised like `agents`).
    pub fn with_except(mut self, except: &[String]) -> Entry {
        self.except_agents = except
            .iter()
            .take(MAX_AGENTS_PER_ENTRY)
            .map(|a| norm_id(a, true))
            .filter(|a| !a.is_empty())
            .collect();
        self
    }

    pub fn active_at(&self, now: DateTime<Utc>) -> bool {
        self.until.is_none_or(|u| now.timestamp() < u)
    }

    /// `ctx_agents` / `tool` are already normalised (lowercase). `tool == UNKNOWN_TOOL` means an
    /// MCP request whose body could not be inspected: tool-scoped entries fail closed.
    pub fn applies_to(&self, ctx_agents: &[String], tool: Option<&str>) -> bool {
        if self
            .except_agents
            .iter()
            .any(|a| ctx_agents.iter().any(|c| c == a))
        {
            return false;
        }
        let agent_ok = self.agents.is_empty()
            || self
                .agents
                .iter()
                .any(|a| ctx_agents.iter().any(|c| c == a));
        let tool_ok = self.tools.is_empty()
            || tool.is_some_and(|t| t == UNKNOWN_TOOL || self.tools.iter().any(|x| x == t));
        agent_ok && tool_ok
    }
}

/// Index: exact '<alias>|<id>' and any-issuer '<id>' buckets.
#[derive(Clone, Debug, Default)]
pub struct RuleSet {
    by_key: HashMap<String, Vec<Entry>>,
    by_any: HashMap<String, Vec<Entry>>,
    len: usize,
}

impl RuleSet {
    pub fn insert(&mut self, e: Entry) {
        self.len += 1;
        if let Some(id) = e.user.strip_prefix("*|") {
            self.by_any.entry(id.to_string()).or_default().push(e);
        } else {
            self.by_key.entry(e.user.clone()).or_default().push(e);
        }
    }

    pub fn len(&self) -> usize {
        self.len
    }

    #[allow(dead_code)] // pairs with len() (clippy::len_without_is_empty)
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// First active entry for this user that applies to one of the context agents.
    pub fn find(
        &self,
        key: &str,
        id: &str,
        ctx_agents: &[String],
        tool: Option<&str>,
        now: DateTime<Utc>,
    ) -> Option<&Entry> {
        fn pick<'a>(
            v: Option<&'a Vec<Entry>>,
            ctx: &[String],
            tool: Option<&str>,
            now: DateTime<Utc>,
        ) -> Option<&'a Entry> {
            v?.iter()
                .find(|e| e.active_at(now) && e.applies_to(ctx, tool))
        }
        pick(self.by_key.get(key), ctx_agents, tool, now)
            .or_else(|| pick(self.by_any.get(id), ctx_agents, tool, now))
    }
}

pub const MAX_REGISTRY_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_REGISTRY_ENTRIES: usize = 50_000;

#[derive(Debug, Default)]
pub struct RegistryDoc {
    pub rules: RuleSet,
    pub releases: Vec<String>,
    pub skipped: usize,
    /// Optional `version` field of the document (informational, never a change trigger).
    pub version: Option<String>,
    /// user key -> fingerprint of that user's entries (for change detection, no entry content kept).
    pub index: BTreeMap<String, u64>,
}

/// Why a registry document was refused (the last known list stays in force).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistryReject {
    /// `oversize`, `malformed_json` or `no_entries_array`.
    pub kind: &'static str,
    pub detail: String,
}

impl std::fmt::Display for RegistryReject {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.kind, self.detail)
    }
}

fn fingerprint(s: &str) -> u64 {
    let h = Sha256::digest(s.as_bytes());
    u64::from_be_bytes([h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]])
}

/// Parse the registry document. A malformed document is an error (caller keeps last-known-good).
pub fn parse_registry(bytes: &[u8], ci: bool) -> Result<RegistryDoc, RegistryReject> {
    if bytes.len() > MAX_REGISTRY_BYTES {
        return Err(RegistryReject {
            kind: "oversize",
            detail: format!("{} bytes, limit {MAX_REGISTRY_BYTES}", bytes.len()),
        });
    }
    let v: Value = serde_json::from_slice(bytes).map_err(|e| RegistryReject {
        kind: "malformed_json",
        detail: safe(&e.to_string(), 120),
    })?;
    let entries = v
        .get("entries")
        .and_then(Value::as_array)
        .ok_or_else(|| RegistryReject {
            kind: "no_entries_array",
            detail: "document has no 'entries' array".into(),
        })?;
    let mut doc = RegistryDoc::default();
    for (i, e) in entries.iter().enumerate() {
        if i >= MAX_REGISTRY_ENTRIES {
            doc.skipped += entries.len() - i;
            break;
        }
        let user = match e.get("user").and_then(Value::as_str) {
            Some(u) => u,
            None => {
                doc.skipped += 1;
                continue;
            }
        };
        let agents: Vec<String> = e
            .get("agents")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default();
        let except: Vec<String> = e
            .get("exceptAgents")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default();
        let tools: Vec<String> = e
            .get("tools")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default();
        let s = |k: &str| e.get(k).and_then(Value::as_str).map(String::from);
        match Entry::parse(
            user,
            &agents,
            &tools,
            s("until").as_deref(),
            s("reason"),
            s("incident"),
            Source::Registry,
            ci,
        ) {
            Ok((entry, _)) => {
                let entry = entry.with_except(&except);
                let fp = serde_json::to_string(&entry).unwrap_or_default();
                let slot = doc.index.entry(entry.user.clone()).or_insert(0);
                *slot ^= fingerprint(&fp); // order-independent per user
                doc.rules.insert(entry);
            }
            Err(_) => doc.skipped += 1,
        }
    }
    if let Some(rel) = v.get("releases").and_then(Value::as_array) {
        doc.releases = rel
            .iter()
            .filter_map(Value::as_str)
            .take(MAX_REGISTRY_ENTRIES)
            .map(|k| norm_key(k, ci))
            .filter(|k| k.contains('|'))
            .collect();
    }
    doc.version = v
        .get("version")
        .and_then(|x| match x {
            Value::String(t) => Some(safe(t, 64)),
            Value::Number(n) => Some(n.to_string()),
            _ => None,
        })
        .filter(|t| !t.is_empty());
    Ok(doc)
}

/// What the gateway knew about the registry after the last successful load.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RegSnapshot {
    pub index: BTreeMap<String, u64>,
    pub releases: BTreeSet<String>,
}

impl RegSnapshot {
    pub fn of(doc: &RegistryDoc) -> RegSnapshot {
        RegSnapshot {
            index: doc.index.clone(),
            releases: doc.releases.iter().cloned().collect(),
        }
    }
}

impl RegSnapshot {
    /// Stable signature, used to log a change once per policy instance instead of once per worker.
    pub fn signature(&self) -> String {
        let mut h = Sha256::new();
        for (k, v) in &self.index {
            h.update(k.as_bytes());
            h.update(v.to_be_bytes());
        }
        h.update(b"|releases|");
        for r in &self.releases {
            h.update(r.as_bytes());
            h.update([0u8]);
        }
        h.finalize()
            .iter()
            .take(12)
            .map(|b| format!("{b:02x}"))
            .collect()
    }
}

/// Difference between two registry loads (user keys, not yet pseudonymised).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RegChange {
    pub first: bool,
    pub added: Vec<String>,
    pub removed: Vec<String>,
    pub changed: Vec<String>,
    pub new_releases: Vec<String>,
}

/// `None` when nothing changed (nothing is logged). The first load always counts as a change.
/// `version` / `ETag` never trigger on their own (a server may rotate them without a content change).
pub fn diff_registry(prev: Option<&RegSnapshot>, next: &RegSnapshot) -> Option<RegChange> {
    let Some(prev) = prev else {
        return Some(RegChange {
            first: true,
            added: next.index.keys().cloned().collect(),
            new_releases: next.releases.iter().cloned().collect(),
            ..Default::default()
        });
    };
    if prev == next {
        return None;
    }
    Some(RegChange {
        first: false,
        added: next
            .index
            .keys()
            .filter(|k| !prev.index.contains_key(*k))
            .cloned()
            .collect(),
        removed: prev
            .index
            .keys()
            .filter(|k| !next.index.contains_key(*k))
            .cloned()
            .collect(),
        changed: next
            .index
            .iter()
            .filter(|(k, v)| prev.index.get(*k).is_some_and(|p| p != *v))
            .map(|(k, _)| k.clone())
            .collect(),
        new_releases: next.releases.difference(&prev.releases).cloned().collect(),
    })
}

/// Stored in the gateway-local shared data store for automatic quarantines.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AutoEntry {
    pub until: i64,
    pub agents: Vec<String>,
    pub reference: String,
}

impl AutoEntry {
    pub fn to_entry(&self, user: &str) -> Entry {
        Entry {
            user: user.to_string(),
            agents: self.agents.clone(),
            except_agents: Vec::new(),
            tools: Vec::new(),
            until: Some(self.until),
            reason: Some("automatic: strike threshold reached".into()),
            incident: Some(self.reference.clone()),
            source: Source::Auto,
        }
    }
}
