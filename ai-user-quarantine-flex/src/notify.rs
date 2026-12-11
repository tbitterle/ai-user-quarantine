// Copyright 2026 The ai-user-quarantine authors. Licensed under Apache-2.0.
//! Notification events: bounded queue, per-(event,user) de-duplication, payload formats.
//! Sending happens in the background task (never on the request path).

use std::collections::{HashMap, VecDeque};

use serde_json::{json, Value};

use crate::util::safe;

pub const MAX_QUEUE: usize = 200;
pub const MAX_DEDUP: usize = 10_000;

#[derive(Clone, Debug, PartialEq)]
pub struct Event {
    pub kind: &'static str,
    pub user: String,
    pub user_key: Option<String>,
    pub idp: Option<String>,
    pub agent: Option<String>,
    pub api: Option<String>,
    pub reference: Option<String>,
    pub detail: Option<String>,
    pub ts: i64,
}

#[derive(Default, Debug)]
pub struct Outbox {
    pub queue: VecDeque<Event>,
    last: HashMap<String, i64>,
    pub dropped: u64,
    pub suppressed: u64,
}

impl Outbox {
    /// Returns true if queued.
    pub fn push(&mut self, e: Event, dedup_s: i64) -> bool {
        let k = format!("{}|{}|{}", e.kind, e.user, e.agent.as_deref().unwrap_or(""));
        if let Some(t) = self.last.get(&k) {
            if dedup_s > 0 && e.ts - t < dedup_s {
                self.suppressed += 1;
                return false;
            }
        }
        if self.last.len() >= MAX_DEDUP {
            // Bounded memory under user-id flooding: forget the oldest half.
            let cutoff = e.ts - dedup_s;
            self.last.retain(|_, t| *t >= cutoff);
            if self.last.len() >= MAX_DEDUP {
                self.last.clear();
            }
        }
        self.last.insert(k, e.ts);
        if self.queue.len() >= MAX_QUEUE {
            self.queue.pop_front();
            self.dropped += 1;
        }
        self.queue.push_back(e);
        true
    }
}

fn title(kind: &str) -> &'static str {
    match kind {
        "blocked" => "Quarantined user blocked",
        "monitor" => "Quarantined user seen (monitor mode, not blocked)",
        "strike" => "User reached the strike threshold",
        "autoQuarantine" => "User automatically quarantined",
        "registryStale" => "Quarantine registry unreachable (last known list still enforced)",
        _ => "AI user quarantine event",
    }
}

pub fn payload(format: &str, e: &Event) -> Value {
    let who = e.user_key.as_deref().unwrap_or(&e.user);
    let line =
        |k: &str, v: &Option<String>| v.as_deref().map(|x| format!("*{k}:* {}", safe(x, 200)));
    let facts: Vec<String> = [
        Some(format!("*User:* {}", safe(who, 120))),
        line("IdP", &e.idp),
        line("Agent", &e.agent),
        line("API", &e.api),
        line("Reference", &e.reference),
        line("Detail", &e.detail),
    ]
    .into_iter()
    .flatten()
    .collect();
    match format {
        "slack" => json!({
            "text": format!("{}: {}", title(e.kind), safe(who, 120)),
            "blocks": [
                { "type": "header", "text": { "type": "plain_text", "text": title(e.kind) } },
                { "type": "section", "text": { "type": "mrkdwn", "text": facts.join("\n") } }
            ]
        }),
        "teams" => json!({
            "type": "message",
            "attachments": [{
                "contentType": "application/vnd.microsoft.card.adaptive",
                "content": {
                    "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                    "type": "AdaptiveCard", "version": "1.4",
                    "body": [
                        { "type": "TextBlock", "size": "Medium", "weight": "Bolder", "text": title(e.kind) },
                        { "type": "TextBlock", "wrap": true, "text": facts.join("\n\n").replace('*', "**") }
                    ]
                }
            }]
        }),
        _ => json!({
            "schema": "uq.event.v1",
            "event": e.kind,
            "title": title(e.kind),
            "user": e.user,
            "userKey": e.user_key,
            "idp": e.idp,
            "agent": e.agent,
            "api": e.api,
            "reference": e.reference,
            "detail": e.detail,
            "ts": e.ts,
        }),
    }
}
