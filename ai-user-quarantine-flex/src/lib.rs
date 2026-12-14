// Copyright 2026 The ai-user-quarantine authors. Licensed under Apache-2.0.
// Community policy published via p4a.ai. NOT a MuleSoft product, NOT supported by MuleSoft.
//! # AI User Quarantine
//!
//! Blocks an individual END USER (not the whole agent) on agents (A2A), MCP servers, LLM routes
//! and APIs behind Omni Gateway.
//!
//! * Identity: claims from a preceding authentication policy, a bound or self-verified bearer
//!   JWT (any OIDC IdP via issuer profiles), or an allow-listed trusted header.
//! * Lists: static config, a background-polled registry (fail static), automatic strike-based
//!   quarantine stored in the gateway-local shared store (visible to every API instance on
//!   the replica that runs this policy).
//! * Scope: per agent / client / API instance, globally, or only for selected MCP tools.
//! * Denials are protocol-aware (JSON-RPC for MCP/A2A, OpenAI/Anthropic error objects for LLM,
//!   problem+json for REST). Upstream is never called for a blocked user.
//! * Audit: one pseudonymised "uq.v1" line per decision; optional per-call trail.
//! * Notifications: queued, de-duplicated, sent from a background task (never on the request path).

pub(crate) mod audit;
pub(crate) mod deny;
mod generated;
pub(crate) mod identity;
pub(crate) mod notify;
pub(crate) mod rules;
pub(crate) mod settings;
pub(crate) mod strikes;
pub(crate) mod util;

#[cfg(test)]
mod tests;

use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::time::Duration;

use anyhow::{anyhow, Result};
use chrono::{DateTime, Utc};
use pdk::authentication::{Authentication, AuthenticationData, AuthenticationHandler};
use pdk::data_storage::{DataStorage, DataStorageBuilder, LocalDataStorage, StoreMode};
use pdk::hl::timer::{Clock, Timer};
use pdk::hl::*;
use pdk::jwt::model::{SigningAlgorithm, SigningKeyLength};
use pdk::jwt::SignatureValidator;
use pdk::logger;
use pdk::metadata::Metadata;
use pdk::policy_violation::PolicyViolations;
use serde_json::Value;

use crate::audit::Line;
use crate::deny::{ReqView, Why};
use crate::generated::config::Config;
use crate::identity::Identity;
use crate::notify::{Event, Outbox};
use crate::rules::{AutoEntry, Entry, RuleSet};
use crate::settings::{AuditMode, IdSource, Raw, RawEntry, RawProfile, Settings};
use crate::strikes::{StrikeOutcome, StrikeState};
use crate::util::{norm_id, path_only};

pub(crate) const CONFIG_ERROR_HEADER: &str = "x-p4a-config-error";
const MAX_RPC_BODY: usize = 256 * 1024;
const MAX_NOTIFY_PER_TICK: usize = 20;

pub(crate) struct Shared {
    s: Settings,
    api: Option<String>,
    /// Name of this policy binding: scopes the once-per-instance registry log claim.
    policy_name: String,
    api_ids: Vec<String>,
    registry: RefCell<RuleSet>,
    registry_ok_at: Cell<Option<i64>>,
    /// What the last successful registry load contained (change detection for the audit line).
    registry_snap: RefCell<Option<rules::RegSnapshot>>,
    /// Signature of the last refused document (log each distinct problem once, not every poll).
    registry_rejected: RefCell<Option<String>>,
    started_at: i64,
    outbox: RefCell<Outbox>,
    verifiers: Vec<(String, SignatureValidator)>,
}

/// Request snapshot (headers + optional small JSON-RPC body).
struct Req {
    method: String,
    path: String,
    auth_header: Option<String>,
    user_header: Option<String>,
    mcp_header: bool,
    a2a_header: bool,
    corr: Option<String>,
    trace: Option<String>,
    body: Option<Value>,
}

/// Carried from request to response filter.
#[derive(Clone, Default)]
pub struct Ctx {
    id: Option<Identity>,
    pseudo: String,
    scope_agents: Vec<String>,
    proto: &'static str,
    method: String,
    path: String,
    rpc: Option<String>,
    tool: Option<String>,
    corr: Option<String>,
    trace: Option<String>,
    client_id: Option<String>,
}

fn now_of(timer: &Timer) -> DateTime<Utc> {
    timer.now().into()
}

fn read_req<H: HeadersHandler + ?Sized>(h: &H, s: &Settings) -> Req {
    let corr = h
        .header("x-correlation-id")
        .or_else(|| h.header("x-request-id"))
        .or_else(|| h.header("x-ms-client-request-id"));
    Req {
        method: h.header(":method").unwrap_or_default(),
        path: h.header(":path").unwrap_or_default(),
        auth_header: h.header(&s.jwt_header),
        user_header: s.trusted_user_header.as_deref().and_then(|n| h.header(n)),
        mcp_header: h.header("mcp-protocol-version").is_some()
            || h.header("mcp-session-id").is_some(),
        a2a_header: h.header("a2a-version").is_some(),
        corr,
        trace: h.header("traceparent"),
        body: None,
    }
}

fn auth_claims(a: &AuthenticationData) -> Option<Value> {
    let v = serde_json::to_value(&a.properties).ok()?;
    // Some authentication policies nest the claims; accept both shapes.
    let candidates = [v.get("claims").cloned(), Some(v.clone())];
    candidates
        .into_iter()
        .flatten()
        .find(|c| c.is_object() && c.as_object().is_some_and(|o| !o.is_empty()))
}

fn verify(sh: &Shared, token: &str, payload: &Value, now: i64) -> Result<(), &'static str> {
    let iss = payload
        .get("iss")
        .and_then(Value::as_str)
        .ok_or("jwt_no_iss")?;
    let (_, v) = sh
        .verifiers
        .iter()
        .find(|(i, _)| i == iss)
        .ok_or("jwt_no_key_for_issuer")?;
    let claims = v
        .validate(token.to_string())
        .map_err(|_| "jwt_bad_signature")?;
    let _ = claims;
    if !identity::time_valid(payload, now) {
        return Err("jwt_expired_or_not_yet_valid");
    }
    Ok(())
}

/// Resolve the end user. Returns the identity or the reason none could be trusted.
fn resolve(
    sh: &Shared,
    auth: Option<&AuthenticationData>,
    r: &Req,
    now: i64,
) -> Result<Identity, &'static str> {
    let s = &sh.s;
    let mut why: &'static str = "no_identity";
    for src in &s.sources {
        match src {
            IdSource::Authentication => {
                if let Some(c) = auth.and_then(auth_claims) {
                    match identity::from_claims(s, &c, "authentication") {
                        Ok(id) => return Ok(id),
                        Err(e) => why = e,
                    }
                }
            }
            IdSource::Jwt => {
                let Some(tok) = r.auth_header.as_deref().and_then(identity::bearer) else {
                    continue;
                };
                let Some((_h, payload)) = identity::decode_unverified(tok) else {
                    why = "jwt_malformed";
                    continue;
                };
                let trusted = if s.jwt_verify {
                    verify(sh, tok, &payload, now).map(|_| "jwt-verified")
                } else {
                    match auth {
                        Some(a)
                            if identity::bound_to_auth(
                                &payload,
                                a.principal.as_deref(),
                                a.client_id.as_deref(),
                            ) =>
                        {
                            Ok("jwt-bound")
                        }
                        Some(_) => Err("jwt_not_bound_to_authentication"),
                        None => Err("jwt_unauthenticated_request"),
                    }
                };
                match trusted.and_then(|src| identity::from_claims(s, &payload, src)) {
                    Ok(id) => return Ok(id),
                    Err(e) => why = e,
                }
            }
            IdSource::Header => {
                let Some(v) = r.user_header.as_deref() else {
                    continue;
                };
                // Local Mode JWT Validation may not fill client_id; the verified claims still name the client.
                let mut cids: Vec<String> = Vec::new();
                if let Some(a) = auth {
                    cids.extend(a.client_id.clone());
                    if let Some(c) = auth_claims(a) {
                        for k in ["azp", "appid", "client_id", "cid"] {
                            cids.extend(identity::claim(&c, k));
                        }
                    }
                }
                match identity::from_header(s, v, &cids) {
                    Ok(id) => return Ok(id),
                    Err(e) => why = e,
                }
            }
        }
    }
    Err(why)
}

fn ctx_agents(sh: &Shared, id: Option<&Identity>, client_id: Option<&str>) -> Vec<String> {
    let mut v: Vec<String> = id.map(|i| i.agents.clone()).unwrap_or_default();
    if let Some(c) = client_id {
        let c = norm_id(c, true);
        if !c.is_empty() && !v.contains(&c) {
            v.push(c);
        }
    }
    for a in &sh.api_ids {
        if !v.contains(a) {
            v.push(a.clone());
        }
    }
    v
}

fn emit(sh: &Shared, line: Line) {
    if sh.s.audit != AuditMode::Off {
        logger::info!("{}", line.render());
    }
}

fn queue(
    sh: &Shared,
    kind: &'static str,
    ctx: &Ctx,
    reference: Option<String>,
    detail: Option<String>,
    ts: i64,
) {
    if !sh.s.notify_on(kind) {
        return;
    }
    let e = Event {
        kind,
        user: ctx.pseudo.clone(),
        user_key: if sh.s.notify.include_user_id {
            ctx.id.as_ref().map(|i| i.key.clone())
        } else {
            None
        },
        idp: ctx.id.as_ref().map(|i| i.alias.clone()),
        agent: ctx.scope_agents.first().cloned(),
        api: sh.api.clone(),
        reference,
        detail,
        ts,
    };
    sh.outbox.borrow_mut().push(e, sh.s.notify.dedup_s);
}

fn base_line(sh: &Shared, event: &'static str, ctx: &Ctx) -> Line {
    Line {
        event,
        user: (!ctx.pseudo.is_empty()).then(|| ctx.pseudo.clone()),
        idp: ctx.id.as_ref().map(|i| i.alias.clone()),
        id_source: ctx.id.as_ref().map(|i| i.source),
        agent: ctx.scope_agents.first().cloned(),
        client_id: ctx.client_id.clone(),
        api: sh.api.clone(),
        proto: Some(ctx.proto),
        method: Some(ctx.method.clone()),
        path: Some(ctx.path.clone()),
        rpc: ctx.rpc.clone(),
        tool: ctx.tool.clone(),
        corr: ctx.corr.clone(),
        trace: ctx.trace.clone(),
        mode: Some(if sh.s.enforce { "enforce" } else { "monitor" }),
        ..Default::default()
    }
}

fn pseudo_of(sh: &Shared, id: &Identity) -> String {
    if sh.s.pseudonymize {
        audit::pseudonym(&sh.s.salt, &id.key)
    } else {
        id.key.clone()
    }
}

async fn lookup_auto(store: &LocalDataStorage, key: &str) -> Option<AutoEntry> {
    match store.get::<AutoEntry>(&format!("auto:{key}")).await {
        Ok(Some((e, _cas))) => Some(e),
        _ => None,
    }
}

#[allow(clippy::large_enum_variant)] // short-lived per request, never stored
enum Outcome {
    Pass(Ctx),
    Deny(Response),
}

fn to_response(d: deny::Denial) -> Response {
    Response::new(d.status)
        .with_headers(d.headers)
        .with_body(d.body)
}

async fn decide(
    sh: &Shared,
    auth: Option<AuthenticationData>,
    r: Req,
    now: DateTime<Utc>,
    store: &LocalDataStorage,
    pv: &PolicyViolations,
) -> Outcome {
    let s = &sh.s;
    let method_hint = r
        .body
        .as_ref()
        .and_then(|b| b.get("method"))
        .and_then(Value::as_str)
        .map(str::to_string);
    let proto = deny::detect(
        &s.protocol,
        &ReqView {
            path: &r.path,
            mcp_header: r.mcp_header,
            a2a_header: r.a2a_header,
            rpc_method: method_hint.as_deref(),
        },
    );
    let client_id = auth.as_ref().and_then(|a| a.client_id.clone());
    let resolved = resolve(sh, auth.as_ref(), &r, now.timestamp());
    let id = resolved.as_ref().ok().cloned();
    let tool = deny::tool_name(r.body.as_ref()).map(|t| norm_id(&t, true));
    // Fail closed for tool-scoped entries when an MCP POST body could not be inspected
    // (over the cap, unparseable): an oversized body must not slip past a tool quarantine.
    let match_tool = if tool.is_none()
        && proto == deny::Proto::Mcp
        && r.body.is_none()
        && r.method.eq_ignore_ascii_case("POST")
    {
        Some(rules::UNKNOWN_TOOL.to_string())
    } else {
        tool.clone()
    };
    let mut ctx = Ctx {
        pseudo: id.as_ref().map(|i| pseudo_of(sh, i)).unwrap_or_default(),
        scope_agents: ctx_agents(sh, id.as_ref(), client_id.as_deref()),
        proto: proto.as_str(),
        method: util::safe(&r.method, 10),
        path: path_only(&r.path),
        rpc: deny::rpc_method(r.body.as_ref()),
        tool: tool.clone(),
        corr: r.corr.clone(),
        trace: r.trace.clone(),
        client_id: client_id.clone(),
        id,
    };

    let Some(idn) = ctx.id.clone() else {
        let why = *resolved.as_ref().err().unwrap_or(&"no_identity");
        // Hardening: a token was presented but could not be trusted. Never downgrade that to
        // "unidentified + allow": a quarantined user could otherwise escape with a broken token.
        let untrusted = why.starts_with("jwt_")
            || why == "unknown_issuer"
            || why == "no_user_claim"
            || why == "invalid_user_claim";
        if untrusted && s.deny_untrusted_token {
            let mut l = base_line(
                sh,
                if s.enforce {
                    "untrusted_token_blocked"
                } else {
                    "untrusted_token_monitor"
                },
                &ctx,
            );
            l.detail = Some(why.to_string());
            emit(sh, l);
            if s.enforce {
                if pv.policy_violation().is_none() {
                    pv.generate_policy_violation();
                }
                return Outcome::Deny(to_response(deny::deny(
                    s,
                    proto,
                    r.body.as_ref(),
                    Why::UntrustedToken,
                )));
            }
            return Outcome::Pass(ctx);
        }
        if s.deny_unidentified {
            let mut l = base_line(
                sh,
                if s.enforce {
                    "unidentified_blocked"
                } else {
                    "unidentified_monitor"
                },
                &ctx,
            );
            l.detail = Some(why.to_string());
            emit(sh, l);
            if s.enforce {
                if pv.policy_violation().is_none() {
                    pv.generate_policy_violation();
                }
                return Outcome::Deny(to_response(deny::deny(
                    s,
                    proto,
                    r.body.as_ref(),
                    Why::Unidentified,
                )));
            }
        } else if s.audit == AuditMode::All {
            let mut l = base_line(sh, "unidentified_allowed", &ctx);
            l.detail = Some(why.to_string());
            emit(sh, l);
        }
        return Outcome::Pass(ctx);
    };

    // Static > registry > automatic. Any active, applicable entry blocks.
    let hit: Option<Entry> = s
        .static_rules
        .find(
            &idn.key,
            &idn.id,
            &ctx.scope_agents,
            match_tool.as_deref(),
            now,
        )
        .cloned()
        .or_else(|| {
            sh.registry
                .borrow()
                .find(
                    &idn.key,
                    &idn.id,
                    &ctx.scope_agents,
                    match_tool.as_deref(),
                    now,
                )
                .cloned()
        });
    let hit = match hit {
        Some(h) => Some(h),
        None => lookup_auto(store, &idn.key)
            .await
            .map(|a| a.to_entry(&idn.key))
            .filter(|e| e.active_at(now) && e.applies_to(&ctx.scope_agents, match_tool.as_deref()))
            // protectedAgents (e.g. production operations): automatic quarantines never block there.
            .filter(|_| {
                !s.protected_agents
                    .iter()
                    .any(|p| ctx.scope_agents.iter().any(|c| c == p))
            }),
    };

    if let Some(e) = hit {
        let reference = e
            .incident
            .clone()
            .unwrap_or_else(|| audit::reference(&ctx.pseudo));
        let kind = if s.enforce { "blocked" } else { "monitor" };
        let mut l = base_line(sh, kind, &ctx);
        l.rule = Some(e.source.as_str());
        l.reference = Some(reference.clone());
        l.reason = e.reason.clone();
        emit(sh, l);
        queue(
            sh,
            kind,
            &ctx,
            Some(reference.clone()),
            e.reason.clone(),
            now.timestamp(),
        );
        if s.enforce {
            if pv.policy_violation().is_none() {
                match &client_id {
                    Some(cid) => {
                        pv.generate_policy_violation_for_client_app(String::new(), cid.clone())
                    }
                    None => pv.generate_policy_violation(),
                }
            }
            let d = deny::deny(
                s,
                proto,
                r.body.as_ref(),
                Why::Quarantined {
                    reference: &reference,
                    reason: e.reason.as_deref(),
                },
            );
            return Outcome::Deny(to_response(d));
        }
    }
    ctx.id = Some(idn);
    Outcome::Pass(ctx)
}

async fn request_filter(
    state: RequestState,
    auth: Authentication,
    sh: Rc<Shared>,
    timer: &Timer,
    store: Rc<LocalDataStorage>,
    pv: &PolicyViolations,
) -> Flow<Ctx> {
    let now = now_of(timer);
    let a = auth.authentication();
    // Headers first (Tommaso #2): only a POST with a JSON Content-Type and a declared
    // Content-Length <= MAX_RPC_BODY is buffered, so the denial can echo the JSON-RPC id and
    // `auto` can recognise A2A v0.3/v1.0 and MCP by method (Tommaso #3). Uploads, chunked,
    // non-JSON and LLM traffic are never buffered.
    let hs = state.into_headers_state().await;
    let mut r = read_req(hs.handler(), &sh.s);
    let ctype = hs.handler().header("content-type").unwrap_or_default();
    let clen = hs
        .handler()
        .header("content-length")
        .and_then(|v| v.trim().parse::<usize>().ok());
    let peek = deny::should_peek(
        &sh.s.protocol,
        sh.s.rpc_aware,
        &r.method,
        &ctype,
        clen,
        &r.path,
        MAX_RPC_BODY,
    );
    let outcome = if peek {
        let hb = hs.into_headers_body_state().await;
        if hb.contains_body() {
            let b = hb.handler().body();
            if b.len() <= MAX_RPC_BODY {
                r.body = serde_json::from_slice(&b).ok();
            }
        }
        decide(&sh, a, r, now, &store, pv).await
    } else {
        decide(&sh, a, r, now, &store, pv).await
    };
    match outcome {
        Outcome::Pass(ctx) => Flow::Continue(ctx),
        Outcome::Deny(resp) => Flow::Break(resp),
    }
}

async fn response_filter(
    state: ResponseState,
    data: RequestData<Ctx>,
    sh: Rc<Shared>,
    timer: &Timer,
    store: Rc<LocalDataStorage>,
) {
    let RequestData::Continue(ctx) = data else {
        return;
    };
    let s = &sh.s;
    let active = ctx.id.is_some() && (s.strikes.enabled() || s.audit == AuditMode::All);
    if s.config_error_header.is_none() && !active {
        return;
    }
    let hs = state.into_headers_state().await;
    if let Some(v) = s.config_error_header.as_deref() {
        hs.handler().set_header(CONFIG_ERROR_HEADER, v);
    }
    let Some(id) = ctx.id.clone() else { return };
    if !active {
        return;
    }
    let status = hs.status_code();
    let h = hs.handler();
    let now = now_of(timer).timestamp();
    if s.audit == AuditMode::All {
        let mut l = base_line(&sh, "allowed", &ctx);
        l.status = Some(status);
        emit(&sh, l);
    }
    if !s.strikes.enabled() {
        return;
    }
    let header_hit = s
        .strikes
        .header
        .as_deref()
        .is_some_and(|n| h.header(n).is_some());
    if !strikes::is_strike(status, &s.strikes.codes, header_hit) {
        return;
    }
    let scope = if s.strikes.scope_all {
        "*".to_string()
    } else {
        ctx.scope_agents.first().cloned().unwrap_or_default()
    };
    let skey = format!("strike:{}#{}", id.key, scope);
    let prev = store
        .get::<StrikeState>(&skey)
        .await
        .ok()
        .flatten()
        .map(|(v, _)| v);
    let (next, outcome) = strikes::record(prev, now, s.strikes.window_s, s.strikes.threshold);
    let _ = store.store(&skey, &StoreMode::Always, &next).await;
    let mut l = base_line(&sh, "strike", &ctx);
    l.status = Some(status);
    match outcome {
        StrikeOutcome::Counted(n) | StrikeOutcome::Over(n) => {
            l.detail = Some(format!("count={n}/{}", s.strikes.threshold));
            emit(&sh, l);
        }
        StrikeOutcome::Tripped(n) => {
            l.event = "strike_threshold";
            l.detail = Some(format!(
                "count={n}/{} window={}s",
                s.strikes.threshold, s.strikes.window_s
            ));
            emit(&sh, l);
            let reference = audit::reference(&ctx.pseudo);
            queue(
                &sh,
                "strike",
                &ctx,
                Some(reference.clone()),
                Some(format!("{n} strikes")),
                now,
            );
            let exempt = s.never_auto.iter().any(|k| k == &id.key);
            if s.strikes.auto_s > 0 && !exempt {
                let agents = if s.strikes.scope_all {
                    Vec::new()
                } else {
                    vec![scope.clone()]
                };
                let entry = AutoEntry {
                    until: now + s.strikes.auto_s,
                    agents,
                    reference: reference.clone(),
                };
                let _ = store
                    .store(&format!("auto:{}", id.key), &StoreMode::Always, &entry)
                    .await;
                let mut a = base_line(&sh, "auto_quarantine", &ctx);
                a.rule = Some("auto");
                a.reference = Some(reference.clone());
                a.detail = Some(format!(
                    "until={} scope={}",
                    entry.until,
                    if s.strikes.scope_all { "all" } else { "agent" }
                ));
                emit(&sh, a);
                queue(
                    &sh,
                    "autoQuarantine",
                    &ctx,
                    Some(reference),
                    Some(format!("{}s", s.strikes.auto_s)),
                    now,
                );
            }
        }
    }
}

/// Background task: registry polling (fail static) + notification flushing.
async fn background(
    sh: Rc<Shared>,
    timer: &Timer,
    client: &HttpClient,
    store: Rc<LocalDataStorage>,
    registry: Option<Service>,
    notify_svc: Option<Service>,
) {
    if registry.is_none() && notify_svc.is_none() {
        return; // nothing to do in the background
    }
    let mut next_poll = 0i64;
    loop {
        if !timer.next_tick().await {
            break;
        }
        let now = now_of(timer).timestamp();
        if let Some(svc) = registry.as_ref() {
            if now >= next_poll {
                next_poll = now + sh.s.registry_poll_s;
                poll_registry(&sh, client, svc, &store, now).await;
            }
        }
        if let Some(svc) = notify_svc.as_ref() {
            flush(&sh, client, svc, &store).await;
        } else {
            sh.outbox.borrow_mut().queue.clear();
        }
    }
}

async fn poll_registry(
    sh: &Shared,
    client: &HttpClient,
    svc: &Service,
    store: &LocalDataStorage,
    now: i64,
) {
    let mut headers: Vec<(&str, &str)> = vec![("accept", "application/json")];
    if let Some(a) = sh.s.registry_authorization.as_deref() {
        headers.push(("authorization", a));
    }
    let res = client
        .request(svc)
        .path(&sh.s.registry_path)
        .headers(headers)
        .timeout(Duration::from_secs(5))
        .get()
        .await;
    let mut etag: Option<String> = None;
    let result: Result<rules::RegistryDoc, String> = match res {
        Ok(r) if r.status_code() == 200 => {
            etag = r.header("etag").map(|v| util::safe(v, 64));
            match rules::parse_registry(r.body(), sh.s.case_insensitive) {
                Ok(doc) => Ok(doc),
                Err(rej) => {
                    registry_rejected(sh, store, &rej).await;
                    Err(rej.to_string())
                }
            }
        }
        Ok(r) => Err(format!("registry HTTP {}", r.status_code())),
        Err(e) => Err(format!("registry call failed: {e:?}")),
    };
    match result {
        Ok(doc) => {
            let n = doc.rules.len();
            for k in &doc.releases {
                let _ = store.delete(&format!("auto:{k}")).await;
            }
            let snap = rules::RegSnapshot::of(&doc);
            let change = rules::diff_registry(sh.registry_snap.borrow().as_ref(), &snap);
            *sh.registry.borrow_mut() = doc.rules;
            let sig = snap.signature();
            *sh.registry_snap.borrow_mut() = Some(snap);
            sh.registry_ok_at.set(Some(now));
            *sh.registry_rejected.borrow_mut() = None;
            let _ = store.delete(&reg_key(sh, "rej")).await;
            let first_to_log = match change {
                Some(_) => claim_once(store, &reg_key(sh, "sig"), &sig).await,
                None => false,
            };
            if let Some(c) = change.filter(|_| first_to_log) {
                // The first worker to see this content claims it: one line per policy instance.
                let p = |k: &str| {
                    if sh.s.pseudonymize {
                        audit::pseudonym(&sh.s.salt, k)
                    } else {
                        k.to_string()
                    }
                };
                let info = audit::LoadInfo {
                    entries: n,
                    releases: doc.releases.len(),
                    skipped: doc.skipped,
                    version: doc.version.as_deref(),
                    etag: etag.as_deref(),
                };
                emit(sh, audit::registry_loaded(sh.api.clone(), &c, &info, &p));
            }
            logger::debug!(
                "[ai-user-quarantine] registry refreshed: {n} entries, {} releases, {} skipped",
                doc.releases.len(),
                doc.skipped
            );
        }
        Err(e) => {
            let last = sh.registry_ok_at.get().unwrap_or(sh.started_at);
            let stale = now - last;
            if stale > sh.s.registry_max_stale_s {
                let l = Line {
                    event: "registry_stale",
                    api: sh.api.clone(),
                    detail: Some(format!(
                        "{e}; stale {stale}s; enforcing last known list ({} entries)",
                        sh.registry.borrow().len()
                    )),
                    ..Default::default()
                };
                logger::error!("{}", l.render());
                let ctx = Ctx {
                    pseudo: "registry".into(),
                    ..Default::default()
                };
                queue(
                    sh,
                    "registryStale",
                    &ctx,
                    None,
                    Some(util::safe(&e, 200)),
                    now,
                );
            } else {
                logger::warn!("[ai-user-quarantine] {e} (stale {stale}s, keeping last known list)");
            }
        }
    }
}

fn reg_key(sh: &Shared, what: &str) -> String {
    format!("reg:{what}:{}", sh.policy_name)
}

/// True when this worker is the first to record `sig` under `key`, so exactly one worker logs it.
async fn claim_once(store: &LocalDataStorage, key: &str, sig: &str) -> bool {
    match store.get::<String>(key).await {
        Ok(Some((v, _))) if v == sig => false,
        _ => store
            .store(key, &StoreMode::Always, &sig.to_string())
            .await
            .is_ok(),
    }
}

async fn registry_rejected(sh: &Shared, store: &LocalDataStorage, rej: &rules::RegistryReject) {
    let sig = format!("{}:{}", rej.kind, rej.detail);
    if sh.registry_rejected.borrow().as_deref() == Some(sig.as_str()) {
        return; // same problem as the previous poll: logged once, not every poll
    }
    *sh.registry_rejected.borrow_mut() = Some(sig.clone());
    if claim_once(store, &reg_key(sh, "rej"), &sig).await {
        let l = audit::registry_rejected(sh.api.clone(), rej);
        logger::error!("{}", l.render());
    }
}

/// Cross-worker de-duplication. Every Envoy worker runs its own Wasm VM with its own outbox, so the
/// in-memory dedup alone sends one event per worker. The first worker that atomically claims the event
/// key in the gateway-local shared store (Absent, or CAS once the window expired) sends it.
async fn claim_event(store: &LocalDataStorage, ev: &notify::Event, window: i64) -> bool {
    if window <= 0 {
        return true;
    }
    let key = format!(
        "ntf:{}|{}|{}|{}",
        ev.kind,
        ev.user,
        ev.agent.as_deref().unwrap_or(""),
        ev.api.as_deref().unwrap_or("")
    );
    match store.get::<i64>(&key).await {
        Ok(None) => store.store(&key, &StoreMode::Absent, &ev.ts).await.is_ok(),
        Ok(Some((sent_at, cas))) if ev.ts - sent_at >= window => store
            .store(&key, &StoreMode::Cas(cas), &ev.ts)
            .await
            .is_ok(),
        Ok(Some(_)) => false,
        Err(_) => true, // store unavailable: prefer a duplicate over a lost alert
    }
}

async fn flush(sh: &Shared, client: &HttpClient, svc: &Service, store: &LocalDataStorage) {
    for _ in 0..MAX_NOTIFY_PER_TICK {
        let Some(ev) = sh.outbox.borrow_mut().queue.pop_front() else {
            break;
        };
        if !claim_event(store, &ev, sh.s.notify.dedup_s).await {
            logger::debug!(
                "[ai-user-quarantine] notification '{}' already sent by another worker",
                ev.kind
            );
            continue;
        }
        let body = notify::payload(&sh.s.notify.format, &ev).to_string();
        let mut headers: Vec<(&str, &str)> = vec![("content-type", "application/json")];
        if let Some(a) = sh.s.notify.authorization.as_deref() {
            headers.push(("authorization", a));
        }
        let res = client
            .request(svc)
            .path(&sh.s.notify.path)
            .headers(headers)
            .body(body.as_bytes())
            .timeout(Duration::from_secs(3))
            .post()
            .await;
        match res {
            Ok(r) if (200..300).contains(&r.status_code()) => {
                logger::debug!("[ai-user-quarantine] notification '{}' delivered", ev.kind)
            }
            Ok(r) => logger::warn!(
                "[ai-user-quarantine] notification '{}' rejected: HTTP {}",
                ev.kind,
                r.status_code()
            ),
            Err(e) => logger::warn!(
                "[ai-user-quarantine] notification '{}' failed: {e:?}",
                ev.kind
            ),
        }
    }
}

pub(crate) fn raw_from(c: &Config) -> Raw {
    Raw {
        mode: c.mode.clone(),
        identity_sources: c.identity_sources.clone(),
        jwt_header: c.jwt_header.clone(),
        jwt_trust: c.jwt_trust.clone(),
        issuer_profiles: c
            .issuer_profiles
            .clone()
            .unwrap_or_default()
            .into_iter()
            .map(|p| RawProfile {
                issuer: p.issuer,
                alias: p.alias,
                user_claims: p.user_claims.unwrap_or_default(),
                agent_claims: p.agent_claims.unwrap_or_default(),
                algorithm: p.algorithm,
                public_key_pem: p.public_key_pem,
            })
            .collect(),
        allow_unknown_issuers: c.allow_unknown_issuers,
        default_user_claims: c.default_user_claims.clone(),
        default_agent_claims: c.default_agent_claims.clone(),
        trusted_user_header: c.trusted_user_header.clone(),
        trusted_header_client_ids: c.trusted_header_client_ids.clone(),
        case_insensitive_ids: c.case_insensitive_ids,
        unidentified_action: c.unidentified_action.clone(),
        untrusted_token_action: c.untrusted_token_action.clone(),
        quarantined_users: c
            .quarantined_users
            .clone()
            .unwrap_or_default()
            .into_iter()
            .map(|e| RawEntry {
                user: e.user,
                agents: e.agents.unwrap_or_default(),
                except_agents: e.except_agents.unwrap_or_default(),
                tools: e.tools.unwrap_or_default(),
                until: e.until,
                reason: e.reason,
                incident: e.incident,
            })
            .collect(),
        never_auto_quarantine: c.never_auto_quarantine.clone(),
        protected_agents: c.protected_agents.clone(),
        registry_path: c.registry_path.clone(),
        registry_authorization: c.registry_authorization.clone(),
        registry_poll_seconds: c.registry_poll_seconds,
        registry_max_stale_seconds: c.registry_max_stale_seconds,
        strike_status_codes: c.strike_status_codes.clone(),
        strike_header: c.strike_header.clone(),
        strike_threshold: c.strike_threshold,
        strike_window_seconds: c.strike_window_seconds,
        auto_quarantine_seconds: c.auto_quarantine_seconds,
        auto_quarantine_scope: c.auto_quarantine_scope.clone(),
        protocol: c.protocol.clone(),
        rpc_aware: c.rpc_aware,
        deny_status: c.deny_status,
        message: c.message.clone(),
        contact_url: c.contact_url.clone(),
        show_reason: c.show_reason,
        audit_mode: c.audit_mode.clone(),
        pseudonymize_users: c.pseudonymize_users,
        pseudonym_salt: c.pseudonym_salt.clone(),
        notify_path: c.notify_path.clone(),
        notify_format: c.notify_format.clone(),
        notify_authorization: c.notify_authorization.clone(),
        notify_on: c.notify_on.clone(),
        notify_dedup_seconds: c.notify_dedup_seconds,
        notify_include_user_id: c.notify_include_user_id,
    }
}

fn build_verifiers(s: &Settings) -> Vec<(String, SignatureValidator)> {
    let mut out = Vec::new();
    for p in &s.profiles {
        let Some((alg, pem)) = &p.key else { continue };
        let (a, l) = match alg.as_str() {
            "RS256" => (SigningAlgorithm::Rsa, SigningKeyLength::Len256),
            "RS384" => (SigningAlgorithm::Rsa, SigningKeyLength::Len384),
            "RS512" => (SigningAlgorithm::Rsa, SigningKeyLength::Len512),
            "ES256" => (SigningAlgorithm::Es, SigningKeyLength::Len256),
            "ES384" => (SigningAlgorithm::Es, SigningKeyLength::Len384),
            other => {
                logger::error!(
                    "[ai-user-quarantine] issuer '{}': unsupported algorithm '{other}'",
                    p.issuer
                );
                continue;
            }
        };
        match SignatureValidator::new(a, l, pem.clone()) {
            Ok(v) => out.push((p.issuer.clone(), v)),
            Err(e) => logger::error!(
                "[ai-user-quarantine] issuer '{}': invalid public key: {e:?}",
                p.issuer
            ),
        }
    }
    out
}

/// Redacted description of a configuration parse failure.
///
/// The configuration carries secrets, and serde_json's `Display` text quotes the offending value
/// (`invalid type: string "..."`), so the error text is built ONLY from the error category and the
/// line/column. Never put `e`'s Display text or the raw configuration bytes in a message.
fn config_parse_error(e: &serde_json::Error) -> String {
    use serde_json::error::Category;
    let category = match e.classify() {
        Category::Io => "I/O error",
        Category::Syntax => "syntax error",
        Category::Data => "value of the wrong type or shape",
        Category::Eof => "unexpected end of input",
    };
    format!(
        "cannot parse configuration: {category} at line {} column {} (value withheld)",
        e.line(),
        e.column()
    )
}

#[entrypoint]
async fn configure(
    launcher: Launcher,
    Configuration(bytes): Configuration,
    clock: Clock,
    client: HttpClient,
    store_builder: DataStorageBuilder,
    metadata: Metadata,
    policy_violations: PolicyViolations,
) -> Result<()> {
    let config: Config = serde_json::from_slice(&bytes)
        .map_err(|e| anyhow!("ai-user-quarantine: {}", config_parse_error(&e)))?;
    let timer = clock.period(Duration::from_secs(1));
    let now = now_of(&timer);
    let settings = Settings::from_raw(raw_from(&config), now);
    for w in &settings.warnings {
        logger::warn!("[ai-user-quarantine] config: {w}");
    }
    if let Some(l) = audit::config_invalid(&settings.config_errors) {
        logger::warn!("{}", l.render());
    }
    let api = metadata
        .api_metadata
        .name
        .clone()
        .or_else(|| metadata.api_metadata.id.clone());
    let api_ids: Vec<String> = [
        metadata.api_metadata.id.clone(),
        metadata.api_metadata.name.clone(),
    ]
    .into_iter()
    .flatten()
    .map(|x| norm_id(&x, true))
    .filter(|x| !x.is_empty())
    .collect();
    let verifiers = build_verifiers(&settings);
    logger::info!(
        "[ai-user-quarantine] started: mode={} sources={:?} profiles={} static={} verifiers={} registry={} notify={} strikes={}",
        if settings.enforce { "enforce" } else { "monitor" },
        settings.sources,
        settings.profiles.len(),
        settings.static_rules.len(),
        verifiers.len(),
        config.registry_service.is_some(),
        config.notify_service.is_some(),
        settings.strikes.enabled()
    );
    let sh = Rc::new(Shared {
        s: settings,
        api,
        policy_name: metadata.policy_metadata.policy_name.clone(),
        api_ids,
        registry: RefCell::new(RuleSet::default()),
        registry_ok_at: Cell::new(None),
        registry_snap: RefCell::new(None),
        registry_rejected: RefCell::new(None),
        started_at: now.timestamp(),
        outbox: RefCell::new(Outbox::default()),
        verifiers,
    });
    // Shared (not policy-isolated) local store: an automatic quarantine set on one API instance
    // is visible to every instance of this policy on the same gateway replica.
    let store = Rc::new(store_builder.shared().local("ai-user-quarantine"));

    let (sh_req, sh_res, sh_bg) = (Rc::clone(&sh), Rc::clone(&sh), Rc::clone(&sh));
    let (st_req, st_res, st_bg) = (Rc::clone(&store), Rc::clone(&store), Rc::clone(&store));
    let filter = on_request(|rs, auth| {
        request_filter(
            rs,
            auth,
            Rc::clone(&sh_req),
            &timer,
            Rc::clone(&st_req),
            &policy_violations,
        )
    })
    .on_response(|rs, data| {
        response_filter(rs, data, Rc::clone(&sh_res), &timer, Rc::clone(&st_res))
    });
    let bg = background(
        sh_bg,
        &timer,
        &client,
        st_bg,
        config.registry_service.clone(),
        config.notify_service.clone(),
    );
    let (res, _) = futures::join!(launcher.launch(filter), bg);
    res?;
    Ok(())
}
