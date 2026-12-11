// Copyright 2026 The ai-user-quarantine authors. Licensed under Apache-2.0.
//! End-user identity resolution from claims, bearer tokens or a trusted header (pure).
//!
//! Trust model (hardening):
//! - Claims from the PDK Authentication object were validated by a preceding policy.
//! - A bearer token is only read when (a) a preceding policy authenticated the request AND the
//!   token is bound to that authentication (same principal / client), or (b) its signature is
//!   verified here with the issuer profile key, including exp/nbf.
//! - The trusted header is only honoured for allow-listed, authenticated client IDs.
//! - Unknown issuers never produce an identity unless explicitly allowed (no cross-IdP collisions).

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde_json::Value;

use crate::settings::Settings;
use crate::util::norm_id;

pub const MAX_TOKEN_LEN: usize = 16 * 1024;
pub const CLOCK_SKEW_S: i64 = 60;

#[derive(Clone, Debug, PartialEq)]
pub struct Identity {
    /// Normalised '<alias>|<id>'.
    pub key: String,
    pub alias: String,
    pub id: String,
    /// Normalised agent identifiers taken from the token (act.sub, azp, ...).
    pub agents: Vec<String>,
    pub source: &'static str,
}

/// Dot-path lookup ('act.sub'). Strings and integers only; arrays/objects are not identities.
pub fn claim(v: &Value, path: &str) -> Option<String> {
    let mut cur = v;
    for part in path.split('.') {
        cur = cur.get(part)?;
    }
    match cur {
        Value::String(s) if !s.trim().is_empty() => Some(s.clone()),
        Value::Number(n) if n.is_i64() || n.is_u64() => Some(n.to_string()),
        _ => None,
    }
}

/// Strip an optional 'Bearer ' prefix. Returns None for non-bearer schemes (Basic, ...).
pub fn bearer(h: &str) -> Option<&str> {
    let t = h.trim();
    if let Some((scheme, rest)) = t.split_once(' ') {
        if scheme.eq_ignore_ascii_case("bearer") {
            let r = rest.trim();
            return (!r.is_empty()).then_some(r);
        }
        return None;
    }
    (t.matches('.').count() == 2).then_some(t)
}

/// Decode header+payload WITHOUT verifying. Callers must apply the trust rules above.
pub fn decode_unverified(token: &str) -> Option<(Value, Value)> {
    if token.len() > MAX_TOKEN_LEN {
        return None;
    }
    let mut parts = token.split('.');
    let (h, p, _s) = (parts.next()?, parts.next()?, parts.next()?);
    if parts.next().is_some() {
        return None; // JWE / garbage
    }
    let header: Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(h.trim_end_matches('=')).ok()?).ok()?;
    let payload: Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(p.trim_end_matches('=')).ok()?).ok()?;
    (header.is_object() && payload.is_object()).then_some((header, payload))
}

/// exp / nbf check for self-verified tokens (the PDK signature validator does not check times).
pub fn time_valid(claims: &Value, now: i64) -> bool {
    let num = |k: &str| claims.get(k).and_then(Value::as_i64);
    match num("exp") {
        Some(exp) if now <= exp + CLOCK_SKEW_S => {}
        _ => return false, // missing exp is not accepted for self-verified tokens
    }
    if let Some(nbf) = num("nbf") {
        if now + CLOCK_SKEW_S < nbf {
            return false;
        }
    }
    true
}

/// Build an identity from (validated) claims.
pub fn from_claims(
    s: &Settings,
    claims: &Value,
    source: &'static str,
) -> Result<Identity, &'static str> {
    let iss = claims
        .get("iss")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let (alias, user_claims, agent_claims) = match s.profile_for(iss) {
        Some(p) => (p.alias.clone(), &p.user_claims, &p.agent_claims),
        None if s.allow_unknown_issuers && !iss.is_empty() => (
            norm_id(iss, true),
            &s.default_user_claims,
            &s.default_agent_claims,
        ),
        None if s.profiles.is_empty() && iss.is_empty() => {
            // No profiles and no iss (e.g. opaque-token introspection properties): local alias.
            (
                "local".to_string(),
                &s.default_user_claims,
                &s.default_agent_claims,
            )
        }
        None => return Err("unknown_issuer"),
    };
    let raw = user_claims
        .iter()
        .find_map(|c| claim(claims, c))
        .ok_or("no_user_claim")?;
    let id = norm_id(&raw, s.case_insensitive);
    if id.is_empty() {
        return Err("invalid_user_claim");
    }
    let mut agents: Vec<String> = Vec::new();
    for c in agent_claims {
        if let Some(a) = claim(claims, c) {
            let a = norm_id(&a, true);
            if !a.is_empty() && !agents.contains(&a) {
                agents.push(a);
            }
        }
    }
    Ok(Identity {
        key: format!("{alias}|{id}"),
        alias,
        id,
        agents,
        source,
    })
}

/// Is an unverified token bound to the authentication a preceding policy established?
/// Bound = the authenticated principal or client id appears in the token's sub/azp/appid/
/// client_id/cid claims. Prevents "authenticate with app creds, smuggle a forged user JWT".
pub fn bound_to_auth(claims: &Value, principal: Option<&str>, client_id: Option<&str>) -> bool {
    let vals: Vec<String> = ["sub", "azp", "appid", "client_id", "cid", "oid", "uid"]
        .iter()
        .filter_map(|c| claim(claims, c))
        .collect();
    let hit = |x: Option<&str>| x.is_some_and(|x| !x.is_empty() && vals.iter().any(|v| v == x));
    hit(principal) || hit(client_id)
}

/// Trusted header identity ('hdr|<value>'), only for allow-listed authenticated clients.
/// `client_ids`: the authenticated client id plus the client-identifying claims (azp/appid/client_id/cid)
/// of a token that a preceding authentication policy already verified. Never unverified token claims.
pub fn from_header(
    s: &Settings,
    value: &str,
    client_ids: &[String],
) -> Result<Identity, &'static str> {
    let cid = client_ids
        .iter()
        .find(|c| {
            s.trusted_header_clients
                .iter()
                .any(|t| t == *c || t.eq_ignore_ascii_case(c))
        })
        .ok_or("header_untrusted_client")?;
    let id = norm_id(value, s.case_insensitive);
    if id.is_empty() {
        return Err("invalid_user_header");
    }
    Ok(Identity {
        key: format!("hdr|{id}"),
        alias: "hdr".into(),
        id,
        agents: vec![norm_id(cid, true)],
        source: "header",
    })
}
