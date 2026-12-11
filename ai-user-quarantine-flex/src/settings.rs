// Copyright 2026 The ai-user-quarantine authors. Licensed under Apache-2.0.
//! Validated, normalised view of the policy configuration (pure, no PDK types except in lib.rs).

use chrono::{DateTime, Utc};

use crate::rules::{Entry, RuleSet, Source};
use crate::util::{norm_id, norm_key};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IdSource {
    Authentication,
    Jwt,
    Header,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuditMode {
    Decisions,
    All,
    Off,
}

#[derive(Clone, Debug)]
pub struct Profile {
    pub issuer: String,
    pub alias: String,
    pub user_claims: Vec<String>,
    pub agent_claims: Vec<String>,
    /// (algorithm, pem) when jwtTrust = verifySignature.
    pub key: Option<(String, String)>,
}

#[derive(Clone, Debug)]
pub struct StrikeCfg {
    pub codes: Vec<u32>,
    pub header: Option<String>,
    pub threshold: u32,
    pub window_s: i64,
    pub auto_s: i64,
    pub scope_all: bool,
}

impl StrikeCfg {
    pub fn enabled(&self) -> bool {
        !self.codes.is_empty() || self.header.is_some()
    }
}

#[derive(Clone, Debug)]
pub struct NotifyCfg {
    pub path: String,
    pub format: String,
    pub authorization: Option<String>,
    pub on: Vec<String>,
    pub dedup_s: i64,
    pub include_user_id: bool,
}

/// An invalid configuration value. Carries the field and a reason code, never the value itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfigError {
    pub field: String,
    pub reason: &'static str,
}

/// Field name without list indices (`quarantinedUsers[3].until` -> `quarantinedUsers[].until`).
fn generic_field(f: &str) -> String {
    let mut out = String::new();
    let mut skip = false;
    for c in f.chars() {
        match c {
            '[' => {
                skip = true;
                out.push('[');
            }
            ']' => {
                skip = false;
                out.push(']');
            }
            _ if skip => {}
            _ => out.push(c),
        }
    }
    out
}

#[derive(Clone, Debug)]
pub struct Settings {
    pub enforce: bool,
    pub sources: Vec<IdSource>,
    pub jwt_header: String,
    pub jwt_verify: bool,
    pub profiles: Vec<Profile>,
    pub allow_unknown_issuers: bool,
    pub default_user_claims: Vec<String>,
    pub default_agent_claims: Vec<String>,
    pub trusted_user_header: Option<String>,
    pub trusted_header_clients: Vec<String>,
    pub case_insensitive: bool,
    pub deny_unidentified: bool,
    pub deny_untrusted_token: bool,
    pub static_rules: RuleSet,
    pub never_auto: Vec<String>,
    /// Normalised agent/client/API ids where automatic quarantines never block.
    pub protected_agents: Vec<String>,
    pub registry_path: String,
    pub registry_authorization: Option<String>,
    pub registry_poll_s: i64,
    pub registry_max_stale_s: i64,
    pub strikes: StrikeCfg,
    pub protocol: String,
    pub rpc_aware: bool,
    pub deny_status: u32,
    pub message: String,
    pub contact_url: String,
    pub show_reason: bool,
    pub audit: AuditMode,
    pub pseudonymize: bool,
    pub salt: String,
    pub notify: NotifyCfg,
    /// Non-fatal configuration problems, logged once at start-up.
    pub warnings: Vec<String>,
    /// Invalid values (field + reason). One `config_invalid` line at start-up; the documented
    /// fail behaviour applies to each (see the Configuration tab).
    pub config_errors: Vec<ConfigError>,
    /// Value of `x-p4a-config-error` (field names only), None when the configuration is clean.
    pub config_error_header: Option<String>,
}

impl Settings {
    fn finish_errors(errs: &[ConfigError]) -> Option<String> {
        let mut fields: Vec<String> = Vec::new();
        for e in errs {
            let g = generic_field(&e.field);
            if !fields.contains(&g) {
                fields.push(g);
            }
        }
        if fields.is_empty() {
            return None;
        }
        Some(fields.join(",").chars().take(200).collect())
    }
}

/// Plain-data mirror of the generated config so the parsing logic is testable without PDK.
#[derive(Clone, Debug, Default)]
pub struct RawEntry {
    pub user: String,
    pub agents: Vec<String>,
    pub except_agents: Vec<String>,
    pub tools: Vec<String>,
    pub until: Option<String>,
    pub reason: Option<String>,
    pub incident: Option<String>,
}

#[derive(Clone, Debug, Default)]
pub struct RawProfile {
    pub issuer: String,
    pub alias: String,
    pub user_claims: Vec<String>,
    pub agent_claims: Vec<String>,
    pub algorithm: Option<String>,
    pub public_key_pem: Option<String>,
}

#[derive(Clone, Debug, Default)]
pub struct Raw {
    pub mode: String,
    pub identity_sources: Option<Vec<String>>,
    pub jwt_header: Option<String>,
    pub jwt_trust: Option<String>,
    pub issuer_profiles: Vec<RawProfile>,
    pub allow_unknown_issuers: Option<bool>,
    pub default_user_claims: Option<Vec<String>>,
    pub default_agent_claims: Option<Vec<String>>,
    pub trusted_user_header: Option<String>,
    pub trusted_header_client_ids: Option<Vec<String>>,
    pub case_insensitive_ids: Option<bool>,
    pub unidentified_action: Option<String>,
    pub untrusted_token_action: Option<String>,
    pub quarantined_users: Vec<RawEntry>,
    pub never_auto_quarantine: Option<Vec<String>>,
    pub protected_agents: Option<Vec<String>>,
    pub registry_path: Option<String>,
    pub registry_authorization: Option<String>,
    pub registry_poll_seconds: Option<i64>,
    pub registry_max_stale_seconds: Option<i64>,
    pub strike_status_codes: Option<Vec<i64>>,
    pub strike_header: Option<String>,
    pub strike_threshold: Option<i64>,
    pub strike_window_seconds: Option<i64>,
    pub auto_quarantine_seconds: Option<i64>,
    pub auto_quarantine_scope: Option<String>,
    pub protocol: Option<String>,
    pub rpc_aware: Option<bool>,
    pub deny_status: Option<i64>,
    pub message: Option<String>,
    pub contact_url: Option<String>,
    pub show_reason: Option<bool>,
    pub audit_mode: Option<String>,
    pub pseudonymize_users: Option<bool>,
    pub pseudonym_salt: Option<String>,
    pub notify_path: Option<String>,
    pub notify_format: Option<String>,
    pub notify_authorization: Option<String>,
    pub notify_on: Option<Vec<String>>,
    pub notify_dedup_seconds: Option<i64>,
    pub notify_include_user_id: Option<bool>,
}

fn non_empty(s: Option<String>) -> Option<String> {
    s.map(|v| v.trim().to_string()).filter(|v| !v.is_empty())
}

/// Like `strings`, but an empty list also means "use the documented default" (X3: an empty list
/// is meaningless for these fields, and must not silently disable the feature).
fn strings_or_default(v: Option<Vec<String>>, default: &[&str]) -> Vec<String> {
    let l = strings(v, default);
    if l.is_empty() {
        default.iter().map(|s| s.to_string()).collect()
    } else {
        l
    }
}

fn strings(v: Option<Vec<String>>, default: &[&str]) -> Vec<String> {
    match v {
        Some(list) => list
            .into_iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect(),
        None => default.iter().map(|s| s.to_string()).collect(),
    }
}

pub const MAX_STATIC_ENTRIES: usize = 10_000;
pub const MAX_MESSAGE: usize = 500;

impl Settings {
    /// Never fails: invalid values fall back to safe defaults and are reported in `warnings`.
    /// Rationale: a typo must not open a quarantine (fail-safe = keep blocking) nor take an
    /// agent down for everyone (fail-safe = keep serving non-quarantined users).
    pub fn from_raw(r: Raw, now: DateTime<Utc>) -> Settings {
        let mut warnings = Vec::new();
        let mut errs: Vec<ConfigError> = Vec::new();
        let mut bad = |field: String, reason: &'static str| {
            errs.push(ConfigError { field, reason });
        };
        let ci = r.case_insensitive_ids.unwrap_or(true);

        let mut sources = Vec::new();
        for s in strings_or_default(r.identity_sources, &["authentication", "jwt"]) {
            let src = match s.as_str() {
                "authentication" => IdSource::Authentication,
                "jwt" => IdSource::Jwt,
                "header" => IdSource::Header,
                other => {
                    warnings.push(format!("unknown identity source '{other}' ignored"));
                    bad("identitySources".into(), "unknown_value");
                    continue;
                }
            };
            if !sources.contains(&src) {
                sources.push(src);
            }
        }
        if sources.is_empty() {
            warnings
                .push("no valid identity source configured; using [authentication, jwt]".into());
            bad("identitySources".into(), "no_valid_value");
            sources = vec![IdSource::Authentication, IdSource::Jwt];
        }

        let jwt_verify = r.jwt_trust.as_deref() == Some("verifySignature");
        let default_user_claims = strings_or_default(r.default_user_claims, &["oid", "sub"]);
        let default_agent_claims = strings_or_default(
            r.default_agent_claims,
            &["act.sub", "azp", "appid", "client_id", "cid"],
        );

        let mut profiles: Vec<Profile> = Vec::new();
        for (pi, p) in r.issuer_profiles.into_iter().enumerate() {
            let issuer = p.issuer.trim().to_string();
            let alias = p.alias.trim().to_ascii_lowercase();
            if issuer.is_empty()
                || alias.is_empty()
                || alias.contains('|')
                || alias == "*"
                || alias == "hdr"
            {
                warnings.push(format!(
                    "issuer profile '{}' / alias '{}' invalid, ignored",
                    issuer, alias
                ));
                bad(format!("issuerProfiles[{pi}]"), "invalid_issuer_or_alias");
                continue;
            }
            if profiles.iter().any(|x| x.issuer == issuer) {
                warnings.push(format!("duplicate issuer profile '{issuer}' ignored"));
                bad(format!("issuerProfiles[{pi}].issuer"), "duplicate_issuer");
                continue;
            }
            let key = match (non_empty(p.algorithm), non_empty(p.public_key_pem)) {
                (Some(a), Some(k)) => Some((a, k)),
                (None, None) => None,
                _ => {
                    warnings.push(format!(
                        "issuer '{issuer}': algorithm and publicKeyPem must be set together"
                    ));
                    bad(
                        format!("issuerProfiles[{pi}].publicKeyPem"),
                        "algorithm_and_key_must_be_set_together",
                    );
                    None
                }
            };
            if jwt_verify && key.is_none() {
                warnings.push(format!("issuer '{issuer}': jwtTrust=verifySignature but no key; its tokens are treated as unidentified"));
                bad(
                    format!("issuerProfiles[{pi}].publicKeyPem"),
                    "missing_for_verifySignature",
                );
            }
            let uc = if p.user_claims.is_empty() {
                default_user_claims.clone()
            } else {
                p.user_claims
            };
            let ac = if p.agent_claims.is_empty() {
                default_agent_claims.clone()
            } else {
                p.agent_claims
            };
            profiles.push(Profile {
                issuer,
                alias,
                user_claims: uc,
                agent_claims: ac,
                key,
            });
        }

        let mut static_rules = RuleSet::default();
        for (i, e) in r.quarantined_users.into_iter().enumerate() {
            if i >= MAX_STATIC_ENTRIES {
                warnings.push(format!("more than {MAX_STATIC_ENTRIES} static entries; use the registry. Extra entries ignored"));
                bad("quarantinedUsers".into(), "too_many_entries");
                break;
            }
            match Entry::parse(
                &e.user,
                &e.agents,
                &e.tools,
                e.until.as_deref(),
                e.reason,
                e.incident,
                Source::Static,
                ci,
            ) {
                Ok((entry, warn)) => {
                    let entry = entry.with_except(&e.except_agents);
                    if let Some(w) = warn {
                        warnings.push(w);
                        bad(format!("quarantinedUsers[{i}].until"), "invalid_date_time");
                    }
                    if !entry.active_at(now) {
                        warnings.push(format!(
                            "static entry #{i} already expired (kept, inactive)"
                        ));
                    }
                    static_rules.insert(entry); // expiry is evaluated per request
                }
                Err(w) => {
                    warnings.push(w);
                    bad(format!("quarantinedUsers[{i}].user"), "invalid_format");
                }
            }
        }

        let trusted_user_header = non_empty(r.trusted_user_header).map(|h| h.to_ascii_lowercase());
        let trusted_header_clients = strings(r.trusted_header_client_ids, &[]);
        if trusted_user_header.is_some() && trusted_header_clients.is_empty() {
            warnings.push(
                "trustedUserHeader set but trustedHeaderClientIds empty: header is never trusted"
                    .into(),
            );
            bad(
                "trustedHeaderClientIds".into(),
                "empty_but_trustedUserHeader_set",
            );
        }
        if sources.contains(&IdSource::Header) && trusted_user_header.is_none() {
            warnings.push("identity source 'header' without trustedUserHeader: ignored".into());
            bad("trustedUserHeader".into(), "missing_for_header_source");
        }

        let raw_codes = r.strike_status_codes.unwrap_or_default();
        let codes: Vec<u32> = raw_codes
            .iter()
            .copied()
            .filter(|c| (100..=599).contains(c))
            .map(|c| c as u32)
            .collect();
        if codes.len() != raw_codes.len() {
            bad("strikeStatusCodes[]".into(), "out_of_range");
        }
        let thr = r.strike_threshold.unwrap_or(5);
        if !(1..=1_000_000).contains(&thr) {
            bad("strikeThreshold".into(), "out_of_range");
        }
        let win = r.strike_window_seconds.unwrap_or(600);
        if !(10..=7 * 86_400).contains(&win) {
            bad("strikeWindowSeconds".into(), "out_of_range");
        }
        let auto = r.auto_quarantine_seconds.unwrap_or(0);
        if !(0..=90 * 86_400).contains(&auto) {
            bad("autoQuarantineSeconds".into(), "out_of_range");
        }
        if !matches!(
            r.auto_quarantine_scope.as_deref(),
            None | Some("agent" | "all")
        ) {
            bad("autoQuarantineScope".into(), "unknown_value");
        }
        let strikes = StrikeCfg {
            codes,
            header: non_empty(r.strike_header).map(|h| h.to_ascii_lowercase()),
            threshold: thr.clamp(1, 1_000_000) as u32,
            window_s: win.clamp(10, 7 * 86_400),
            auto_s: auto.clamp(0, 90 * 86_400),
            scope_all: r.auto_quarantine_scope.as_deref() == Some("all"),
        };

        let mut deny_status = r.deny_status.unwrap_or(403);
        if !(400..=599).contains(&deny_status) {
            warnings.push(format!(
                "denyStatus {deny_status} outside 400..599; using 403"
            ));
            bad("denyStatus".into(), "out_of_range");
            deny_status = 403;
        }
        let mut message = non_empty(r.message).unwrap_or_else(|| {
            "Your access to this AI service is suspended. Please contact the service desk and quote the reference.".into()
        });
        if message.chars().count() > MAX_MESSAGE {
            message = message.chars().take(MAX_MESSAGE).collect();
        }

        let pseudonymize = r.pseudonymize_users.unwrap_or(true);
        let salt = r.pseudonym_salt.unwrap_or_default();
        if pseudonymize && salt.len() < 16 {
            warnings.push("pseudonymSalt shorter than 16 chars: pseudonyms can be brute-forced from known user ids".into());
        }

        let audit = match r.audit_mode.as_deref() {
            Some("all") => AuditMode::All,
            Some("off") => AuditMode::Off,
            None | Some("decisions") => AuditMode::Decisions,
            Some(_) => {
                bad("auditMode".into(), "unknown_value");
                AuditMode::Decisions
            }
        };

        let protocol = match r.protocol.as_deref() {
            Some(p @ ("mcp" | "a2a" | "llm" | "http")) => p.to_string(),
            None | Some("auto") => "auto".to_string(),
            Some(_) => {
                bad("protocol".into(), "unknown_value");
                "auto".to_string()
            }
        };

        if !matches!(
            r.notify_format.as_deref(),
            None | Some("generic" | "slack" | "teams")
        ) {
            bad("notifyFormat".into(), "unknown_value");
        }
        if !matches!(r.mode.as_str(), "enforce" | "monitor") {
            bad("mode".into(), "unknown_value");
        }
        if !matches!(
            r.unidentified_action.as_deref(),
            None | Some("allow" | "deny")
        ) {
            bad("unidentifiedAction".into(), "unknown_value");
        }
        if !matches!(
            r.untrusted_token_action.as_deref(),
            None | Some("allow" | "deny")
        ) {
            bad("untrustedTokenAction".into(), "unknown_value");
        }
        if !matches!(
            r.jwt_trust.as_deref(),
            None | Some("requireAuthenticatedRequest" | "verifySignature")
        ) {
            bad("jwtTrust".into(), "unknown_value");
        }
        if let Some(p) = r.registry_poll_seconds {
            if !(5..=3_600).contains(&p) {
                bad("registryPollSeconds".into(), "out_of_range");
            }
        }
        if r.registry_max_stale_seconds.is_some_and(|v| v < 0) {
            bad("registryMaxStaleSeconds".into(), "out_of_range");
        }
        if r.notify_dedup_seconds
            .is_some_and(|v| !(0..=86_400).contains(&v))
        {
            bad("notifyDedupSeconds".into(), "out_of_range");
        }
        let notify_on =
            strings_or_default(r.notify_on, &["blocked", "autoQuarantine", "registryStale"]);
        const NOTIFY_KINDS: [&str; 5] = [
            "blocked",
            "monitor",
            "strike",
            "autoQuarantine",
            "registryStale",
        ];
        if notify_on
            .iter()
            .any(|k| !NOTIFY_KINDS.contains(&k.as_str()))
        {
            bad("notifyOn[]".into(), "unknown_value");
        }
        let notify = NotifyCfg {
            path: non_empty(r.notify_path).unwrap_or_else(|| "/".into()),
            format: match r.notify_format.as_deref() {
                Some(f @ ("slack" | "teams")) => f.to_string(),
                _ => "generic".into(),
            },
            authorization: non_empty(r.notify_authorization),
            on: notify_on,
            dedup_s: r.notify_dedup_seconds.unwrap_or(300).clamp(0, 86_400),
            include_user_id: r.notify_include_user_id.unwrap_or(false),
        };

        Settings {
            enforce: r.mode != "monitor",
            sources,
            jwt_header: non_empty(r.jwt_header)
                .unwrap_or_else(|| "authorization".into())
                .to_ascii_lowercase(),
            jwt_verify,
            profiles,
            allow_unknown_issuers: r.allow_unknown_issuers.unwrap_or(false),
            default_user_claims,
            default_agent_claims,
            trusted_user_header,
            trusted_header_clients,
            case_insensitive: ci,
            deny_unidentified: r.unidentified_action.as_deref() == Some("deny"),
            deny_untrusted_token: r.untrusted_token_action.as_deref() != Some("allow"),
            static_rules,
            never_auto: strings(r.never_auto_quarantine, &[])
                .iter()
                .map(|k| norm_key(k, ci))
                .collect(),
            protected_agents: strings(r.protected_agents, &[])
                .iter()
                .map(|a| norm_id(a, true))
                .filter(|a| !a.is_empty())
                .collect(),
            registry_path: non_empty(r.registry_path).unwrap_or_else(|| "/quarantine".into()),
            registry_authorization: non_empty(r.registry_authorization),
            registry_poll_s: r.registry_poll_seconds.unwrap_or(15).clamp(5, 3_600),
            registry_max_stale_s: r.registry_max_stale_seconds.unwrap_or(300).max(0),
            strikes,
            protocol,
            rpc_aware: r.rpc_aware.unwrap_or(true),
            deny_status: deny_status as u32,
            message,
            contact_url: non_empty(r.contact_url).unwrap_or_default(),
            show_reason: r.show_reason.unwrap_or(false),
            audit,
            pseudonymize,
            salt,
            notify,
            warnings,
            config_error_header: Settings::finish_errors(&errs),
            config_errors: errs,
        }
    }

    pub fn profile_for(&self, iss: &str) -> Option<&Profile> {
        self.profiles.iter().find(|p| p.issuer == iss)
    }

    pub fn notify_on(&self, kind: &str) -> bool {
        self.notify.on.iter().any(|k| k == kind)
    }
}
