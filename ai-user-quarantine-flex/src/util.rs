// Copyright 2026 The ai-user-quarantine authors. Licensed under Apache-2.0.
//! Normalisation and sanitising helpers.

use unicode_normalization::UnicodeNormalization;

pub const MAX_ID_LEN: usize = 256;

/// Normalise an identifier: NFKC (folds full-width / compatibility look-alikes), drop control and
/// format characters (zero-width, bidi), trim, optional lowercase. Returns "" for unusable input.
pub fn norm_id(raw: &str, case_insensitive: bool) -> String {
    let s: String = raw
        .nfkc()
        .filter(|c| !c.is_control() && !is_format_char(*c))
        .collect::<String>()
        .trim()
        .to_string();
    if s.chars().count() > MAX_ID_LEN {
        return String::new(); // oversized ids are never matched nor logged
    }
    if case_insensitive {
        s.to_lowercase()
    } else {
        s
    }
}

/// Unicode "Cf" characters commonly abused for spoofing (zero-width, bidi overrides, BOM, soft hyphen).
fn is_format_char(c: char) -> bool {
    matches!(c,
        '\u{00AD}' | '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2060}'..='\u{2064}' |
        '\u{2066}'..='\u{2069}' | '\u{FEFF}' | '\u{180E}')
}

/// Normalise a full key '<alias>|<id>': alias is always lowercase.
pub fn norm_key(raw: &str, case_insensitive: bool) -> String {
    match raw.split_once('|') {
        Some((alias, id)) => format!("{}|{}", norm_id(alias, true), norm_id(id, case_insensitive)),
        None => norm_id(raw, case_insensitive),
    }
}

/// Safe for logs and headers: printable ASCII-ish, bounded length.
pub fn safe(s: &str, max: usize) -> String {
    s.chars()
        .filter(|c| !c.is_control() && !is_format_char(*c))
        .take(max)
        .collect()
}

/// Path without query string / fragment (query strings often carry PII or secrets).
pub fn path_only(p: &str) -> String {
    let end = p.find(['?', '#']).unwrap_or(p.len());
    safe(&p[..end], 200)
}
