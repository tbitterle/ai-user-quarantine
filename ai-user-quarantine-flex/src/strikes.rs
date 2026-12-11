// Copyright 2026 The ai-user-quarantine authors. Licensed under Apache-2.0.
//! Fixed-window strike counting (pure). State lives in the gateway-local shared store.

use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StrikeState {
    pub window_start: i64,
    pub count: u32,
    /// Threshold already reported in this window (report once per window).
    pub tripped: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub enum StrikeOutcome {
    Counted(u32),
    /// Threshold reached for the first time in this window.
    Tripped(u32),
    /// Over the threshold, already reported.
    Over(u32),
}

pub fn record(
    prev: Option<StrikeState>,
    now: i64,
    window_s: i64,
    threshold: u32,
) -> (StrikeState, StrikeOutcome) {
    let mut s = match prev {
        Some(p) if now >= p.window_start && now - p.window_start < window_s => p,
        _ => StrikeState {
            window_start: now,
            count: 0,
            tripped: false,
        },
    };
    s.count = s.count.saturating_add(1);
    if s.count >= threshold {
        if s.tripped {
            (s, StrikeOutcome::Over(s.count))
        } else {
            s.tripped = true;
            (s, StrikeOutcome::Tripped(s.count))
        }
    } else {
        (s, StrikeOutcome::Counted(s.count))
    }
}

/// Is this response a strike for the user?
pub fn is_strike(status: u32, codes: &[u32], header_present: bool) -> bool {
    codes.contains(&status) || header_present
}
