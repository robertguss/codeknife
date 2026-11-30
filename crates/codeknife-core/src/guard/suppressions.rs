//! Inline suppression rule validation and `until: YYYY-MM-DD` expiry parsing.

use chrono::NaiveDate;

use crate::config::Config;
use crate::finding::{Blade, Finding, Severity, Span};
use crate::model::Suppression;

const DIRECTIVE_TOKENS: &[&str] = &[
    "eslint-disable-next-line",
    "eslint-disable-line",
    "eslint-disable",
    "pyright: ignore",
    "type: ignore",
    "pylint: disable",
    "@ts-expect-error",
    "@ts-nocheck",
    "@ts-ignore",
    "nolint",
    "noqa",
];

/// Parameters describing one suppression site check.
pub struct SuppressionSpec<'a> {
    pub file: &'a str,
    pub sup: &'a Suppression,
    pub cfg: &'a Config,
    pub today: NaiveDate,
    pub is_new: bool,
}

/// Validates a single inline suppression against `always_block`, `until: YYYY-MM-DD`, reason, and `max_days`.
#[must_use]
pub fn check_suppression_line(spec: &SuppressionSpec<'_>) -> Option<Finding> {
    let blocked = spec
        .cfg
        .suppressions
        .always_block
        .iter()
        .any(|b| spec.sup.full_line.contains(b));
    if blocked {
        return Some(blocked_suppression_finding(spec));
    }
    if let Some(until_date) = parse_until_date(&spec.sup.full_line) {
        if let Some(f) = check_expiry_date(spec, until_date) {
            return Some(f);
        }
        if spec.is_new
            && spec.cfg.suppressions.require_reason_and_expiry
            && !has_suppression_reason(&spec.sup.full_line)
        {
            return Some(missing_reason_finding(spec));
        }
        return None;
    }
    if spec.is_new && spec.cfg.suppressions.require_reason_and_expiry {
        return Some(missing_expiry_finding(spec));
    }
    None
}

fn blocked_suppression_finding(spec: &SuppressionSpec<'_>) -> Finding {
    Finding::new(
        "CK_GUARD_ALWAYS_BLOCK_SUPPRESSION",
        Blade::Guard,
        Severity::Error,
        Span::lines(spec.file, spec.sup.line, spec.sup.line),
    )
    .with_advice(
        format!(
            "forbidden suppression `{}` (configured in always_block)",
            spec.sup.marker
        ),
        "Remove the suppression and fix the underlying type, safety, or lint defect directly.",
    )
    .with_impact(85.0)
}

fn missing_expiry_finding(spec: &SuppressionSpec<'_>) -> Finding {
    Finding::new(
        "CK_GUARD_SUPPRESSION_NO_EXPIRY",
        Blade::Guard,
        Severity::Error,
        Span::lines(spec.file, spec.sup.line, spec.sup.line),
    )
    .with_advice(
        format!(
            "new suppression `{}` lacks an `until: YYYY-MM-DD` expiry date",
            spec.sup.marker
        ),
        "Fix the root cause instead, or annotate with `reason: ... until: YYYY-MM-DD`.",
    )
    .with_impact(65.0)
}

fn check_expiry_date(spec: &SuppressionSpec<'_>, until_date: NaiveDate) -> Option<Finding> {
    let span = Span::lines(spec.file, spec.sup.line, spec.sup.line);
    if until_date < spec.today {
        return Some(expired_finding(spec, span, until_date));
    }
    let days = (until_date - spec.today).num_days();
    if spec.is_new && days > i64::from(spec.cfg.suppressions.max_days) {
        return Some(horizon_finding(spec, span, days));
    }
    None
}

fn expired_finding(spec: &SuppressionSpec<'_>, span: Span, until_date: NaiveDate) -> Finding {
    Finding::new(
        "CK_GUARD_SUPPRESSION_EXPIRED",
        Blade::Guard,
        Severity::Error,
        span,
    )
    .with_advice(
        format!(
            "inline suppression `{}` expired on {until_date}",
            spec.sup.marker
        ),
        "Resolve the underlying issue and remove this expired suppression.",
    )
    .with_impact(75.0)
}

fn horizon_finding(spec: &SuppressionSpec<'_>, span: Span, days: i64) -> Finding {
    Finding::new(
        "CK_GUARD_SUPPRESSION_HORIZON",
        Blade::Guard,
        Severity::Error,
        span,
    )
    .with_advice(
        format!(
            "suppression `{}` expiry ({days}d) exceeds max_days ({})",
            spec.sup.marker, spec.cfg.suppressions.max_days
        ),
        format!(
            "Set `until: YYYY-MM-DD` within {} days and include a short reason.",
            spec.cfg.suppressions.max_days
        ),
    )
    .with_impact(60.0)
}

fn missing_reason_finding(spec: &SuppressionSpec<'_>) -> Finding {
    Finding::new(
        "CK_GUARD_SUPPRESSION_NO_REASON",
        Blade::Guard,
        Severity::Error,
        Span::lines(spec.file, spec.sup.line, spec.sup.line),
    )
    .with_advice(
        format!(
            "new suppression `{}` lacks an explanatory reason before `until:`",
            spec.sup.marker
        ),
        "Document why the suppression is needed (e.g. `-- legacy FFI boundary until: YYYY-MM-DD`).",
    )
    .with_impact(60.0)
}

/// Extracts `until: YYYY-MM-DD` or `until=YYYY-MM-DD` from a comment line safely across UTF-8 boundaries.
#[must_use]
pub fn parse_until_date(line: &str) -> Option<NaiveDate> {
    let lower = line.to_ascii_lowercase();
    let idx = lower.find("until")?;
    let rest = &lower[idx + 5..];
    let trimmed = rest.trim_start_matches([':', '=', ' ']);
    let prefix: String = trimmed.chars().take(10).collect();
    if prefix.len() != 10 {
        return None;
    }
    NaiveDate::parse_from_str(&prefix, "%Y-%m-%d").ok()
}

fn has_suppression_reason(full_line: &str) -> bool {
    let mut cleaned = strip_until_clause(full_line);
    cleaned = strip_rust_allow_attr(&cleaned);
    let mut lower = cleaned.to_ascii_lowercase();
    for tok in DIRECTIVE_TOKENS {
        lower = lower.replace(tok, " ");
    }
    let no_brackets = strip_bracketed_codes(&lower);
    no_brackets
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .any(|w| w.len() >= 3 && !is_lint_code_token(w))
}

fn strip_until_clause(line: &str) -> String {
    let lower = line.to_ascii_lowercase();
    let Some(idx) = lower.find("until") else {
        return line.to_string();
    };
    let mut end = idx + 5;
    while end < lower.len() && matches!(lower.as_bytes()[end], b':' | b'=' | b' ') {
        end += 1;
    }
    let date_bytes = lower[end..]
        .chars()
        .take(10)
        .map(char::len_utf8)
        .sum::<usize>();
    let mut out = String::with_capacity(line.len());
    out.push_str(&line[..idx]);
    out.push_str(&line[end + date_bytes..]);
    out
}

fn strip_rust_allow_attr(line: &str) -> String {
    let mut out = line.to_string();
    for pat in ["#![allow(", "#[allow("] {
        if let Some(start) = out.find(pat)
            && let Some(rel_end) = out[start..].find(")]")
        {
            out.replace_range(start..start + rel_end + 2, " ");
        }
    }
    out
}

fn strip_bracketed_codes(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut depth = 0usize;
    for ch in s.chars() {
        match ch {
            '[' => depth += 1,
            ']' => depth = depth.saturating_sub(1),
            _ if depth == 0 => out.push(ch),
            _ => {}
        }
    }
    out
}

fn is_lint_code_token(w: &str) -> bool {
    let letters = w.bytes().take_while(u8::is_ascii_alphabetic).count();
    letters > 0
        && letters <= 4
        && letters < w.len()
        && w[letters..].bytes().all(|b| b.is_ascii_digit())
}
