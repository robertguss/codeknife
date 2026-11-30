//! Inline suppression rule validation and `until: YYYY-MM-DD` expiry parsing.

use chrono::NaiveDate;

use crate::config::Config;
use crate::finding::{Blade, Finding, Severity, Span};
use crate::model::Suppression;

/// Parameters describing one suppression site check.
pub struct SuppressionSpec<'a> {
    pub file: &'a str,
    pub sup: &'a Suppression,
    pub cfg: &'a Config,
    pub today: NaiveDate,
    pub is_new: bool,
}

/// Validates a single inline suppression against `always_block`, `until: YYYY-MM-DD`, and `max_days`.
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
        return check_expiry_date(spec, until_date);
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

/// Extracts `until: YYYY-MM-DD` or `until=YYYY-MM-DD` from a comment line.
#[must_use]
pub fn parse_until_date(line: &str) -> Option<NaiveDate> {
    let lower = line.to_ascii_lowercase();
    let idx = lower.find("until")?;
    let rest = &line[idx + 5..];
    let trimmed = rest.trim_start_matches([':', '=', ' ']);
    if trimmed.len() < 10 {
        return None;
    }
    NaiveDate::parse_from_str(&trimmed[..10], "%Y-%m-%d").ok()
}
