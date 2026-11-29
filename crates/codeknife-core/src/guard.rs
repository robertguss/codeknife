//! Anti-tamper loosening detection and R6 suppression expiry verification.

use std::collections::{BTreeSet, HashMap};
use std::path::Path;

use anyhow::Result;
use chrono::{Local, NaiveDate};

use crate::baseline::{BASELINE_FILE, Baseline};
use crate::config::{ARCH_FILE, CONFIG_FILE, Config};
use crate::finding::{Blade, Finding, Severity, Span};
use crate::git::GitContext;
use crate::model::{CodeModel, Suppression};

/// Evaluates config/baseline weakenings against `base_rev` and checks all suppression policies.
pub fn evaluate_guard(
    root: &Path,
    model: &CodeModel,
    current_cfg: &Config,
    base_rev: Option<&str>,
    changed_files: Option<&BTreeSet<String>>,
) -> Result<(Vec<String>, Vec<Finding>)> {
    let mut loosenings = Vec::new();
    let mut findings = Vec::new();
    let today = Local::now().date_naive();

    if let Some(git) = GitContext::discover(root)?
        && let Some(rev) = git.resolve_base_ref(base_rev)
    {
        check_config_loosenings(root, &git, &rev, current_cfg, &mut loosenings)?;
        check_baseline_loosenings(root, &git, &rev, &mut loosenings)?;
        check_arch_loosenings(root, &git, &rev, &mut loosenings)?;
        let ctx = SuppressionCtx {
            model,
            cfg: current_cfg,
            git: &git,
            rev: &rev,
            today,
            changed_files,
        };
        check_new_and_expired_suppressions(&ctx, &mut loosenings, &mut findings)?;
    } else {
        // Without git history, still validate all suppression expiries and always_block entries.
        for file in &model.files {
            if let Some(filter) = changed_files
                && !filter.contains(&file.path)
            {
                continue;
            }
            for sup in &file.suppressions {
                if let Some(f) = check_suppression_line(&file.path, sup, current_cfg, today, false)
                {
                    findings.push(f);
                }
            }
        }
    }

    Ok((loosenings, findings))
}

fn check_config_loosenings(
    root: &Path,
    git: &GitContext,
    rev: &str,
    new_cfg: &Config,
    loosenings: &mut Vec<String>,
) -> Result<()> {
    let Some(old_raw) = git.read_file_at_rev(rev, CONFIG_FILE)? else {
        return Ok(());
    };
    let old_cfg = match Config::parse_toml(&old_raw) {
        Ok(c) => c,
        Err(_) => return Ok(()),
    };
    let check_max = |name: &str, old_v: usize, new_v: usize, out: &mut Vec<String>| {
        if new_v > old_v {
            out.push(format!(
                "{CONFIG_FILE}: `{name}` raised from {old_v} to {new_v}"
            ));
        }
    };
    check_max(
        "max_file_lines",
        old_cfg.thresholds.max_file_lines,
        new_cfg.thresholds.max_file_lines,
        loosenings,
    );
    check_max(
        "warn_file_lines",
        old_cfg.thresholds.warn_file_lines,
        new_cfg.thresholds.warn_file_lines,
        loosenings,
    );
    check_max(
        "max_fn_lines",
        old_cfg.thresholds.max_fn_lines,
        new_cfg.thresholds.max_fn_lines,
        loosenings,
    );
    check_max(
        "max_cognitive_complexity",
        old_cfg.thresholds.max_cognitive_complexity,
        new_cfg.thresholds.max_cognitive_complexity,
        loosenings,
    );
    check_max(
        "max_params",
        old_cfg.thresholds.max_params,
        new_cfg.thresholds.max_params,
        loosenings,
    );
    check_max(
        "max_nesting",
        old_cfg.thresholds.max_nesting,
        new_cfg.thresholds.max_nesting,
        loosenings,
    );

    if new_cfg.thresholds.max_crap > old_cfg.thresholds.max_crap {
        loosenings.push(format!(
            "{CONFIG_FILE}: `max_crap` raised from {:.1} to {:.1}",
            old_cfg.thresholds.max_crap, new_cfg.thresholds.max_crap
        ));
    }
    if new_cfg.exclude.len() > old_cfg.exclude.len()
        || new_cfg.exclude.iter().any(|p| !old_cfg.exclude.contains(p))
    {
        for pat in &new_cfg.exclude {
            if !old_cfg.exclude.contains(pat) {
                loosenings.push(format!("{CONFIG_FILE}: added exclude pattern `{pat}`"));
            }
        }
    }
    if !root.join(CONFIG_FILE).exists() {
        loosenings.push(format!("{CONFIG_FILE}: deleted"));
    }
    for removed in &old_cfg.suppressions.always_block {
        if !new_cfg.suppressions.always_block.contains(removed) {
            loosenings.push(format!(
                "{CONFIG_FILE}: removed `{removed}` from suppressions.always_block"
            ));
        }
    }
    Ok(())
}

fn check_baseline_loosenings(
    root: &Path,
    git: &GitContext,
    rev: &str,
    loosenings: &mut Vec<String>,
) -> Result<()> {
    let old_b = match git.read_file_at_rev(rev, BASELINE_FILE)? {
        Some(raw) => Baseline::parse(&raw).unwrap_or_default(),
        None => return Ok(()),
    };
    let new_b = Baseline::load(root)?.unwrap_or_default();
    for (key, new_val) in &new_b.entries {
        match old_b.entries.get(key) {
            None => loosenings.push(format!(
                "{BASELINE_FILE}: added new entry `{} {} {}` ({new_val})",
                key.rule, key.file, key.symbol
            )),
            Some(old_val) if new_val > old_val => loosenings.push(format!(
                "{BASELINE_FILE}: grew `{} {} {}` from {old_val} to {new_val}",
                key.rule, key.file, key.symbol
            )),
            _ => {}
        }
    }
    Ok(())
}

fn check_arch_loosenings(
    root: &Path,
    git: &GitContext,
    rev: &str,
    loosenings: &mut Vec<String>,
) -> Result<()> {
    if git.read_file_at_rev(rev, ARCH_FILE)?.is_some() && !root.join(ARCH_FILE).exists() {
        loosenings.push(format!("{ARCH_FILE}: layer specification deleted"));
    }
    Ok(())
}

struct SuppressionCtx<'a> {
    model: &'a CodeModel,
    cfg: &'a Config,
    git: &'a GitContext,
    rev: &'a str,
    today: NaiveDate,
    changed_files: Option<&'a BTreeSet<String>>,
}

fn check_new_and_expired_suppressions(
    ctx: &SuppressionCtx<'_>,
    loosenings: &mut Vec<String>,
    findings: &mut Vec<Finding>,
) -> Result<()> {
    let mut old_file_cache: HashMap<String, String> = HashMap::new();

    for file in &ctx.model.files {
        if let Some(filter) = ctx.changed_files
            && !filter.contains(&file.path)
        {
            continue;
        }
        if file.suppressions.is_empty() {
            continue;
        }
        let old_text = if let Some(cached) = old_file_cache.get(&file.path) {
            cached.clone()
        } else {
            let txt = ctx
                .git
                .read_file_at_rev(ctx.rev, &file.path)?
                .unwrap_or_default();
            old_file_cache.insert(file.path.clone(), txt.clone());
            txt
        };
        let mut old_line_counts: HashMap<String, usize> = HashMap::new();
        for sup in &file.suppressions {
            let count = old_text.lines().filter(|l| l.contains(&sup.marker)).count();
            old_line_counts.insert(sup.marker.clone(), count);
        }
        let mut seen_new: HashMap<String, usize> = HashMap::new();
        for sup in &file.suppressions {
            let cur_idx = {
                let c = seen_new.entry(sup.marker.clone()).or_insert(0);
                *c += 1;
                *c
            };
            let old_c = old_line_counts.get(&sup.marker).copied().unwrap_or(0);
            let is_new = cur_idx > old_c;
            if is_new {
                loosenings.push(format!(
                    "{}:{}: added suppression `{}`",
                    file.path, sup.line, sup.marker
                ));
            }
            if let Some(f) = check_suppression_line(&file.path, sup, ctx.cfg, ctx.today, is_new) {
                findings.push(f);
            }
        }
    }
    Ok(())
}

/// Validates a single inline suppression against `always_block`, `until: YYYY-MM-DD`, and `max_days`.
#[must_use]
pub fn check_suppression_line(
    file: &str,
    sup: &Suppression,
    cfg: &Config,
    today: NaiveDate,
    is_new: bool,
) -> Option<Finding> {
    if cfg
        .suppressions
        .always_block
        .iter()
        .any(|b| sup.full_line.contains(b))
    {
        return Some(
            Finding::new(
                "CK_GUARD_ALWAYS_BLOCK_SUPPRESSION",
                Blade::Guard,
                Severity::Error,
                Span::lines(file, sup.line, sup.line),
                format!("forbidden suppression `{}` (configured in always_block)", sup.marker),
                "Remove the suppression and fix the underlying type, safety, or lint defect directly.",
            )
            .with_impact(85.0),
        );
    }

    if let Some(until_date) = parse_until_date(&sup.full_line) {
        if until_date < today {
            return Some(
                Finding::new(
                    "CK_GUARD_SUPPRESSION_EXPIRED",
                    Blade::Guard,
                    Severity::Error,
                    Span::lines(file, sup.line, sup.line),
                    format!(
                        "inline suppression `{}` expired on {until_date}",
                        sup.marker
                    ),
                    "Resolve the underlying issue and remove this expired suppression.",
                )
                .with_impact(75.0),
            );
        }
        let days = (until_date - today).num_days();
        if is_new && days > i64::from(cfg.suppressions.max_days) {
            return Some(
                Finding::new(
                    "CK_GUARD_SUPPRESSION_HORIZON",
                    Blade::Guard,
                    Severity::Error,
                    Span::lines(file, sup.line, sup.line),
                    format!(
                        "suppression `{}` expiry ({days}d) exceeds max_days ({})",
                        sup.marker, cfg.suppressions.max_days
                    ),
                    format!(
                        "Set `until: YYYY-MM-DD` within {} days and include a short reason.",
                        cfg.suppressions.max_days
                    ),
                )
                .with_impact(60.0),
            );
        }
    } else if is_new && cfg.suppressions.require_reason_and_expiry {
        return Some(
            Finding::new(
                "CK_GUARD_SUPPRESSION_NO_EXPIRY",
                Blade::Guard,
                Severity::Error,
                Span::lines(file, sup.line, sup.line),
                format!(
                    "new suppression `{}` lacks an `until: YYYY-MM-DD` expiry date",
                    sup.marker
                ),
                "Fix the root cause instead, or annotate with `reason: ... until: YYYY-MM-DD`.",
            )
            .with_impact(65.0),
        );
    }

    None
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{FileId, SuppressionKind};

    #[test]
    fn parses_until_date_and_flags_expired_and_always_block() {
        let today = NaiveDate::from_ymd_opt(2026, 11, 29).unwrap();
        let cfg = Config::default();

        assert_eq!(
            parse_until_date("// eslint-disable-next-line -- reason until: 2026-12-15"),
            NaiveDate::from_ymd_opt(2026, 12, 15)
        );

        let expired = Suppression {
            file: FileId(0),
            line: 12,
            marker: "eslint-disable".into(),
            full_line: "// eslint-disable-next-line until: 2026-01-01".into(),
            kind: SuppressionKind::Style,
            enclosing_symbol: None,
        };
        let f = check_suppression_line("a.ts", &expired, &cfg, today, false).unwrap();
        assert_eq!(f.rule, "CK_GUARD_SUPPRESSION_EXPIRED");

        let blocked = Suppression {
            file: FileId(0),
            line: 5,
            marker: "@ts-ignore".into(),
            full_line: "// @ts-ignore until: 2026-12-15".into(),
            kind: SuppressionKind::Safety,
            enclosing_symbol: None,
        };
        let f2 = check_suppression_line("a.ts", &blocked, &cfg, today, true).unwrap();
        assert_eq!(f2.rule, "CK_GUARD_ALWAYS_BLOCK_SUPPRESSION");
    }
}
