//! Anti-tamper loosening detection and R6 suppression expiry verification.

mod suppressions;

use std::collections::{BTreeSet, HashMap};
use std::path::Path;

use anyhow::Result;
use chrono::{Local, NaiveDate};

use crate::baseline::{BASELINE_FILE, Baseline};
use crate::config::{ARCH_FILE, CONFIG_FILE, Config, Thresholds};
use crate::finding::Finding;
use crate::git::GitContext;
use crate::model::CodeModel;

pub use self::suppressions::{SuppressionSpec, check_suppression_line, parse_until_date};

/// Scope options controlling base revision and changed-file filtering for guard checks.
#[derive(Debug, Clone, Copy, Default)]
pub struct GuardScope<'a> {
    pub base_rev: Option<&'a str>,
    pub changed_files: Option<&'a BTreeSet<String>>,
}

/// Evaluates config/baseline weakenings against `scope.base_rev` and validates suppressions.
pub fn evaluate_guard(
    root: &Path,
    model: &CodeModel,
    current_cfg: &Config,
    scope: &GuardScope<'_>,
) -> Result<(Vec<String>, Vec<Finding>)> {
    let mut loosenings = Vec::new();
    let mut findings = Vec::new();
    let today = Local::now().date_naive();

    if let Some(git) = GitContext::discover(root)?
        && let Some(rev) = git.resolve_base_ref(scope.base_rev)
    {
        let target = GuardTarget {
            root,
            git: &git,
            rev: &rev,
            cfg: current_cfg,
        };
        run_git_guard(
            &target,
            (model, scope, today),
            (&mut loosenings, &mut findings),
        )?;
    } else {
        let guard = UnversionedGuard {
            cfg: current_cfg,
            today,
            scope,
        };
        scan_unversioned_suppressions(model, &guard, &mut findings);
    }
    Ok((loosenings, findings))
}

fn run_git_guard(
    target: &GuardTarget<'_>,
    (model, scope, today): (&CodeModel, &GuardScope<'_>, NaiveDate),
    (loosenings, findings): (&mut Vec<String>, &mut Vec<Finding>),
) -> Result<()> {
    check_config_loosenings(target, loosenings)?;
    check_baseline_loosenings(target, loosenings)?;
    check_arch_loosenings(target, loosenings)?;
    let ctx = SuppressionCtx {
        model,
        cfg: target.cfg,
        git: target.git,
        rev: target.rev,
        today,
        changed_files: scope.changed_files,
    };
    ctx.scan(loosenings, findings)
}

struct UnversionedGuard<'a> {
    cfg: &'a Config,
    today: NaiveDate,
    scope: &'a GuardScope<'a>,
}

fn scan_unversioned_suppressions(
    model: &CodeModel,
    guard: &UnversionedGuard<'_>,
    findings: &mut Vec<Finding>,
) {
    for file in &model.files {
        if guard
            .scope
            .changed_files
            .is_some_and(|filter| !filter.contains(&file.path))
        {
            continue;
        }
        for sup in &file.suppressions {
            let spec = SuppressionSpec {
                file: &file.path,
                sup,
                cfg: guard.cfg,
                today: guard.today,
                is_new: false,
            };
            if let Some(finding) = check_suppression_line(&spec) {
                findings.push(finding);
            }
        }
    }
}

struct GuardTarget<'a> {
    root: &'a Path,
    git: &'a GitContext,
    rev: &'a str,
    cfg: &'a Config,
}

fn check_config_loosenings(t: &GuardTarget<'_>, loosenings: &mut Vec<String>) -> Result<()> {
    let Some(old_raw) = t.git.read_file_at_rev(t.rev, CONFIG_FILE)? else {
        return Ok(());
    };
    let Ok(old_cfg) = Config::parse_toml(&old_raw) else {
        return Ok(());
    };
    check_threshold_raises(&old_cfg.thresholds, &t.cfg.thresholds, loosenings);
    check_exclude_and_policy_loosenings(t, &old_cfg, loosenings);
    Ok(())
}

fn check_threshold_raises(old_t: &Thresholds, new_t: &Thresholds, out: &mut Vec<String>) {
    let pairs = [
        ("max_file_lines", old_t.max_file_lines, new_t.max_file_lines),
        (
            "warn_file_lines",
            old_t.warn_file_lines,
            new_t.warn_file_lines,
        ),
        ("max_fn_lines", old_t.max_fn_lines, new_t.max_fn_lines),
        (
            "max_cognitive_complexity",
            old_t.max_cognitive_complexity,
            new_t.max_cognitive_complexity,
        ),
        ("max_params", old_t.max_params, new_t.max_params),
        ("max_nesting", old_t.max_nesting, new_t.max_nesting),
    ];
    for (name, old_v, new_v) in pairs {
        if new_v > old_v {
            out.push(format!(
                "{CONFIG_FILE}: `{name}` raised from {old_v} to {new_v}"
            ));
        }
    }
    if new_t.max_crap > old_t.max_crap {
        out.push(format!(
            "{CONFIG_FILE}: `max_crap` raised from {:.1} to {:.1}",
            old_t.max_crap, new_t.max_crap
        ));
    }
}

fn check_exclude_and_policy_loosenings(
    t: &GuardTarget<'_>,
    old_cfg: &Config,
    loosenings: &mut Vec<String>,
) {
    for pat in &t.cfg.exclude {
        if !old_cfg.exclude.contains(pat) {
            loosenings.push(format!("{CONFIG_FILE}: added exclude pattern `{pat}`"));
        }
    }
    if !t.root.join(CONFIG_FILE).exists() {
        loosenings.push(format!("{CONFIG_FILE}: deleted"));
    }
    for removed in &old_cfg.suppressions.always_block {
        if !t.cfg.suppressions.always_block.contains(removed) {
            loosenings.push(format!(
                "{CONFIG_FILE}: removed `{removed}` from suppressions.always_block"
            ));
        }
    }
}

fn check_baseline_loosenings(t: &GuardTarget<'_>, loosenings: &mut Vec<String>) -> Result<()> {
    let old_b = match t.git.read_file_at_rev(t.rev, BASELINE_FILE)? {
        Some(raw) => Baseline::parse(&raw).unwrap_or_default(),
        None => return Ok(()),
    };
    let new_b = Baseline::load(t.root)?.unwrap_or_default();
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

fn check_arch_loosenings(t: &GuardTarget<'_>, loosenings: &mut Vec<String>) -> Result<()> {
    if t.git.read_file_at_rev(t.rev, ARCH_FILE)?.is_some() && !t.root.join(ARCH_FILE).exists() {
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

impl SuppressionCtx<'_> {
    fn scan(&self, loosenings: &mut Vec<String>, findings: &mut Vec<Finding>) -> Result<()> {
        let mut cache: HashMap<String, String> = HashMap::new();
        for file in &self.model.files {
            if file.suppressions.is_empty()
                || self
                    .changed_files
                    .is_some_and(|filter| !filter.contains(&file.path))
            {
                continue;
            }
            let old_text = load_old_file(&mut cache, self.git, self.rev, &file.path)?;
            self.scan_file_suppressions(file, &old_text, loosenings, findings);
        }
        Ok(())
    }

    fn scan_file_suppressions(
        &self,
        file: &crate::model::SourceFile,
        old_text: &str,
        loosenings: &mut Vec<String>,
        findings: &mut Vec<Finding>,
    ) {
        let mut seen_new: HashMap<&str, usize> = HashMap::new();
        for sup in &file.suppressions {
            let old_c = old_text.lines().filter(|l| l.contains(&sup.marker)).count();
            let cur_idx = seen_new.entry(sup.marker.as_str()).or_insert(0);
            *cur_idx += 1;
            let is_new = *cur_idx > old_c;
            if is_new {
                loosenings.push(format!(
                    "{}:{}: added suppression `{}`",
                    file.path, sup.line, sup.marker
                ));
            }
            let spec = SuppressionSpec {
                file: &file.path,
                sup,
                cfg: self.cfg,
                today: self.today,
                is_new,
            };
            if let Some(f) = check_suppression_line(&spec) {
                findings.push(f);
            }
        }
    }
}

fn load_old_file(
    cache: &mut HashMap<String, String>,
    git: &GitContext,
    rev: &str,
    path: &str,
) -> Result<String> {
    if let Some(cached) = cache.get(path) {
        return Ok(cached.clone());
    }
    let txt = git.read_file_at_rev(rev, path)?.unwrap_or_default();
    cache.insert(path.to_string(), txt.clone());
    Ok(txt)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{FileId, Suppression, SuppressionKind};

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
        let f = check_suppression_line(&SuppressionSpec {
            file: "a.ts",
            sup: &expired,
            cfg: &cfg,
            today,
            is_new: false,
        })
        .unwrap();
        assert_eq!(f.rule, "CK_GUARD_SUPPRESSION_EXPIRED");

        let blocked = Suppression {
            file: FileId(0),
            line: 5,
            marker: "@ts-ignore".into(),
            full_line: "// @ts-ignore until: 2026-12-15".into(),
            kind: SuppressionKind::Safety,
            enclosing_symbol: None,
        };
        let f2 = check_suppression_line(&SuppressionSpec {
            file: "a.ts",
            sup: &blocked,
            cfg: &cfg,
            today,
            is_new: true,
        })
        .unwrap();
        assert_eq!(f2.rule, "CK_GUARD_ALWAYS_BLOCK_SUPPRESSION");
    }
}
