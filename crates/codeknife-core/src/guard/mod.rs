//! Anti-tamper loosening detection and R6 suppression expiry verification.

mod config_diff;
mod suppressions;

use std::collections::{BTreeSet, HashMap};
use std::path::Path;

use anyhow::Result;
use chrono::{Local, NaiveDate};

use crate::baseline::{BASELINE_FILE, Baseline};
use crate::config::Config;
use crate::finding::Finding;
use crate::git::GitContext;
use crate::model::CodeModel;

use self::config_diff::{GuardTarget, check_arch_loosenings, check_config_loosenings};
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
        root: target.root,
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

fn check_baseline_loosenings(t: &GuardTarget<'_>, loosenings: &mut Vec<String>) -> Result<()> {
    let old_b = match t.git.read_file_in_scope(t.root, t.rev, BASELINE_FILE)? {
        Some(raw) => Baseline::parse(&raw).unwrap_or_default(),
        None => return Ok(()),
    };
    let new_b = Baseline::load(t.root)?.unwrap_or_default();
    loosenings.extend(old_b.diff_loosenings(&new_b));
    Ok(())
}

struct SuppressionCtx<'a> {
    model: &'a CodeModel,
    root: &'a Path,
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
            let old_text = load_old_file(&mut cache, (self.git, self.root, self.rev), &file.path)?;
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
    (git, root, rev): (&GitContext, &Path, &str),
    path: &str,
) -> Result<String> {
    if let Some(cached) = cache.get(path) {
        return Ok(cached.clone());
    }
    let txt = git.read_file_in_scope(root, rev, path)?.unwrap_or_default();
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

        // Non-ASCII chars after until: must not panic and missing reason must fail
        assert_eq!(
            parse_until_date("// noqa until: 2026-12-15 日本語"),
            NaiveDate::from_ymd_opt(2026, 12, 15)
        );
        assert_eq!(parse_until_date("// noqa until: 日本語"), None);

        let no_reason = Suppression {
            file: FileId(0),
            line: 8,
            marker: "eslint-disable".into(),
            full_line: "// eslint-disable-next-line until: 2026-12-15".into(),
            kind: SuppressionKind::Style,
            enclosing_symbol: None,
        };
        let f3 = check_suppression_line(&SuppressionSpec {
            file: "a.ts",
            sup: &no_reason,
            cfg: &cfg,
            today,
            is_new: true,
        })
        .unwrap();
        assert_eq!(f3.rule, "CK_GUARD_SUPPRESSION_NO_REASON");
    }

    #[test]
    fn detects_disabled_blade_and_removed_arch_rule() {
        let old_cfg = Config::default();
        let mut new_cfg = Config::default();
        new_cfg.blades.sec = false;
        let mut out = Vec::new();
        config_diff::check_blade_and_strict_loosenings(&old_cfg, &new_cfg, &mut out);
        assert!(out.iter().any(|l| l.contains("blades.sec")));

        let old_arch = crate::config::ArchConfig::parse_toml(
            "[[deny]]\nfrom = \"domain/**\"\nto = \"infra/**\"\n",
        )
        .unwrap();
        let new_arch = crate::config::ArchConfig::default();
        let mut arch_out = Vec::new();
        config_diff::diff_arch_rules(&old_arch, &new_arch, &mut arch_out);
        assert!(arch_out.iter().any(|l| l.contains("[[deny]]")));
    }
}
