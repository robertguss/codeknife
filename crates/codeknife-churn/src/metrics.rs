//! Hotspot, thrash, bloat velocity, and temporal coupling finding emitters.

use std::collections::{BTreeSet, HashMap};

use codeknife_core::config::{Config, Strictness};
use codeknife_core::finding::{AsciiPicture, Blade, Finding, RelatedSpan, Severity, Span};
use codeknife_core::model::{CodeModel, SourceFile};

pub(crate) struct FileChurnCtx<'a> {
    pub cfg: &'a Config,
    pub file: &'a SourceFile,
    pub commits: usize,
    pub recent_7d: usize,
    pub comp_sum: usize,
    pub max_fn_cog: usize,
    pub score: f64,
    pub growth: isize,
    pub earliest_old_lines: usize,
    pub commits_scanned: usize,
    pub days: u32,
}

pub(crate) struct CouplingInputs<'a> {
    pub model: &'a CodeModel,
    pub cfg: &'a Config,
    pub changed_files: Option<&'a BTreeSet<String>>,
    pub file_commits: &'a HashMap<String, usize>,
    pub pair_counts: &'a HashMap<(String, String), usize>,
    pub days: u32,
}

pub(crate) fn emit_file_churn_findings(ctx: &FileChurnCtx<'_>, findings: &mut Vec<Finding>) {
    emit_hotspot(ctx, findings);
    emit_thrash(ctx, findings);
    emit_bloat_velocity(ctx, findings);
}

fn emit_hotspot(ctx: &FileChurnCtx<'_>, findings: &mut Vec<Finding>) {
    let min_commits = ctx.cfg.thresholds.thrash_min_edits.max(4);
    if ctx.commits < min_commits || ctx.comp_sum < 20 || ctx.score < 100.0 {
        return;
    }
    let severity = if ctx.commits >= 6
        && (ctx.max_fn_cog > ctx.cfg.thresholds.max_cognitive_complexity || ctx.score >= 240.0)
    {
        Severity::Warning
    } else {
        Severity::Info
    };
    let span = Span::lines(&ctx.file.path, 1, ctx.file.total_lines.max(1));
    findings.push(
        Finding::new("CK_CHURN_HOTSPOT", Blade::Churn, severity, span)
            .with_advice(
                format!(
                    "Complexity × Churn hotspot: {} touched {} times in {}d with complexity sum {} (score {:.0})",
                    ctx.file.path, ctx.commits, ctx.days, ctx.comp_sum, ctx.score
                ),
                "Decompose the most volatile functions and cover branches before further feature edits.",
            )
            .with_impact(if severity == Severity::Warning { 78.0 } else { 42.0 })
            .with_metric(ctx.score)
            .with_picture(AsciiPicture::Bar {
                label: "hotspot".into(),
                length: (ctx.score as usize / 10).clamp(1, 30),
                most: 30,
            }),
    );
}

fn emit_thrash(ctx: &FileChurnCtx<'_>, findings: &mut Vec<Finding>) {
    let thrash_min = ctx.cfg.thresholds.thrash_min_edits.max(3);
    if ctx.recent_7d < thrash_min {
        return;
    }
    let is_bootstrap = ctx.commits_scanned <= 12;
    let severity = if !is_bootstrap
        && (ctx.recent_7d >= thrash_min + 2
            || (ctx.cfg.strictness == Strictness::Strict && ctx.recent_7d > thrash_min))
    {
        Severity::Warning
    } else {
        Severity::Info
    };
    let span = Span::lines(&ctx.file.path, 1, ctx.file.total_lines.max(1));
    findings.push(
        Finding::new("CK_CHURN_THRASH", Blade::Churn, severity, span)
            .with_advice(
                format!(
                    "Commit thrash: {} modified {} times in the last 7 days (threshold {})",
                    ctx.file.path, ctx.recent_7d, thrash_min
                ),
                "Stabilize the module interface and verify behavior with focused tests before editing again.",
            )
            .with_impact(if severity == Severity::Warning { 72.0 } else { 35.0 })
            .with_metric(ctx.recent_7d as f64),
    );
}

fn emit_bloat_velocity(ctx: &FileChurnCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.earliest_old_lines < 60
        || ctx.growth < 200
        || ctx.file.total_lines < ctx.cfg.thresholds.warn_file_lines
    {
        return;
    }
    let span = Span::lines(&ctx.file.path, 1, ctx.file.total_lines.max(1));
    findings.push(
        Finding::new("CK_CHURN_BLOAT_VELOCITY", Blade::Churn, Severity::Warning, span)
            .with_advice(
                format!(
                    "Rapid file growth: {} grew by +{} lines in {}d (now {} lines)",
                    ctx.file.path, ctx.growth, ctx.days, ctx.file.total_lines
                ),
                "Split newly added responsibilities into cohesive submodules before reaching the hard file cap.",
            )
            .with_impact(68.0)
            .with_metric(ctx.growth as f64),
    );
}

pub(crate) fn emit_temporal_coupling(inp: &CouplingInputs<'_>, findings: &mut Vec<Finding>) {
    let min_together = inp.cfg.thresholds.temporal_coupling_min_commits.max(3);
    let mut coupled = collect_coupled_pairs(inp, min_together);
    coupled.sort_by(|x, y| {
        y.3.partial_cmp(&x.3)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| x.0.cmp(y.0))
    });
    for (a, b, together, ratio) in coupled.into_iter().take(15) {
        findings.push(build_coupling_finding(
            inp,
            (a, b, together, ratio),
            min_together,
        ));
    }
}

fn collect_coupled_pairs<'a>(
    inp: &'a CouplingInputs<'_>,
    min_together: usize,
) -> Vec<(&'a String, &'a String, usize, f64)> {
    let min_ratio = inp.cfg.thresholds.temporal_coupling_ratio;
    let mut coupled = Vec::new();
    for ((a, b), &together) in inp.pair_counts {
        if together < min_together || !pair_matches_changed(a, b, inp.changed_files) {
            continue;
        }
        let ca = inp.file_commits.get(a).copied().unwrap_or(together);
        let cb = inp.file_commits.get(b).copied().unwrap_or(together);
        let ratio = (together as f64) / (ca.max(cb).max(1) as f64);
        if ratio >= min_ratio {
            coupled.push((a, b, together, ratio));
        }
    }
    coupled
}

fn pair_matches_changed(a: &str, b: &str, changed_files: Option<&BTreeSet<String>>) -> bool {
    changed_files.is_none_or(|filter| filter.contains(a) || filter.contains(b))
}

fn build_coupling_finding(
    inp: &CouplingInputs<'_>,
    (a, b, together, ratio): (&str, &str, usize, f64),
    min_together: usize,
) -> Finding {
    let same_dir = a.rsplit_once('/').map(|(d, _)| d) == b.rsplit_once('/').map(|(d, _)| d);
    let severity = if !same_dir && together >= min_together + 2 && ratio >= 0.75 {
        Severity::Warning
    } else {
        Severity::Info
    };
    let end_line = inp
        .model
        .files_by_path
        .get(a)
        .map(|&fid| inp.model.file(fid).total_lines.max(1))
        .unwrap_or(1);
    Finding::new("CK_CHURN_TEMPORAL_COUPLING", Blade::Churn, severity, Span::lines(a, 1, end_line))
        .with_advice(
            format!(
                "Temporal coupling: {a} and {b} changed together in {together} of commits ({:.0}% over {}d)",
                ratio * 100.0,
                inp.days
            ),
            "Consider co-locating shared logic behind one boundary so changes do not require synchronized edits.",
        )
        .with_impact(if severity == Severity::Warning { 66.0 } else { 38.0 })
        .with_metric(ratio * 100.0)
        .with_evidence(vec![RelatedSpan {
            file: b.to_string(),
            line: 1,
            label: format!("co-changed {together} times"),
        }])
}
