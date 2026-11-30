//! CLI handler and formatters for `codeknife score`.

use std::path::Path;

use anyhow::{Result, bail};
use codeknife_core::baseline::Baseline;
use codeknife_core::finding::Finding;
use codeknife_core::git::GitContext;
use codeknife_format::ResolvedFormat;
use codeknife_intel::{
    ScoreReport, append_history, attach_history, compute_score, read_history, to_history_entry,
};

use crate::cli::Command;
use crate::context::load_context;
use crate::report::CliEnv;
use crate::runner::{SuiteRequest, run_static_suite};

pub(crate) fn cmd_score(env: &CliEnv<'_>) -> Result<u8> {
    let Command::Score {
        record,
        history,
        coverage,
    } = &env.cli.command
    else {
        bail!("expected score command");
    };
    let ctx = load_context(env.cli, env.root)?;
    let suite = run_static_suite(
        &ctx,
        &SuiteRequest {
            scope: &env.scope,
            root: env.root,
            coverage_override: coverage.as_deref(),
            known_cli_flags: env.flags,
            use_changed_scope: env.scope.changed,
        },
    )?;
    let active = filter_active(env.root, suite.findings)?;
    let mut report = compute_score(&active, &suite.loosenings, &suite.metrics);
    let prior = read_history(env.root, *history)?;
    attach_history(&mut report, prior);
    if *record && !env.cli.no_cache {
        let sha = GitContext::discover(env.root)
            .ok()
            .flatten()
            .and_then(|g| g.head_sha());
        append_history(env.root, &to_history_entry(&report, sha))?;
        report.recorded = true;
    }
    print!("{}", render_score(&report, env.format)?);
    Ok(0)
}

fn filter_active(root: &Path, findings: Vec<Finding>) -> Result<Vec<Finding>> {
    match Baseline::load(root)? {
        Some(b) => Ok(b.filter_regressions(&findings).0),
        None => Ok(findings),
    }
}

fn render_score(report: &ScoreReport, fmt: ResolvedFormat) -> Result<String> {
    if matches!(fmt, ResolvedFormat::Json | ResolvedFormat::Sarif) {
        return Ok(format!("{}\n", serde_json::to_string_pretty(report)?));
    }
    let delta_str = report
        .delta
        .map_or_else(|| "n/a".into(), |d| format!("{d:+.1}"));
    if matches!(fmt, ResolvedFormat::Markdown) {
        return Ok(render_markdown_score(report, &delta_str));
    }
    if matches!(fmt, ResolvedFormat::Agent) {
        let mut lines = vec![format!(
            "CODEKNIFE score overall={:.1} grade={} delta={} spark={} files={} errors={} warnings={} infos={}",
            report.overall,
            report.grade,
            delta_str,
            report.sparkline,
            report.files_scanned,
            report.errors,
            report.warnings,
            report.infos
        )];
        for p in &report.pillars {
            lines.push(format!(
                "  PILLAR {} weight={:.0}% score={:.1} findings={}",
                p.name,
                p.weight * 100.0,
                p.score,
                p.findings
            ));
        }
        return Ok(format!("{}\n", lines.join("\n")));
    }
    Ok(render_human_score(report, &delta_str))
}

fn render_human_score(report: &ScoreReport, delta_str: &str) -> String {
    let mut out = format!(
        "CodeKnife Health Scorecard: {:.1}/100 (Grade {}) | trend {} ({delta_str})\n",
        report.overall, report.grade, report.sparkline
    );
    out.push_str(&format!(
        "Files: {} | Code lines: {} | Errors: {} | Warnings: {} | Info: {}\n",
        report.files_scanned, report.code_lines, report.errors, report.warnings, report.infos
    ));
    for p in &report.pillars {
        out.push_str(&format!(
            "  {:<14} ({:>2}%)  {:>5.1}/100  [{} finding(s)]\n",
            p.name,
            (p.weight * 100.0) as usize,
            p.score,
            p.findings
        ));
    }
    out
}

fn render_markdown_score(report: &ScoreReport, delta_str: &str) -> String {
    let mut out = format!(
        "## CodeKnife Health Scorecard — **{:.1}/100 ({})**\n\n\
         Trend `{}` ({delta_str}) | Files: {} | Errors: {} | Warnings: {}\n\n\
         | Pillar | Weight | Score | Findings |\n| --- | ---: | ---: | ---: |\n",
        report.overall,
        report.grade,
        report.sparkline,
        report.files_scanned,
        report.errors,
        report.warnings
    );
    for p in &report.pillars {
        out.push_str(&format!(
            "| {} | {:.0}% | {:.1} | {} |\n",
            p.name,
            p.weight * 100.0,
            p.score,
            p.findings
        ));
    }
    out
}
