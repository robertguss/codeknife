//! Shared CLI invocation environment, baseline filtering, and report output rendering.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::time::Instant;

use anyhow::Result;
use codeknife_core::baseline::{BASELINE_FILE, Baseline};
use codeknife_core::finding::{Finding, PrRiskBrief, RunReport, Severity};
use codeknife_core::model::CodeModel;
use codeknife_format::{OutputFormat, ResolvedFormat, render};

use crate::cli::{Cli, FormatArg};
use crate::context::{AnalysisContext, RunScope};

pub(crate) struct CliEnv<'a> {
    pub cli: &'a Cli,
    pub scope: RunScope,
    pub root: &'a Path,
    pub format: ResolvedFormat,
    pub flags: &'a BTreeSet<String>,
}

pub(crate) struct ReportParams<'a> {
    pub command: &'a str,
    pub root: &'a Path,
    pub model: &'a CodeModel,
    pub format: ResolvedFormat,
    pub max_items: Option<usize>,
    pub raw_findings: Vec<Finding>,
    pub notes: Vec<String>,
    pub loosenings: Vec<String>,
    pub pr_brief: Option<PrRiskBrief>,
    pub ignore_baseline: bool,
    pub force_exit_zero: bool,
    pub started: Instant,
}

pub(crate) fn blade_report(
    command: &str,
    ctx: &AnalysisContext,
    env: &CliEnv<'_>,
    (raw_findings, notes, started): (Vec<Finding>, Vec<String>, Instant),
) -> Result<u8> {
    emit_report(ReportParams {
        command,
        root: env.root,
        model: &ctx.model,
        format: env.format,
        max_items: env.cli.max_items,
        raw_findings,
        notes,
        loosenings: Vec::new(),
        pr_brief: None,
        ignore_baseline: false,
        force_exit_zero: false,
        started,
    })
}

pub(crate) fn emit_report(p: ReportParams<'_>) -> Result<u8> {
    let format = p.format;
    let max_items = p.max_items;
    let report = assemble_run_report(p)?;
    let passed = report.passed;
    println!("{}", render(&report, format, max_items));
    Ok(u8::from(!passed))
}

pub(crate) fn assemble_run_report(mut p: ReportParams<'_>) -> Result<RunReport> {
    let (findings, baselined_count) = if p.ignore_baseline {
        (p.raw_findings, 0)
    } else {
        match Baseline::load(p.root)? {
            Some(b) => b.filter_regressions(&p.raw_findings),
            None => (p.raw_findings, 0),
        }
    };
    if baselined_count > 0 {
        p.notes.push(format!(
            "{baselined_count} finding(s) suppressed by {BASELINE_FILE}"
        ));
    }

    let has_blocking = findings
        .iter()
        .any(|f| matches!(f.severity, Severity::Error | Severity::Warning))
        || !p.loosenings.is_empty();
    let passed = p.force_exit_zero || !has_blocking;

    let mut report = RunReport {
        command: p.command.into(),
        root: p.root.display().to_string(),
        files_scanned: p.model.files.len(),
        elapsed_ms: p.started.elapsed().as_millis() as u64,
        passed,
        findings,
        loosenings: p.loosenings,
        notes: p.notes,
        pr_brief: p.pr_brief,
        ..Default::default()
    };
    report.tally();
    Ok(report)
}

pub(crate) fn resolve_output_path(root: &Path, out: &Path) -> PathBuf {
    if out.is_absolute() {
        out.to_path_buf()
    } else {
        root.join(out)
    }
}

pub(crate) fn map_format(f: FormatArg) -> OutputFormat {
    match f {
        FormatArg::Auto => OutputFormat::Auto,
        FormatArg::Human => OutputFormat::Human,
        FormatArg::Agent => OutputFormat::Agent,
        FormatArg::Json => OutputFormat::Json,
        FormatArg::Sarif => OutputFormat::Sarif,
        FormatArg::Markdown => OutputFormat::Markdown,
    }
}

pub(crate) fn collect_cli_flags(cmd: &clap::Command) -> BTreeSet<String> {
    let mut flags = BTreeSet::new();
    let mut stack = vec![cmd];
    while let Some(c) = stack.pop() {
        for arg in c.get_arguments() {
            if let Some(long) = arg.get_long() {
                flags.insert(format!("--{long}"));
            }
        }
        for sub in c.get_subcommands() {
            stack.push(sub);
        }
    }
    flags.insert("--help".into());
    flags.insert("--version".into());
    flags
}
