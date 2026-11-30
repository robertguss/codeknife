//! Single-call `codeknife verify` pipeline: optional autofix -> static quality gate -> smart tests -> work orders.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::time::Instant;

use anyhow::{Result, bail};
use codeknife_core::baseline::{BASELINE_FILE, Baseline};
use codeknife_core::config::Config;
use codeknife_core::finding::{Finding, Severity};
use codeknife_fix::smart_test::{SmartTestOptions, SmartTestOutcome, run_smart_tests};
use codeknife_fix::{FixOptions, FixReport, run_fixes};
use codeknife_format::ResolvedFormat;
use codeknife_intel::{WorkOrder, WorkOrderInput, synthesize_work_orders};
use serde::{Deserialize, Serialize};

use crate::cli::Command;
use crate::context::{AnalysisContext, RunScope, load_context_scoped, resolve_changed_or_all};
use crate::intel_cmd::render_work_orders;
use crate::report::CliEnv;
use crate::runner::{SuiteRequest, run_static_suite};

#[derive(Debug, Clone, Default)]
pub(crate) struct VerifyOpts {
    pub fix: bool,
    pub aggressive: bool,
    pub toolchains: bool,
    pub skip_tests: bool,
    pub test_cmd: Option<String>,
    pub coverage: Option<PathBuf>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(crate) struct VerifyReport {
    pub passed: bool,
    pub elapsed_ms: u64,
    pub fix: Option<FixReport>,
    pub check_passed: bool,
    pub errors: usize,
    pub warnings: usize,
    pub infos: usize,
    pub loosenings: Vec<String>,
    pub tests: Option<SmartTestOutcome>,
    pub work_orders: Vec<WorkOrder>,
    pub notes: Vec<String>,
}

pub(crate) fn cmd_verify(env: &CliEnv<'_>) -> Result<u8> {
    let Command::Verify {
        fix,
        aggressive,
        toolchains,
        skip_tests,
        test_cmd,
        coverage,
    } = &env.cli.command
    else {
        bail!("expected verify command");
    };
    let opts = VerifyOpts {
        fix: *fix,
        aggressive: *aggressive,
        toolchains: *toolchains,
        skip_tests: *skip_tests,
        test_cmd: test_cmd.clone(),
        coverage: coverage.clone(),
    };
    let report = run_verify(env.root, &env.scope, env.flags, &opts)?;
    print!("{}", render_verify(&report, env.format)?);
    Ok(u8::from(!report.passed))
}

pub(crate) fn run_verify(
    root: &Path,
    scope: &RunScope,
    flags: &BTreeSet<String>,
    opts: &VerifyOpts,
) -> Result<VerifyReport> {
    let started = Instant::now();
    let fix_report = run_optional_fix(root, scope, opts)?;
    let ctx = load_context_scoped(scope, root)?;
    let mut suite = run_static_suite(
        &ctx,
        &SuiteRequest {
            scope,
            root,
            coverage_override: opts.coverage.as_deref(),
            known_cli_flags: flags,
            use_changed_scope: scope.changed,
        },
    )?;
    let raw = std::mem::take(&mut suite.findings);
    let active = filter_active_with_note(root, raw, &mut suite.notes)?;
    let (errors, warnings, infos) = tally_severity(&active);
    let check_passed = errors == 0 && warnings == 0 && suite.loosenings.is_empty();
    let tests = run_optional_tests(root, scope, &ctx, opts)?;
    let passed = check_passed && tests.as_ref().is_none_or(|t| t.passed);
    let work_orders = build_failure_orders(&ctx, &suite, &active, passed);
    Ok(VerifyReport {
        passed,
        elapsed_ms: started.elapsed().as_millis() as u64,
        fix: fix_report,
        check_passed,
        errors,
        warnings,
        infos,
        loosenings: suite.loosenings,
        tests,
        work_orders,
        notes: suite.notes,
    })
}

fn filter_active_with_note(
    root: &Path,
    findings: Vec<Finding>,
    notes: &mut Vec<String>,
) -> Result<Vec<Finding>> {
    let (active, baselined) = filter_baseline(root, findings)?;
    if baselined > 0 {
        notes.push(format!(
            "{baselined} finding(s) suppressed by {BASELINE_FILE}"
        ));
    }
    Ok(active)
}

fn build_failure_orders(
    ctx: &AnalysisContext,
    suite: &crate::runner::StaticSuiteResult,
    active: &[Finding],
    passed: bool,
) -> Vec<WorkOrder> {
    if passed {
        return Vec::new();
    }
    synthesize_work_orders(&WorkOrderInput {
        model: &ctx.model,
        graph: &ctx.graph,
        findings: active,
        metrics: &suite.metrics,
        churn_counts: &suite.churn_counts,
        top: 6,
    })
}

fn run_optional_fix(root: &Path, scope: &RunScope, opts: &VerifyOpts) -> Result<Option<FixReport>> {
    if !opts.fix {
        return Ok(None);
    }
    let cfg = Config::load(root, scope.strict)?;
    let report = run_fixes(
        root,
        &cfg,
        &FixOptions {
            write: true,
            verify: opts.test_cmd.is_some(),
            verify_cmd: opts.test_cmd.clone(),
            aggressive: opts.aggressive,
            toolchains: opts.toolchains,
            max_passes: 3,
            no_cache: scope.no_cache,
        },
    )?;
    Ok(Some(report))
}

fn filter_baseline(root: &Path, findings: Vec<Finding>) -> Result<(Vec<Finding>, usize)> {
    match Baseline::load(root)? {
        Some(b) => Ok(b.filter_regressions(&findings)),
        None => Ok((findings, 0)),
    }
}

fn tally_severity(findings: &[Finding]) -> (usize, usize, usize) {
    let mut counts = (0usize, 0usize, 0usize);
    for f in findings {
        match f.severity {
            Severity::Error => counts.0 += 1,
            Severity::Warning => counts.1 += 1,
            Severity::Info => counts.2 += 1,
        }
    }
    counts
}

fn run_optional_tests(
    root: &Path,
    scope: &RunScope,
    ctx: &AnalysisContext,
    opts: &VerifyOpts,
) -> Result<Option<SmartTestOutcome>> {
    if opts.skip_tests {
        return Ok(None);
    }
    let targets = resolve_changed_or_all(root, scope, ctx)?;
    let outcome = run_smart_tests(
        &ctx.model,
        &ctx.graph,
        &targets,
        &SmartTestOptions {
            dry_run: false,
            test_cmd_override: opts.test_cmd.clone(),
        },
    )?;
    Ok(Some(outcome))
}

pub(crate) fn render_verify(report: &VerifyReport, fmt: ResolvedFormat) -> Result<String> {
    if matches!(fmt, ResolvedFormat::Json | ResolvedFormat::Sarif) {
        return Ok(format!("{}\n", serde_json::to_string_pretty(report)?));
    }
    let status = if report.passed { "pass" } else { "fail" };
    let test_state = match &report.tests {
        None => "skipped",
        Some(t) if t.passed => "pass",
        Some(_) => "fail",
    };
    let mut lines = vec![format!(
        "CODEKNIFE verify status={status} check={} errors={} warnings={} infos={} tests={test_state} elapsed_ms={}",
        if report.check_passed { "pass" } else { "fail" },
        report.errors,
        report.warnings,
        report.infos,
        report.elapsed_ms
    )];
    if let Some(ref fix) = report.fix {
        lines.push(format!(
            "  FIX applied={} reverted={} files={}",
            fix.applied.len(),
            fix.reverted.len(),
            fix.files_modified.len()
        ));
    }
    for l in &report.loosenings {
        lines.push(format!("  LOOSENING: {l}"));
    }
    if !report.work_orders.is_empty() {
        lines.push(
            render_work_orders(&report.work_orders, ResolvedFormat::Agent)?
                .trim_end()
                .into(),
        );
    }
    Ok(format!("{}\n", lines.join("\n")))
}
