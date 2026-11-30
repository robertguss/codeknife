//! CLI handlers and output formatters for `codeknife fix` and `codeknife test`.

use anyhow::Result;
use codeknife_core::config::Config;
use codeknife_fix::smart_test::{SmartTestOptions, SmartTestOutcome, run_smart_tests};
use codeknife_fix::{FixOptions, FixReport, run_fixes};
use codeknife_format::ResolvedFormat;

use crate::cli::Command;
use crate::context::{load_context, resolve_changed_or_all};
use crate::report::CliEnv;

pub(crate) fn cmd_fix(env: &CliEnv<'_>) -> Result<u8> {
    let Command::Fix {
        write,
        verify,
        verify_cmd,
        aggressive,
        toolchains,
        max_passes,
    } = &env.cli.command
    else {
        anyhow::bail!("expected fix command");
    };
    let cfg = Config::load(env.root, env.cli.strict)?;
    let opts = FixOptions {
        write: *write,
        verify: *verify,
        verify_cmd: verify_cmd.clone(),
        aggressive: *aggressive,
        toolchains: *toolchains,
        max_passes: *max_passes,
        no_cache: env.cli.no_cache,
    };
    let report = run_fixes(env.root, &cfg, &opts)?;
    print!("{}", render_fix_report(&report, env.format)?);
    let total_fail =
        opts.verify && opts.write && report.applied.is_empty() && !report.reverted.is_empty();
    Ok(u8::from(total_fail))
}

pub(crate) fn cmd_smart_test(
    env: &CliEnv<'_>,
    dry_run: bool,
    test_cmd: Option<&str>,
) -> Result<u8> {
    let ctx = load_context(env.cli, env.root)?;
    let targets = resolve_changed_or_all(env.root, &env.scope, &ctx)?;
    let opts = SmartTestOptions {
        dry_run,
        test_cmd_override: test_cmd.map(str::to_string),
    };
    let outcome = run_smart_tests(&ctx.model, &ctx.graph, &targets, &opts)?;
    print!("{}", render_smart_test(&outcome, dry_run, env.format)?);
    Ok(u8::from(!outcome.passed))
}

fn render_fix_report(report: &FixReport, fmt: ResolvedFormat) -> Result<String> {
    if matches!(fmt, ResolvedFormat::Json | ResolvedFormat::Sarif) {
        return Ok(format!("{}\n", serde_json::to_string_pretty(report)?));
    }
    let mut lines = Vec::new();
    let mode = if report.dry_run { "dry-run" } else { "write" };
    if matches!(fmt, ResolvedFormat::Agent) {
        lines.push(format!(
            "CODEKNIFE fix mode={mode} passes={} applied={} reverted={} conflicts={} files={}",
            report.passes,
            report.applied.len(),
            report.reverted.len(),
            report.skipped_conflicts,
            report.files_modified.len()
        ));
    } else {
        let verb = if report.dry_run { "planned" } else { "applied" };
        lines.push(format!(
            "codeknife fix ({mode}): {verb} {} patch(es) across {} file(s), {} reverted ({} pass(es))",
            report.applied.len(),
            report.files_modified.len(),
            report.reverted.len(),
            report.passes
        ));
    }
    append_fix_details(report, &mut lines);
    Ok(format!("{}\n", lines.join("\n")))
}

fn append_fix_details(report: &FixReport, lines: &mut Vec<String>) {
    for p in &report.applied {
        lines.push(format!("  [FIX] {} | {}", p.rule, p.description));
    }
    for r in &report.reverted {
        lines.push(format!(
            "  [REVERT] {} | {} | {}",
            r.rule, r.description, r.reason
        ));
    }
    for n in &report.notes {
        lines.push(format!("  NOTE: {n}"));
    }
}

fn render_smart_test(
    outcome: &SmartTestOutcome,
    dry_run: bool,
    fmt: ResolvedFormat,
) -> Result<String> {
    if matches!(fmt, ResolvedFormat::Json | ResolvedFormat::Sarif) {
        return Ok(format!("{}\n", serde_json::to_string_pretty(outcome)?));
    }
    let status = if dry_run {
        "dry-run"
    } else if outcome.passed {
        "pass"
    } else {
        "fail"
    };
    let mut lines = vec![format!(
        "CODEKNIFE test status={status} changed={} targeted={} commands={}",
        outcome.plan.changed_files.len(),
        outcome.plan.targeted_tests.len(),
        outcome.plan.commands.len()
    )];
    for t in &outcome.plan.targeted_tests {
        lines.push(format!("  [TEST] {t}"));
    }
    for cmd in &outcome.plan.commands {
        lines.push(format!("  [CMD] {cmd}"));
    }
    for (cmd, detail) in &outcome.failed_commands {
        lines.push(format!("  [FAIL] {cmd} | {detail}"));
    }
    Ok(format!("{}\n", lines.join("\n")))
}
