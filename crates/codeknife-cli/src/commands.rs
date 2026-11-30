//! Subcommand dispatchers (`check`, `plan`, `map`, `init`, `baseline`, and all single blades).

use std::path::Path;
use std::time::Instant;

use anyhow::{Context, Result};
use clap::CommandFactory;
use codeknife_core::baseline::{BASELINE_FILE, Baseline, run_merge_driver};
use codeknife_core::config::{ARCH_FILE, ArchConfig, CONFIG_FILE, Config};
use codeknife_core::finding::{Finding, Severity};
use codeknife_intel::{WorkOrderInput, synthesize_work_orders};
use codeknife_map::{MapInput, MapSummary, generate_map};
use codeknife_mutate::{MutateOptions, analyze as analyze_mutate};

use crate::blades::dispatch_blade;
use crate::cli::{BaselineAction, CheckTier, Cli, Command};
use crate::context::{AnalysisContext, load_context, sort_findings};
use crate::fix_cmd::{cmd_fix, cmd_smart_test};
use crate::hook::run_stdin_hook;
use crate::intel_cmd::{cmd_dossier, cmd_reuse, render_work_orders};
use crate::mcp::cmd_mcp;
use crate::metrics::rank_plan_findings;
use crate::report::{CliEnv, ReportParams, emit_report, resolve_output_path};
use crate::runner::{StaticSuiteResult, SuiteRequest, run_static_suite};
use crate::score_cmd::cmd_score;
use crate::skill::BUNDLED_SKILL;
use crate::verify_cmd::cmd_verify;

pub(crate) fn dispatch_command(env: &CliEnv<'_>) -> Result<u8> {
    match &env.cli.command {
        Command::Skill => {
            print!("{BUNDLED_SKILL}");
            Ok(0)
        }
        Command::Usage => {
            let mut cmd = Cli::command();
            clap_usage::generate(&mut cmd, "codeknife", &mut std::io::stdout());
            Ok(0)
        }
        Command::Hook(args) => {
            print!("{}", run_stdin_hook()?.render_for(args.target));
            Ok(0)
        }
        Command::Init { force } => cmd_init(env.root, *force),
        Command::Baseline(args) => cmd_baseline(env, &args.action),
        Command::Check {
            tier,
            deep,
            coverage,
            map_out,
        } => cmd_check(env, (*tier, *deep), coverage.as_deref(), map_out.as_deref()),
        Command::Plan {
            top,
            grouped,
            coverage,
        } => cmd_plan(env, *top, *grouped, coverage.as_deref()),
        Command::Map { out, proposal } => cmd_map(env, out, proposal.as_deref()),
        Command::Fix { .. } => cmd_fix(env),
        Command::Test { dry_run, test_cmd } => cmd_smart_test(env, *dry_run, test_cmd.as_deref()),
        Command::Dossier { .. }
        | Command::Reuse { .. }
        | Command::Verify { .. }
        | Command::Mcp
        | Command::Score { .. } => dispatch_extended(env),
        _ => dispatch_blade(env),
    }
}

fn dispatch_extended(env: &CliEnv<'_>) -> Result<u8> {
    match &env.cli.command {
        Command::Dossier { .. } => cmd_dossier(env),
        Command::Reuse { .. } => cmd_reuse(env),
        Command::Verify { .. } => cmd_verify(env),
        Command::Mcp => cmd_mcp(env),
        Command::Score { .. } => cmd_score(env),
        _ => Ok(0),
    }
}

fn cmd_check(
    env: &CliEnv<'_>,
    (tier, deep): (CheckTier, bool),
    coverage: Option<&Path>,
    map_out: Option<&Path>,
) -> Result<u8> {
    let started = Instant::now();
    let ctx = load_context(env.cli, env.root)?;
    let req = suite_request(env, coverage, true);
    let mut suite = run_static_suite(&ctx, &req)?;
    if deep {
        let deep_out = crate::deep::run_deep_linters(env.root, ctx.changed.as_ref());
        suite.findings.extend(deep_out.findings);
        suite.notes.extend(deep_out.notes);
        sort_findings(&mut suite.findings);
    }
    if tier == CheckTier::Full {
        run_tier_full(&ctx, env, (coverage, map_out), &mut suite)?;
    }
    emit_report(ReportParams {
        command: "check",
        root: env.root,
        model: &ctx.model,
        format: env.format,
        max_items: env.cli.max_items,
        raw_findings: suite.findings,
        notes: suite.notes,
        loosenings: suite.loosenings,
        pr_brief: suite.pr_brief,
        ignore_baseline: false,
        force_exit_zero: false,
        started,
    })
}

fn run_tier_full(
    ctx: &AnalysisContext,
    env: &CliEnv<'_>,
    (coverage, map_out): (Option<&Path>, Option<&Path>),
    suite: &mut StaticSuiteResult,
) -> Result<()> {
    let opts = MutateOptions {
        top_crap: Some(ctx.cfg.mutate.top_crap),
        coverage_path: coverage.map(Path::to_path_buf),
        no_cache: env.cli.no_cache,
        ..Default::default()
    };
    let mut_res = analyze_mutate(&ctx.model, &ctx.cfg, ctx.changed.as_ref(), &opts)?;
    suite.findings.extend(mut_res.findings);
    suite.notes.extend(mut_res.notes);
    sort_findings(&mut suite.findings);
    if map_out.is_some() || !env.cli.no_cache {
        let target_rel = map_out.unwrap_or_else(|| Path::new(".codeknife/map.html"));
        let target = resolve_output_path(env.root, target_rel);
        let summary = generate_map(&MapInput {
            root: env.root,
            model: &ctx.model,
            graph: &ctx.graph,
            metrics: &suite.metrics,
            findings: &suite.findings,
            current_arch: ctx.arch.as_ref(),
            proposal_arch: None,
            out_path: &target,
        })?;
        suite.notes.push(format!(
            "wrote interactive map {} ({} nodes, {} edges, {} red arrows)",
            summary.out_path, summary.nodes, summary.edges, summary.red_arrows
        ));
    } else {
        suite
            .notes
            .push("--no-cache skipped default .codeknife/map.html write".into());
    }
    Ok(())
}

fn cmd_plan(env: &CliEnv<'_>, top: usize, grouped: bool, coverage: Option<&Path>) -> Result<u8> {
    let started = Instant::now();
    let ctx = load_context(env.cli, env.root)?;
    let (mut suite, active) = load_active_plan_suite(env, &ctx, coverage)?;
    if grouped {
        let orders = synthesize_work_orders(&WorkOrderInput {
            model: &ctx.model,
            graph: &ctx.graph,
            findings: &active,
            metrics: &suite.metrics,
            churn_counts: &suite.churn_counts,
            top,
        });
        print!("{}", render_work_orders(&orders, env.format)?);
        return Ok(0);
    }
    let actionable: Vec<Finding> = active
        .into_iter()
        .filter(|f| f.severity != Severity::Info)
        .collect();
    let ranked = rank_plan_findings(&actionable, &suite.churn_counts, &suite.metrics, top);
    suite.notes.push(format!(
        "showing top {} prioritized work order(s) ranked by impact x churn + CRAP",
        ranked.len()
    ));
    emit_report(ReportParams {
        command: "plan",
        root: env.root,
        model: &ctx.model,
        format: env.format,
        max_items: Some(top.max(1)),
        raw_findings: ranked,
        notes: suite.notes,
        loosenings: suite.loosenings,
        pr_brief: suite.pr_brief,
        ignore_baseline: true,
        force_exit_zero: true,
        started,
    })
}

fn load_active_plan_suite(
    env: &CliEnv<'_>,
    ctx: &AnalysisContext,
    coverage: Option<&Path>,
) -> Result<(StaticSuiteResult, Vec<Finding>)> {
    let req = suite_request(env, coverage, true);
    let mut suite = run_static_suite(ctx, &req)?;
    let (active, baselined) = match Baseline::load(env.root)? {
        Some(b) => b.filter_regressions(&suite.findings),
        None => (std::mem::take(&mut suite.findings), 0),
    };
    if baselined > 0 {
        suite.notes.push(format!(
            "{baselined} finding(s) suppressed by {BASELINE_FILE}"
        ));
    }
    Ok((suite, active))
}

fn cmd_map(env: &CliEnv<'_>, out: &Path, proposal: Option<&Path>) -> Result<u8> {
    let started = Instant::now();
    let ctx = load_context(env.cli, env.root)?;
    let mut suite = run_static_suite(&ctx, &suite_request(env, None, true))?;
    let proposal_arch = load_optional_arch(proposal)?;
    let target = resolve_output_path(env.root, out);
    let summary = generate_map(&MapInput {
        root: env.root,
        model: &ctx.model,
        graph: &ctx.graph,
        metrics: &suite.metrics,
        findings: &suite.findings,
        current_arch: ctx.arch.as_ref(),
        proposal_arch: proposal_arch.as_ref(),
        out_path: &target,
    })?;
    append_map_notes(&mut suite.notes, &summary);
    emit_report(ReportParams {
        command: "map",
        root: env.root,
        model: &ctx.model,
        format: env.format,
        max_items: env.cli.max_items,
        raw_findings: Vec::new(),
        notes: suite.notes,
        loosenings: Vec::new(),
        pr_brief: None,
        ignore_baseline: true,
        force_exit_zero: true,
        started,
    })
}

fn load_optional_arch(proposal: Option<&Path>) -> Result<Option<ArchConfig>> {
    proposal
        .map(|p| {
            let raw =
                std::fs::read_to_string(p).with_context(|| format!("reading {}", p.display()))?;
            ArchConfig::parse_toml(&raw)
        })
        .transpose()
}

fn append_map_notes(notes: &mut Vec<String>, summary: &MapSummary) {
    notes.push(format!(
        "generated Garden Map at {} ({} module(s), {} edge(s), {} red arrow(s))",
        summary.out_path, summary.nodes, summary.edges, summary.red_arrows
    ));
    if let Some(delta) = &summary.proposal_delta {
        notes.push(format!(
            "proposal diff: -{} resolved violation(s), +{} new violation(s)",
            delta.resolved_violations, delta.new_violations
        ));
    }
}

fn suite_request<'a>(
    env: &'a CliEnv<'a>,
    coverage_override: Option<&'a Path>,
    use_changed_scope: bool,
) -> SuiteRequest<'a> {
    SuiteRequest {
        scope: &env.scope,
        root: env.root,
        coverage_override,
        known_cli_flags: env.flags,
        use_changed_scope,
    }
}

fn cmd_init(root: &Path, force: bool) -> Result<u8> {
    let cfg_path = root.join(CONFIG_FILE);
    if !cfg_path.exists() || force {
        std::fs::write(&cfg_path, Config::starter_toml())
            .with_context(|| format!("writing {}", cfg_path.display()))?;
        eprintln!("wrote {}", cfg_path.display());
    } else {
        eprintln!("exists {} (pass --force to overwrite)", cfg_path.display());
    }
    let baseline_path = root.join(BASELINE_FILE);
    if !baseline_path.exists() || force {
        Baseline::default().write(root)?;
        eprintln!("wrote {}", baseline_path.display());
    }
    let arch_path = root.join(ARCH_FILE);
    if !arch_path.exists() {
        let sample = "# Optional Clean Architecture / layer rules for `codeknife arch`\n# [[deny]]\n# from = \"domain/**\"\n# to = \"infra/**\"\n# reason = \"Domain must not depend on infrastructure\"\n";
        std::fs::write(&arch_path, sample)
            .with_context(|| format!("writing {}", arch_path.display()))?;
        eprintln!("wrote {}", arch_path.display());
    }
    Ok(0)
}

fn cmd_baseline(env: &CliEnv<'_>, action: &BaselineAction) -> Result<u8> {
    match action {
        BaselineAction::MergeDriver { base, ours, theirs } => {
            Ok(run_merge_driver(base, ours, theirs)? as u8)
        }
        BaselineAction::Update => {
            let ctx = load_context(env.cli, env.root)?;
            let suite = run_static_suite(&ctx, &suite_request(env, None, false))?;
            let b = Baseline::from_findings(&suite.findings);
            b.write(env.root)?;
            eprintln!(
                "updated {} ({} entries)",
                env.root.join(BASELINE_FILE).display(),
                b.entry_count()
            );
            Ok(0)
        }
        BaselineAction::Prune => {
            let ctx = load_context(env.cli, env.root)?;
            let suite = run_static_suite(&ctx, &suite_request(env, None, false))?;
            let existing = Baseline::load(env.root)?.unwrap_or_default();
            let pruned = existing.prune(&suite.findings);
            pruned.write(env.root)?;
            eprintln!(
                "pruned {} ({} -> {} entries)",
                env.root.join(BASELINE_FILE).display(),
                existing.entry_count(),
                pruned.entry_count()
            );
            Ok(0)
        }
    }
}
