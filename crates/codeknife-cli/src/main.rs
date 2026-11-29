//! Binary entry point for `codeknife`.

mod cli;
mod hook;
mod runner;
mod skill;

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Instant;

use anyhow::{Context, Result};
use clap::{CommandFactory, Parser};
use codeknife_arch::analyze as analyze_arch;
use codeknife_blast::{BlastOptions, analyze as analyze_blast};
use codeknife_churn::{ChurnOptions, analyze as analyze_churn};
use codeknife_clones::analyze as analyze_clones;
use codeknife_comments::{CommentsOptions, analyze as analyze_comments};
use codeknife_core::baseline::{BASELINE_FILE, Baseline, run_merge_driver};
use codeknife_core::config::{ARCH_FILE, ArchConfig, CONFIG_FILE, Config};
use codeknife_core::finding::{Finding, PrRiskBrief, RunReport, Severity};
use codeknife_core::model::CodeModel;
use codeknife_dead::{DeadOptions, analyze as analyze_dead};
use codeknife_deps::{DepsOptions, analyze as analyze_deps};
use codeknife_docs::{DocsOptions, analyze as analyze_docs};
use codeknife_format::{OutputFormat, ResolvedFormat, render};
use codeknife_map::{MapInput, generate_map};
use codeknife_mutate::{MutateOptions, analyze as analyze_mutate};
use codeknife_sec::analyze as analyze_sec;
use codeknife_slop::analyze as analyze_slop;
use codeknife_tests::{TestsOptions, analyze as analyze_tests};

use crate::cli::{BaselineAction, CheckTier, Cli, Command, FormatArg, HookTarget};
use crate::runner::{load_context, rank_plan_findings, run_static_suite, sort_findings};

fn main() -> ExitCode {
    match run() {
        Ok(code) => ExitCode::from(code),
        Err(err) => {
            eprintln!("codeknife error: {err:#}");
            ExitCode::from(2)
        }
    }
}

fn run() -> Result<u8> {
    let cli = Cli::parse();
    let format = map_format(cli.format).resolve();
    let root = cli.path.canonicalize().unwrap_or_else(|_| cli.path.clone());
    let flags = collect_cli_flags(&Cli::command());

    match &cli.command {
        Command::Skill => {
            print!("{}", skill::BUNDLED_SKILL);
            Ok(0)
        }
        Command::Usage => {
            let mut cmd = Cli::command();
            clap_usage::generate(&mut cmd, "codeknife", &mut std::io::stdout());
            Ok(0)
        }
        Command::Hook(args) => {
            match args.target {
                HookTarget::Claude | HookTarget::Cursor => {}
            }
            let decision = hook::run_stdin_hook()?;
            print!("{}", decision.render());
            Ok(0)
        }
        Command::Init { force } => cmd_init(&root, *force),
        Command::Baseline(args) => cmd_baseline(&cli, &root, &flags, &args.action),
        Command::Check {
            tier,
            coverage,
            map_out,
        } => cmd_check(
            &cli,
            &root,
            format,
            &flags,
            *tier,
            coverage.as_deref(),
            map_out.as_deref(),
        ),
        Command::Plan { top, coverage } => {
            cmd_plan(&cli, &root, format, &flags, *top, coverage.as_deref())
        }
        Command::Comments {
            strip,
            write,
            strip_pub_docs,
        } => {
            let started = Instant::now();
            let ctx = load_context(&cli, &root)?;
            let res = analyze_comments(
                &ctx.model,
                &ctx.cfg,
                ctx.changed.as_ref(),
                CommentsOptions {
                    strip: *strip,
                    write: *write,
                    strip_pub_docs: *strip_pub_docs,
                },
            )?;
            emit_report(
                ReportParams::blade("comments", &ctx, &cli, format, started)
                    .with_results(res.findings, res.notes),
            )
        }
        Command::Arch { layers } => {
            let started = Instant::now();
            let ctx = load_context(&cli, &root)?;
            let arch_override = match layers {
                Some(p) => Some(ArchConfig::parse_toml(&std::fs::read_to_string(p)?)?),
                None => ctx.arch.clone(),
            };
            let findings = analyze_arch(
                &ctx.model,
                &ctx.graph,
                &ctx.cfg,
                arch_override.as_ref(),
                ctx.changed.as_ref(),
            )?;
            emit_report(
                ReportParams::blade("arch", &ctx, &cli, format, started)
                    .with_results(findings, Vec::new()),
            )
        }
        Command::Clones { threshold } => {
            let started = Instant::now();
            let ctx = load_context(&cli, &root)?;
            let res = analyze_clones(&ctx.model, &ctx.cfg, ctx.changed.as_ref(), *threshold)?;
            emit_report(
                ReportParams::blade("clones", &ctx, &cli, format, started)
                    .with_results(res.findings, Vec::new()),
            )
        }
        Command::Dead { fix, write } => {
            let started = Instant::now();
            let ctx = load_context(&cli, &root)?;
            let res = analyze_dead(
                &ctx.model,
                &ctx.graph,
                ctx.changed.as_ref(),
                DeadOptions {
                    fix: *fix,
                    write: *write,
                },
            )?;
            emit_report(
                ReportParams::blade("dead", &ctx, &cli, format, started)
                    .with_results(res.findings, res.notes),
            )
        }
        Command::Slop => {
            let started = Instant::now();
            let ctx = load_context(&cli, &root)?;
            let findings = analyze_slop(&ctx.model, &ctx.graph, &ctx.cfg, ctx.changed.as_ref())?;
            emit_report(
                ReportParams::blade("slop", &ctx, &cli, format, started)
                    .with_results(findings, Vec::new()),
            )
        }
        Command::Sec => {
            let started = Instant::now();
            let ctx = load_context(&cli, &root)?;
            let findings = analyze_sec(&ctx.model, ctx.changed.as_ref())?;
            emit_report(
                ReportParams::blade("sec", &ctx, &cli, format, started)
                    .with_results(findings, Vec::new()),
            )
        }
        Command::Tests { coverage } => {
            let started = Instant::now();
            let ctx = load_context(&cli, &root)?;
            let res = analyze_tests(
                &ctx.model,
                &ctx.cfg,
                ctx.changed.as_ref(),
                &TestsOptions {
                    coverage_path: coverage.clone(),
                },
            )?;
            emit_report(
                ReportParams::blade("tests", &ctx, &cli, format, started)
                    .with_results(res.findings, res.notes),
            )
        }
        Command::Mutate {
            scan,
            top,
            test_command,
            coverage,
            jobs,
            mutate_all,
        } => {
            let started = Instant::now();
            let ctx = load_context(&cli, &root)?;
            let res = analyze_mutate(
                &ctx.model,
                &ctx.cfg,
                ctx.changed.as_ref(),
                &MutateOptions {
                    scan_only: *scan,
                    top_crap: *top,
                    test_command: test_command.clone(),
                    coverage_path: coverage.clone(),
                    jobs: *jobs,
                    mutate_all: *mutate_all,
                    no_cache: cli.no_cache,
                },
            )?;
            emit_report(
                ReportParams::blade("mutate", &ctx, &cli, format, started)
                    .with_results(res.findings, res.notes),
            )
        }
        Command::Churn { days } => {
            let started = Instant::now();
            let ctx = load_context(&cli, &root)?;
            let res = analyze_churn(
                &ctx.model,
                &ctx.cfg,
                ctx.changed.as_ref(),
                &ChurnOptions { days: *days },
            )?;
            emit_report(
                ReportParams::blade("churn", &ctx, &cli, format, started)
                    .with_results(res.findings, res.notes),
            )
        }
        Command::Blast { symbol } => {
            let started = Instant::now();
            let ctx = load_context(&cli, &root)?;
            let res = analyze_blast(
                &ctx.model,
                &ctx.graph,
                ctx.changed.as_ref(),
                &BlastOptions {
                    symbol: symbol.clone(),
                },
            )?;
            emit_report(
                ReportParams::blade("blast", &ctx, &cli, format, started)
                    .with_results(res.findings, res.notes),
            )
        }
        Command::Deps { verify_registry } => {
            let started = Instant::now();
            let ctx = load_context(&cli, &root)?;
            let res = analyze_deps(
                &ctx.model,
                ctx.changed.as_ref(),
                &DepsOptions {
                    verify_registry: *verify_registry,
                    ..Default::default()
                },
            )?;
            emit_report(
                ReportParams::blade("deps", &ctx, &cli, format, started)
                    .with_results(res.findings, res.notes),
            )
        }
        Command::Docs => {
            let started = Instant::now();
            let ctx = load_context(&cli, &root)?;
            let findings = analyze_docs(
                &ctx.model,
                ctx.changed.as_ref(),
                &DocsOptions {
                    known_cli_flags: flags,
                },
            )?;
            emit_report(
                ReportParams::blade("docs", &ctx, &cli, format, started)
                    .with_results(findings, Vec::new()),
            )
        }
        Command::Map { out, proposal } => {
            cmd_map(&cli, &root, format, &flags, out, proposal.as_deref())
        }
    }
}

fn cmd_check(
    cli: &Cli,
    root: &Path,
    format: ResolvedFormat,
    flags: &BTreeSet<String>,
    tier: CheckTier,
    coverage: Option<&Path>,
    map_out: Option<&Path>,
) -> Result<u8> {
    let started = Instant::now();
    let ctx = load_context(cli, root)?;
    let mut suite = run_static_suite(&ctx, cli, root, coverage, flags, true)?;

    if tier == CheckTier::Full {
        let mut_res = analyze_mutate(
            &ctx.model,
            &ctx.cfg,
            ctx.changed.as_ref(),
            &MutateOptions {
                top_crap: Some(ctx.cfg.mutate.top_crap),
                coverage_path: coverage.map(Path::to_path_buf),
                no_cache: cli.no_cache,
                ..Default::default()
            },
        )?;
        suite.findings.extend(mut_res.findings);
        suite.notes.extend(mut_res.notes);
        sort_findings(&mut suite.findings);

        if map_out.is_some() || !cli.no_cache {
            let target_rel = map_out.unwrap_or_else(|| Path::new(".codeknife/map.html"));
            let target = resolve_output_path(root, target_rel);
            let summary = generate_map(&MapInput {
                root,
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
    }

    emit_report(ReportParams {
        command: "check",
        root,
        model: &ctx.model,
        format,
        max_items: cli.max_items,
        raw_findings: suite.findings,
        notes: suite.notes,
        loosenings: suite.loosenings,
        pr_brief: suite.pr_brief,
        ignore_baseline: false,
        force_exit_zero: false,
        started,
    })
}

fn cmd_plan(
    cli: &Cli,
    root: &Path,
    format: ResolvedFormat,
    flags: &BTreeSet<String>,
    top: usize,
    coverage: Option<&Path>,
) -> Result<u8> {
    let started = Instant::now();
    let ctx = load_context(cli, root)?;
    let mut suite = run_static_suite(&ctx, cli, root, coverage, flags, true)?;

    let (active, baselined) = match Baseline::load(root)? {
        Some(b) => b.filter_regressions(&suite.findings),
        None => (suite.findings, 0),
    };
    if baselined > 0 {
        suite.notes.push(format!(
            "{baselined} finding(s) suppressed by {BASELINE_FILE}"
        ));
    }

    let actionable: Vec<Finding> = active
        .into_iter()
        .filter(|f| f.severity != Severity::Info)
        .collect();
    let ranked = rank_plan_findings(&actionable, &suite.churn_counts, &suite.metrics, top);
    suite.notes.push(format!(
        "showing top {} prioritized work order(s) ranked by impact × churn + CRAP",
        ranked.len()
    ));

    emit_report(ReportParams {
        command: "plan",
        root,
        model: &ctx.model,
        format,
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

fn cmd_map(
    cli: &Cli,
    root: &Path,
    format: ResolvedFormat,
    flags: &BTreeSet<String>,
    out: &Path,
    proposal: Option<&Path>,
) -> Result<u8> {
    let started = Instant::now();
    let ctx = load_context(cli, root)?;
    let mut suite = run_static_suite(&ctx, cli, root, None, flags, true)?;
    let proposal_arch = match proposal {
        Some(p) => Some(ArchConfig::parse_toml(
            &std::fs::read_to_string(p).with_context(|| format!("reading {}", p.display()))?,
        )?),
        None => None,
    };

    let target = resolve_output_path(root, out);
    let summary = generate_map(&MapInput {
        root,
        model: &ctx.model,
        graph: &ctx.graph,
        metrics: &suite.metrics,
        findings: &suite.findings,
        current_arch: ctx.arch.as_ref(),
        proposal_arch: proposal_arch.as_ref(),
        out_path: &target,
    })?;
    suite.notes.push(format!(
        "generated Garden Map at {} ({} module(s), {} edge(s), {} red arrow(s))",
        summary.out_path, summary.nodes, summary.edges, summary.red_arrows
    ));
    if let Some(delta) = summary.proposal_delta {
        suite.notes.push(format!(
            "proposal diff: -{} resolved violation(s), +{} new violation(s)",
            delta.resolved_violations, delta.new_violations
        ));
    }

    emit_report(ReportParams {
        command: "map",
        root,
        model: &ctx.model,
        format,
        max_items: cli.max_items,
        raw_findings: Vec::new(),
        notes: suite.notes,
        loosenings: Vec::new(),
        pr_brief: None,
        ignore_baseline: true,
        force_exit_zero: true,
        started,
    })
}

fn resolve_output_path(root: &Path, out: &Path) -> PathBuf {
    if out.is_absolute() {
        out.to_path_buf()
    } else {
        root.join(out)
    }
}

struct ReportParams<'a> {
    command: &'a str,
    root: &'a Path,
    model: &'a CodeModel,
    format: ResolvedFormat,
    max_items: Option<usize>,
    raw_findings: Vec<Finding>,
    notes: Vec<String>,
    loosenings: Vec<String>,
    pr_brief: Option<PrRiskBrief>,
    ignore_baseline: bool,
    force_exit_zero: bool,
    started: Instant,
}

impl<'a> ReportParams<'a> {
    fn blade(
        command: &'a str,
        ctx: &'a crate::runner::AnalysisContext,
        cli: &Cli,
        format: ResolvedFormat,
        started: Instant,
    ) -> Self {
        Self {
            command,
            root: &ctx.model.root,
            model: &ctx.model,
            format,
            max_items: cli.max_items,
            raw_findings: Vec::new(),
            notes: Vec::new(),
            loosenings: Vec::new(),
            pr_brief: None,
            ignore_baseline: false,
            force_exit_zero: false,
            started,
        }
    }

    fn with_results(mut self, findings: Vec<Finding>, notes: Vec<String>) -> Self {
        self.raw_findings = findings;
        self.notes = notes;
        self
    }
}

fn emit_report(mut p: ReportParams<'_>) -> Result<u8> {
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
    println!("{}", render(&report, p.format, p.max_items));
    Ok(u8::from(!passed))
}

fn collect_cli_flags(cmd: &clap::Command) -> BTreeSet<String> {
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

fn map_format(f: FormatArg) -> OutputFormat {
    match f {
        FormatArg::Auto => OutputFormat::Auto,
        FormatArg::Human => OutputFormat::Human,
        FormatArg::Agent => OutputFormat::Agent,
        FormatArg::Json => OutputFormat::Json,
        FormatArg::Sarif => OutputFormat::Sarif,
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

fn cmd_baseline(
    cli: &Cli,
    root: &Path,
    flags: &BTreeSet<String>,
    action: &BaselineAction,
) -> Result<u8> {
    match action {
        BaselineAction::MergeDriver { base, ours, theirs } => {
            let code = run_merge_driver(base, ours, theirs)?;
            Ok(code as u8)
        }
        BaselineAction::Update => {
            let ctx = load_context(cli, root)?;
            let suite = run_static_suite(&ctx, cli, root, None, flags, false)?;
            let b = Baseline::from_findings(&suite.findings);
            b.write(root)?;
            eprintln!(
                "updated {} ({} entries)",
                root.join(BASELINE_FILE).display(),
                b.entries.len()
            );
            Ok(0)
        }
        BaselineAction::Prune => {
            let ctx = load_context(cli, root)?;
            let suite = run_static_suite(&ctx, cli, root, None, flags, false)?;
            let existing = Baseline::load(root)?.unwrap_or_default();
            let pruned = existing.prune(&suite.findings);
            pruned.write(root)?;
            eprintln!(
                "pruned {} ({} -> {} entries)",
                root.join(BASELINE_FILE).display(),
                existing.entries.len(),
                pruned.entries.len()
            );
            Ok(0)
        }
    }
}
