//! Binary entry point for `codeknife`.

mod cli;
mod hook;
mod skill;

use std::collections::BTreeSet;
use std::path::Path;
use std::process::ExitCode;
use std::time::Instant;

use anyhow::{Context, Result};
use clap::{CommandFactory, Parser};
use codeknife_arch::analyze as analyze_arch;
use codeknife_clones::analyze as analyze_clones;
use codeknife_comments::{CommentsOptions, analyze as analyze_comments};
use codeknife_core::baseline::{BASELINE_FILE, Baseline, run_merge_driver};
use codeknife_core::config::{ARCH_FILE, ArchConfig, CONFIG_FILE, Config};
use codeknife_core::finding::{Finding, RunReport, Severity};
use codeknife_core::git::GitContext;
use codeknife_core::graph::Graph;
use codeknife_core::model::CodeModel;
use codeknife_dead::{DeadOptions, analyze as analyze_dead};
use codeknife_deps::{DepsOptions, analyze as analyze_deps};
use codeknife_docs::{DocsOptions, analyze as analyze_docs};
use codeknife_format::{OutputFormat, ResolvedFormat, render};
use codeknife_lang::build_code_model;
use codeknife_mutate::{MutateOptions, analyze as analyze_mutate};
use codeknife_sec::analyze as analyze_sec;
use codeknife_slop::analyze as analyze_slop;
use codeknife_tests::{TestsOptions, analyze as analyze_tests};

use crate::cli::{BaselineAction, Cli, Command, FormatArg, HookTarget};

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
    let root = cli
        .path
        .canonicalize()
        .unwrap_or_else(|_| cli.path.clone());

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
        Command::Baseline(args) => cmd_baseline(&root, cli.strict, &args.action),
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
            emit_report(ReportParams {
                command: "comments",
                root: &root,
                model: &ctx.model,
                format,
                max_items: cli.max_items,
                raw_findings: res.findings,
                notes: res.notes,
                loosenings: Vec::new(),
                started,
            })
        }
        Command::Arch { layers } => {
            let started = Instant::now();
            let ctx = load_context(&cli, &root)?;
            let arch_override = match layers {
                Some(p) => Some(ArchConfig::parse_toml(&std::fs::read_to_string(p)?)?),
                None => ctx.arch,
            };
            let findings = analyze_arch(
                &ctx.model,
                &ctx.graph,
                &ctx.cfg,
                arch_override.as_ref(),
                ctx.changed.as_ref(),
            )?;
            emit_report(ReportParams {
                command: "arch",
                root: &root,
                model: &ctx.model,
                format,
                max_items: cli.max_items,
                raw_findings: findings,
                notes: Vec::new(),
                loosenings: Vec::new(),
                started,
            })
        }
        Command::Clones { threshold } => {
            let started = Instant::now();
            let ctx = load_context(&cli, &root)?;
            let res = analyze_clones(&ctx.model, &ctx.cfg, ctx.changed.as_ref(), *threshold)?;
            emit_report(ReportParams {
                command: "clones",
                root: &root,
                model: &ctx.model,
                format,
                max_items: cli.max_items,
                raw_findings: res.findings,
                notes: Vec::new(),
                loosenings: Vec::new(),
                started,
            })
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
            emit_report(ReportParams {
                command: "dead",
                root: &root,
                model: &ctx.model,
                format,
                max_items: cli.max_items,
                raw_findings: res.findings,
                notes: res.notes,
                loosenings: Vec::new(),
                started,
            })
        }
        Command::Slop => {
            let started = Instant::now();
            let ctx = load_context(&cli, &root)?;
            let findings = analyze_slop(&ctx.model, &ctx.graph, &ctx.cfg, ctx.changed.as_ref())?;
            emit_report(ReportParams {
                command: "slop",
                root: &root,
                model: &ctx.model,
                format,
                max_items: cli.max_items,
                raw_findings: findings,
                notes: Vec::new(),
                loosenings: Vec::new(),
                started,
            })
        }
        Command::Sec => {
            let started = Instant::now();
            let ctx = load_context(&cli, &root)?;
            let findings = analyze_sec(&ctx.model, ctx.changed.as_ref())?;
            emit_report(ReportParams {
                command: "sec",
                root: &root,
                model: &ctx.model,
                format,
                max_items: cli.max_items,
                raw_findings: findings,
                notes: Vec::new(),
                loosenings: Vec::new(),
                started,
            })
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
            emit_report(ReportParams {
                command: "deps",
                root: &root,
                model: &ctx.model,
                format,
                max_items: cli.max_items,
                raw_findings: res.findings,
                notes: res.notes,
                loosenings: Vec::new(),
                started,
            })
        }
        Command::Docs => {
            let started = Instant::now();
            let ctx = load_context(&cli, &root)?;
            let findings = analyze_docs(
                &ctx.model,
                ctx.changed.as_ref(),
                &DocsOptions {
                    known_cli_flags: collect_cli_flags(&Cli::command()),
                },
            )?;
            emit_report(ReportParams {
                command: "docs",
                root: &root,
                model: &ctx.model,
                format,
                max_items: cli.max_items,
                raw_findings: findings,
                notes: Vec::new(),
                loosenings: Vec::new(),
                started,
            })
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
            emit_report(ReportParams {
                command: "tests",
                root: &root,
                model: &ctx.model,
                format,
                max_items: cli.max_items,
                raw_findings: res.findings,
                notes: res.notes,
                loosenings: Vec::new(),
                started,
            })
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
            emit_report(ReportParams {
                command: "mutate",
                root: &root,
                model: &ctx.model,
                format,
                max_items: cli.max_items,
                raw_findings: res.findings,
                notes: res.notes,
                loosenings: Vec::new(),
                started,
            })
        }
        _ => cmd_blade_placeholder(&cli, &root, format),
    }
}

struct AnalysisContext {
    cfg: Config,
    arch: Option<ArchConfig>,
    model: CodeModel,
    graph: Graph,
    changed: Option<BTreeSet<String>>,
}

fn load_context(cli: &Cli, root: &Path) -> Result<AnalysisContext> {
    let cfg = Config::load(root, cli.strict)?;
    let arch = ArchConfig::load(root)?;
    let model = build_code_model(root, &cfg)?;
    let graph = Graph::build(&model);
    let changed = if cli.changed {
        let mut set = BTreeSet::new();
        if let Some(git) = GitContext::discover(root)? {
            for k in git.changed_files(cli.since.as_deref())?.into_keys() {
                set.insert(k);
            }
        }
        Some(set)
    } else {
        None
    };
    Ok(AnalysisContext {
        cfg,
        arch,
        model,
        graph,
        changed,
    })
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
    started: Instant,
}

fn emit_report(mut p: ReportParams<'_>) -> Result<u8> {
    let (findings, baselined_count) = match Baseline::load(p.root)? {
        Some(b) => b.filter_regressions(&p.raw_findings),
        None => (p.raw_findings, 0),
    };
    if baselined_count > 0 {
        p.notes
            .push(format!("{baselined_count} finding(s) suppressed by {BASELINE_FILE}"));
    }

    let has_blocking = findings
        .iter()
        .any(|f| matches!(f.severity, Severity::Error | Severity::Warning));

    let mut report = RunReport {
        command: p.command.into(),
        root: p.root.display().to_string(),
        files_scanned: p.model.files.len(),
        elapsed_ms: p.started.elapsed().as_millis() as u64,
        passed: !has_blocking,
        findings,
        loosenings: p.loosenings,
        notes: p.notes,
        ..Default::default()
    };
    report.tally();
    println!("{}", render(&report, p.format, p.max_items));
    Ok(u8::from(!report.passed))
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

fn cmd_baseline(root: &Path, strict: bool, action: &BaselineAction) -> Result<u8> {
    match action {
        BaselineAction::MergeDriver { base, ours, theirs } => {
            let code = run_merge_driver(base, ours, theirs)?;
            Ok(code as u8)
        }
        BaselineAction::Update => {
            let cfg = Config::load(root, strict)?;
            let _model = build_code_model(root, &cfg)?;
            let b = Baseline::default();
            b.write(root)?;
            eprintln!("updated {}", root.join(BASELINE_FILE).display());
            Ok(0)
        }
        BaselineAction::Prune => {
            let existing = Baseline::load(root)?.unwrap_or_default();
            let pruned = existing.prune(&[]);
            pruned.write(root)?;
            eprintln!("pruned {}", root.join(BASELINE_FILE).display());
            Ok(0)
        }
    }
}

fn cmd_blade_placeholder(cli: &Cli, root: &Path, format: ResolvedFormat) -> Result<u8> {
    let cfg = Config::load(root, cli.strict)?;
    let model = build_code_model(root, &cfg)?;
    let report = RunReport {
        command: "foundation".into(),
        root: root.display().to_string(),
        files_scanned: model.files.len(),
        passed: true,
        notes: vec!["Phase 3-5 blade analyzers attach in subsequent phases.".into()],
        ..Default::default()
    };
    println!("{}", render(&report, format, cli.max_items));
    Ok(0)
}
