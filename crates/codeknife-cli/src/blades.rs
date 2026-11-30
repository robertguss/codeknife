//! Individual blade subcommand dispatchers (`comments`, `arch`, `clones`, `dead`, `slop`, `sec`, `tests`, `mutate`, `churn`, `blast`, `deps`, `docs`).

use std::time::Instant;

use anyhow::Result;
use codeknife_arch::{ArchOptions, analyze as analyze_arch, infer_arch};
use codeknife_blast::{BlastOptions, analyze as analyze_blast};
use codeknife_churn::{ChurnOptions, analyze as analyze_churn};
use codeknife_clones::analyze as analyze_clones;
use codeknife_comments::{CommentsOptions, analyze as analyze_comments};
use codeknife_core::config::{ARCH_FILE, ArchConfig};
use codeknife_dead::{DeadOptions, analyze as analyze_dead};
use codeknife_deps::{DepsOptions, analyze as analyze_deps};
use codeknife_docs::{DocsOptions, analyze as analyze_docs};
use codeknife_format::ResolvedFormat;
use codeknife_mutate::{MutateOptions, analyze as analyze_mutate};
use codeknife_sec::analyze as analyze_sec;
use codeknife_slop::analyze as analyze_slop;
use codeknife_tests::{TestsOptions, analyze as analyze_tests};

use crate::cli::Command;
use crate::context::{AnalysisContext, load_context};
use crate::report::{CliEnv, blade_report, resolve_output_path};

pub(crate) fn dispatch_blade(env: &CliEnv<'_>) -> Result<u8> {
    let started = Instant::now();
    let ctx = load_context(env.cli, env.root)?;
    match &env.cli.command {
        Command::Comments { .. } | Command::Arch { .. } | Command::Clones { .. } => {
            dispatch_static_a(env, &ctx, started)
        }
        Command::Dead { .. } | Command::Slop | Command::Sec => {
            dispatch_static_b(env, &ctx, started)
        }
        Command::Tests { .. } | Command::Mutate { .. } => dispatch_runtime_a(env, &ctx, started),
        _ => dispatch_runtime_b(env, &ctx, started),
    }
}

fn dispatch_static_a(env: &CliEnv<'_>, ctx: &AnalysisContext, started: Instant) -> Result<u8> {
    match &env.cli.command {
        Command::Comments {
            strip,
            write,
            strip_pub_docs,
        } => {
            let opts = CommentsOptions {
                strip: *strip,
                write: *write,
                strip_pub_docs: *strip_pub_docs,
            };
            let r = analyze_comments(&ctx.model, &ctx.cfg, ctx.changed.as_ref(), opts)?;
            blade_report("comments", ctx, env, (r.findings, r.notes, started))
        }
        Command::Arch { .. } => run_arch_cmd(env, ctx, started),
        Command::Clones { threshold } => {
            let r = analyze_clones(&ctx.model, &ctx.cfg, ctx.changed.as_ref(), *threshold)?;
            blade_report("clones", ctx, env, (r.findings, Vec::new(), started))
        }
        _ => Ok(0),
    }
}

fn run_arch_cmd(env: &CliEnv<'_>, ctx: &AnalysisContext, started: Instant) -> Result<u8> {
    let Command::Arch {
        layers,
        infer,
        write,
    } = &env.cli.command
    else {
        return Ok(0);
    };
    if *infer {
        let inferred = infer_arch(&ctx.model, &ctx.graph);
        if *write {
            let rel = layers.as_deref().unwrap_or(std::path::Path::new(ARCH_FILE));
            let target = resolve_output_path(env.root, rel);
            std::fs::write(&target, &inferred.toml)?;
            eprintln!("wrote {}", target.display());
        }
        if matches!(env.format, ResolvedFormat::Json | ResolvedFormat::Sarif) {
            println!("{}", serde_json::to_string_pretty(&inferred)?);
        } else {
            print!("{}", inferred.toml);
        }
        return Ok(0);
    }
    let arch_over = layers
        .as_ref()
        .map(|p| ArchConfig::parse_toml(&std::fs::read_to_string(p)?))
        .transpose()?;
    let opts = ArchOptions {
        arch: arch_over.as_ref().or(ctx.arch.as_ref()),
        changed_files: ctx.changed.as_ref(),
    };
    let f = analyze_arch(&ctx.model, &ctx.graph, &ctx.cfg, &opts)?;
    blade_report("arch", ctx, env, (f, Vec::new(), started))
}

fn dispatch_static_b(env: &CliEnv<'_>, ctx: &AnalysisContext, started: Instant) -> Result<u8> {
    match &env.cli.command {
        Command::Dead { fix, write } => {
            let opts = DeadOptions {
                fix: *fix,
                write: *write,
            };
            let r = analyze_dead(&ctx.model, &ctx.graph, ctx.changed.as_ref(), opts)?;
            blade_report("dead", ctx, env, (r.findings, r.notes, started))
        }
        Command::Slop => {
            let f = analyze_slop(&ctx.model, &ctx.graph, &ctx.cfg, ctx.changed.as_ref())?;
            blade_report("slop", ctx, env, (f, Vec::new(), started))
        }
        Command::Sec => {
            let f = analyze_sec(&ctx.model, ctx.changed.as_ref())?;
            blade_report("sec", ctx, env, (f, Vec::new(), started))
        }
        _ => Ok(0),
    }
}

fn dispatch_runtime_a(env: &CliEnv<'_>, ctx: &AnalysisContext, started: Instant) -> Result<u8> {
    match &env.cli.command {
        Command::Tests { coverage } => {
            let opts = TestsOptions {
                coverage_path: coverage.clone(),
            };
            let r = analyze_tests(&ctx.model, &ctx.cfg, ctx.changed.as_ref(), &opts)?;
            blade_report("tests", ctx, env, (r.findings, r.notes, started))
        }
        Command::Mutate {
            scan,
            top,
            test_command,
            coverage,
            jobs,
            mutate_all,
            no_schemata,
        } => {
            let resolved_cmd = resolve_mutate_test_cmd(ctx, test_command);
            let opts = MutateOptions {
                scan_only: *scan,
                top_crap: *top,
                test_command: resolved_cmd,
                coverage_path: coverage.clone(),
                jobs: *jobs,
                mutate_all: *mutate_all,
                no_cache: env.cli.no_cache,
                disable_schemata: *no_schemata,
            };
            let r = analyze_mutate(&ctx.model, &ctx.cfg, ctx.changed.as_ref(), &opts)?;
            blade_report("mutate", ctx, env, (r.findings, r.notes, started))
        }
        _ => Ok(0),
    }
}

fn resolve_mutate_test_cmd(ctx: &AnalysisContext, explicit: &Option<String>) -> Option<String> {
    if explicit.is_some() {
        return explicit.clone();
    }
    let changed = ctx.changed.as_ref().filter(|c| !c.is_empty())?;
    let plan = codeknife_fix::smart_test::plan_smart_tests(&ctx.model, &ctx.graph, changed);
    (plan.commands.len() == 1).then(|| plan.commands[0].clone())
}

fn dispatch_runtime_b(env: &CliEnv<'_>, ctx: &AnalysisContext, started: Instant) -> Result<u8> {
    match &env.cli.command {
        Command::Churn { days } => {
            let opts = ChurnOptions { days: *days };
            let r = analyze_churn(&ctx.model, &ctx.cfg, ctx.changed.as_ref(), &opts)?;
            blade_report("churn", ctx, env, (r.findings, r.notes, started))
        }
        Command::Blast { symbol } => {
            let opts = BlastOptions {
                symbol: symbol.clone(),
            };
            let r = analyze_blast(&ctx.model, &ctx.graph, ctx.changed.as_ref(), &opts)?;
            blade_report("blast", ctx, env, (r.findings, r.notes, started))
        }
        Command::Deps { verify_registry } => {
            let opts = DepsOptions {
                verify_registry: *verify_registry,
                ..Default::default()
            };
            let r = analyze_deps(&ctx.model, ctx.changed.as_ref(), &opts)?;
            blade_report("deps", ctx, env, (r.findings, r.notes, started))
        }
        Command::Docs => {
            let opts = DocsOptions {
                known_cli_flags: env.flags.clone(),
            };
            let f = analyze_docs(&ctx.model, ctx.changed.as_ref(), &opts)?;
            blade_report("docs", ctx, env, (f, Vec::new(), started))
        }
        _ => Ok(0),
    }
}
