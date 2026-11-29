//! Binary entry point for `codeknife`.

mod cli;
mod hook;
mod skill;

use std::process::ExitCode;

use anyhow::{Context, Result};
use clap::{CommandFactory, Parser};
use codeknife_core::baseline::{BASELINE_FILE, Baseline, run_merge_driver};
use codeknife_core::config::{ARCH_FILE, CONFIG_FILE, Config};
use codeknife_core::finding::RunReport;
use codeknife_format::{OutputFormat, ResolvedFormat, render};
use codeknife_lang::build_code_model;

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

    match cli.command {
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
        Command::Init { force } => cmd_init(&root, force),
        Command::Baseline(args) => cmd_baseline(&root, cli.strict, args.action),
        _ => cmd_blade_placeholder(&cli, &root, format),
    }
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

fn cmd_init(root: &std::path::Path, force: bool) -> Result<u8> {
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

fn cmd_baseline(root: &std::path::Path, strict: bool, action: BaselineAction) -> Result<u8> {
    match action {
        BaselineAction::MergeDriver { base, ours, theirs } => {
            let code = run_merge_driver(&base, &ours, &theirs)?;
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

fn cmd_blade_placeholder(cli: &Cli, root: &std::path::Path, format: ResolvedFormat) -> Result<u8> {
    let cfg = Config::load(root, cli.strict)?;
    let model = build_code_model(root, &cfg)?;
    let report = RunReport {
        command: "foundation".into(),
        root: root.display().to_string(),
        files_scanned: model.files.len(),
        passed: true,
        notes: vec!["Phase 1 foundation loaded model cleanly; blade analyzers attach in Phases 2-5.".into()],
        ..Default::default()
    };
    println!("{}", render(&report, format, cli.max_items));
    Ok(0)
}
