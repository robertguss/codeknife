//! Clap CLI definition for CodeKnife (all 13 blades + umbrella & lifecycle commands).

use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};

#[derive(Debug, Clone, Copy, ValueEnum, Default, PartialEq, Eq)]
pub enum FormatArg {
    #[default]
    Auto,
    Human,
    Agent,
    Json,
    Sarif,
}

#[derive(Debug, Clone, Copy, ValueEnum, Default, PartialEq, Eq)]
pub enum CheckTier {
    #[default]
    Standard,
    Full,
}

#[derive(Debug, Parser)]
#[command(
    name = "codeknife",
    version,
    about = "CodeKnife — The Swiss Army Knife for deterministic code quality (DX + AX)",
    propagate_version = true
)]
pub struct Cli {
    /// Repository root path (defaults to current working directory).
    #[arg(long, global = true, default_value = ".")]
    pub path: PathBuf,

    /// Output format (auto switches between TTY Human and non-TTY Agent).
    #[arg(long, global = true, value_enum, default_value = "auto")]
    pub format: FormatArg,

    /// Enable strict Uncle Bob / greenfield thresholds.
    #[arg(long, global = true)]
    pub strict: bool,

    /// Scope findings to files or functions modified in git working tree / since base ref.
    #[arg(long, global = true)]
    pub changed: bool,

    /// Base git ref for `--changed`, loosening checks, and Diff-CRAP (e.g., HEAD, origin/main).
    #[arg(long, global = true)]
    pub since: Option<String>,

    /// Do not write or update `.codeknife/` cache/IR files (read-only analysis).
    #[arg(long, global = true)]
    pub no_cache: bool,

    /// Maximum items shown in `--format agent` output.
    #[arg(long, global = true)]
    pub max_items: Option<usize>,

    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Run the unified quality gate (Tier 0+1 static checks + ratchet + loosening guard).
    Check {
        /// Run Tier-2 dynamic checks (mutation + HTML map) alongside static checks.
        #[arg(long, value_enum, default_value = "standard")]
        tier: CheckTier,
        /// Coverage file path (auto-discovered when omitted).
        #[arg(long)]
        coverage: Option<PathBuf>,
        /// Optional path to write HTML map when running `--tier full`.
        #[arg(long)]
        map_out: Option<PathBuf>,
    },

    /// Emit ranked, token-budgeted agent refactor work orders.
    Plan {
        /// Maximum number of top refactor tickets to emit.
        #[arg(long, default_value = "10")]
        top: usize,
        /// Optional coverage report path.
        #[arg(long)]
        coverage: Option<PathBuf>,
    },

    /// Blade 1: Deterministic Comment & Suppression Reaper.
    Comments {
        /// Preview or apply safe comment stripping (narration, banners, corpses, AI residue).
        #[arg(long)]
        strip: bool,
        /// Actually write stripped edits to disk (defaults to dry-run preview without --write).
        #[arg(long)]
        write: bool,
        /// Include public docstrings when stripping (defaults to preserving pub docs).
        #[arg(long)]
        strip_pub_docs: bool,
    },

    /// Blade 2: Ousterhout depth, complexity, LCOM4 cohesion, arch.toml layers & anti-gaming.
    Arch {
        /// Optional Clean Architecture / layer specification file (defaults to arch.toml).
        #[arg(long)]
        layers: Option<PathBuf>,
    },

    /// Blade 3: AST structural clone detector, duplicate DTO shapes & reinvented helper check.
    Clones {
        /// Minimum Jaccard similarity threshold (0.0..=1.0).
        #[arg(long)]
        threshold: Option<f64>,
    },

    /// Blade 4: Whole-repo reachability, dead symbols/files, 1-caller wrappers & single-impl traits.
    Dead {
        /// Preview or remove strictly private dead functions/imports.
        #[arg(long)]
        fix: bool,
        /// Write dead-code removals to disk (dry-run preview without --write).
        #[arg(long)]
        write: bool,
    },

    /// Blade 5: Swallowed errors, type escapes, guard scatter, async leaks & hygiene.
    Slop,

    /// Blade 6: AI-amplified OWASP security footguns & sibling route auth parity.
    Sec,

    /// Blade 7: Test Theater auditor (scrap) + CRAP & Diff-CRAP over coverage reports.
    Tests {
        /// Coverage report path (lcov, llvm-cov json, go coverprofile, istanbul, cobertura).
        #[arg(long)]
        coverage: Option<PathBuf>,
    },

    /// Blade 8: Surgical diff-scoped, coverage-gated, CoW-parallel mutation tester.
    Mutate {
        /// List candidate mutation sites without executing tests.
        #[arg(long)]
        scan: bool,
        /// Mutate top N highest-CRAP functions (in addition to or instead of --changed).
        #[arg(long)]
        top: Option<usize>,
        /// Custom test command override.
        #[arg(long)]
        test_command: Option<String>,
        /// Optional coverage report path used to skip uncovered lines.
        #[arg(long)]
        coverage: Option<PathBuf>,
        /// Maximum parallel worker count.
        #[arg(long)]
        jobs: Option<usize>,
        /// Ignore mutation cache and re-run all selected mutants.
        #[arg(long)]
        mutate_all: bool,
    },

    /// Blade 9: Pure-Rust git forensics (Complexity x Churn hotspots, temporal coupling, thrash).
    Churn {
        /// History lookback window in days.
        #[arg(long, default_value = "90")]
        days: u32,
    },

    /// Blade 10: Transitive caller cone & cross-boundary SQL/HTTP/env contract blast radius.
    Blast {
        /// Target symbol name to trace (defaults to all `--changed` symbols).
        #[arg(long)]
        symbol: Option<String>,
    },

    /// Blade 11: Manifest/lockfile bloat & opt-in registry slopsquatting verifier.
    Deps {
        /// Query live package registries (crates.io, npm, PyPI, Go proxy) for slopsquatting risk.
        #[arg(long)]
        verify_registry: bool,
    },

    /// Blade 12: README, AGENTS.md & docstring drift against real files, symbols & CLI flags.
    Docs,

    /// Blade 13: Generate self-contained offline interactive HTML Garden Map.
    Map {
        /// Output HTML file path.
        #[arg(long, default_value = "codeknife-map.html")]
        out: PathBuf,
        /// Optional proposed arch.toml to visualize resolved/new layer violations.
        #[arg(long)]
        proposal: Option<PathBuf>,
    },

    /// Initialize starter `codeknife.toml`, git hook integration, and agent rules.
    Init {
        /// Overwrite existing starter files if present.
        #[arg(long)]
        force: bool,
    },

    /// Manage the shrink-only ratcheting `codeknife.baseline`.
    Baseline(BaselineArgs),

    /// AI coding agent PreToolUse anti-tamper hook (`claude` or `cursor`).
    Hook(HookArgs),

    /// Print bundled `SKILL.md` for Claude Code, Cursor, Codex, and Antigravity.
    Skill,

    /// Print the Usage specification (`usage.jdx.dev`) generated from clap metadata.
    Usage,
}

#[derive(Debug, Args)]
pub struct BaselineArgs {
    #[command(subcommand)]
    pub action: BaselineAction,
}

#[derive(Debug, Subcommand)]
pub enum BaselineAction {
    /// Capture current findings into `codeknife.baseline`.
    Update,
    /// Shrink-only prune of resolved/improved entries from `codeknife.baseline`.
    Prune,
    /// Three-way git merge driver (`%O %A %B`).
    MergeDriver {
        base: PathBuf,
        ours: PathBuf,
        theirs: PathBuf,
    },
}

#[derive(Debug, Args)]
pub struct HookArgs {
    #[command(subcommand)]
    pub target: HookTarget,
}

#[derive(Debug, Subcommand)]
pub enum HookTarget {
    /// Handle Claude Code PreToolUse JSON event on stdin.
    Claude,
    /// Handle Cursor PreToolUse JSON event on stdin.
    Cursor,
}
