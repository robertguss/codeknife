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
    Markdown,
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
        /// Fuse findings from installed native compiler/linters (clippy, ruff, tsc, go vet).
        #[arg(long)]
        deep: bool,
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
        /// Group findings into cross-blade root-cause work orders.
        #[arg(long)]
        grouped: bool,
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
        /// Automatically infer `[[layers]]` and `[[deny]]` rules from existing dependencies.
        #[arg(long)]
        infer: bool,
        /// Write inferred `arch.toml` (or `--layers` target) to disk instead of stdout only.
        #[arg(long)]
        write: bool,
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
        /// Disable compile-once mutant schemata and use isolated workers for every mutant.
        #[arg(long)]
        no_schemata: bool,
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

    /// Deterministic zero-LLM cascading autofix engine (dry-run by default).
    Fix {
        /// Write deterministic fixes to disk (defaults to dry-run preview without --write).
        #[arg(long)]
        write: bool,
        /// Run compiler/test verification command after writing and bisect-rollback breaking patches.
        #[arg(long)]
        verify: bool,
        /// Custom shell verification command used by `--verify`.
        #[arg(long)]
        verify_cmd: Option<String>,
        /// Enable aggressive fixes (1-caller wrapper inlining, HTTP timeouts, unused dep removal).
        #[arg(long)]
        aggressive: bool,
        /// Also run available native ecosystem formatters/fixers (`cargo fmt`, `ruff`, `biome`, `gofmt`).
        #[arg(long)]
        toolchains: bool,
        /// Maximum cascading fix passes when `--write` is enabled.
        #[arg(long, default_value = "3")]
        max_passes: usize,
    },

    /// Blast-scoped smart test selector and runner targeting only affected tests.
    Test {
        /// Print targeted tests and commands without executing subprocesses.
        #[arg(long)]
        dry_run: bool,
        /// Override test command directly instead of inferred per-ecosystem commands.
        #[arg(long)]
        test_cmd: Option<String>,
    },

    /// Focused, token-budgeted repository or target dossier for LLM reasoning.
    Dossier {
        /// Focus target: relative file path, suffix, function name, or qualified symbol.
        #[arg(long)]
        target: Option<String>,
        /// Maximum root-cause work orders to include.
        #[arg(long, default_value = "8")]
        top: usize,
        /// Character budget ceiling for code excerpts.
        #[arg(long, default_value = "12000")]
        budget: usize,
        /// Optional coverage report path.
        #[arg(long)]
        coverage: Option<PathBuf>,
    },

    /// Pre-write Reuse Oracle: find existing functions/types matching an intent or snippet.
    Reuse {
        /// Natural-language intent or keyword query describing what you need.
        query: String,
        /// Optional language filter (rust, ts, js, python, go).
        #[arg(long)]
        lang: Option<String>,
        /// Optional code snippet for structural similarity matching.
        #[arg(long)]
        snippet: Option<String>,
        /// Maximum number of candidates to return.
        #[arg(long, default_value = "8")]
        top: usize,
    },

    /// Single-call end-to-end verification pipeline (optional fix -> strict check -> smart test).
    Verify {
        /// Apply deterministic zero-LLM fixes (`codeknife fix --write --verify`) before checking.
        #[arg(long)]
        fix: bool,
        /// Include aggressive fixes when `--fix` is enabled.
        #[arg(long)]
        aggressive: bool,
        /// Also invoke native ecosystem formatters/fixers when `--fix` is enabled.
        #[arg(long)]
        toolchains: bool,
        /// Skip running scoped test commands after static checks.
        #[arg(long)]
        skip_tests: bool,
        /// Explicit test command override for smart test verification.
        #[arg(long)]
        test_cmd: Option<String>,
        /// Optional coverage report path.
        #[arg(long)]
        coverage: Option<PathBuf>,
    },

    /// Start native stdio JSON-RPC 2.0 Model Context Protocol (MCP) server.
    Mcp,

    /// Compute 0–100 repository health scorecard and track `.codeknife/history.jsonl` trends.
    Score {
        /// Record this scorecard snapshot into `.codeknife/history.jsonl`.
        #[arg(long)]
        record: bool,
        /// Number of recent history snapshots to load for delta and sparkline trend.
        #[arg(long, default_value = "10")]
        history: usize,
        /// Optional coverage report path.
        #[arg(long)]
        coverage: Option<PathBuf>,
    },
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Subcommand)]
pub enum HookTarget {
    /// Handle Claude Code PreToolUse JSON event on stdin.
    Claude,
    /// Handle Cursor PreToolUse JSON event on stdin.
    Cursor,
}
