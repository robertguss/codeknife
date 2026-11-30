# CodeKnife

> **The Swiss Army Knife for deterministic code quality (DX + AX).**

CodeKnife is a single-binary, offline-first, Rust-powered code quality, autofix, security, test-value, git-forensics, mutation-testing, intelligence, and MCP server suite built for both **developer experience (DX)** and **AI coding agent experience (AX)**.

It parses repositories once into a shared polyglot AST & symbol graph across **Rust**, **TypeScript / JavaScript**, **Python**, and **Go**, fixes safe noise automatically (`codeknife fix`), checks all static blades in milliseconds (`codeknife check --strict`), synthesizes Root-Cause Work Orders and token-budgeted dossiers (`codeknife dossier`), surfaces existing code before rewriting (`codeknife reuse`), runs blast-scoped tests (`codeknife test`), verifies everything in one call (`codeknife verify`), and serves AI clients natively over stdio MCP (`codeknife mcp`).

---

## Why CodeKnife

AI coding agents and fast-moving teams rarely fail on syntax—they fail on subtle structural drift:

- **AI comment theater** — apologetic sermons explaining broken code, narrating obvious lines, or leaving commented-out dead blocks behind.
- **Shallow wrappers & structural rot** — tangled cyclic modules, bloated files, field leaks, single-caller pass-throughs, and fake splits.
- **Reinvention & clone sprawl** — re-implementing existing helpers or duplicating DTO schemas across files.
- **Silent reliability gaps** — empty catch blocks, `as any` / `@ts-ignore` escapes, swallowed errors, unbounded HTTP timeouts, and hardcoded secrets.
- **Test Theater (`scrap`)** — zero-assertion tests, weak truthiness-only checks, heavy mock wiring, and high-complexity uncovered code (CRAP).
- **Supply-chain & docs drift** — hallucinated/phantom dependencies, lockfile major-version bloat, and stale file/symbol/flag documentation.

CodeKnife runs deterministically without LLM calls in the hot loop, repairs safe findings transactionally with compiler-verified rollback, enforces shrink-only baselines (`codeknife.baseline`), and blocks suppression or config-loosening shortcuts without expiry dates.

---

## Supported Languages (Tier 1)

| Language | Extensions | Tree-sitter Parser | Manifest / Lockfile Support |
| --- | --- | --- | --- |
| Rust | `.rs` | `tree-sitter-rust` | `Cargo.toml`, `Cargo.lock` |
| TypeScript / JavaScript | `.ts`, `.tsx`, `.mts`, `.cts`, `.js`, `.jsx`, `.mjs`, `.cjs` | `tree-sitter-typescript`, `tree-sitter-javascript` | `package.json`, `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `bun.lock`, `tsconfig.json` |
| Python | `.py` | `tree-sitter-python` | `pyproject.toml`, `requirements.txt`, `uv.lock`, `poetry.lock` |
| Go | `.go` | `tree-sitter-go` | `go.mod`, `go.sum` |

---

## The 13 Analysis Blades

| # | Subcommand | What It Detects & Produces |
| --- | --- | --- |
| 1 | `codeknife comments` | Narration comments, banner dividers, commented-out code corpses, conversational AI residue, apology sermons, linter suppressions without expiry; supports `--strip` (dry-run) & `--write`. |
| 2 | `codeknife arch` | Ousterhout shallow modules, cross-module cycles with min-cut advice, internal field leaks, long files/functions, deep nesting, cognitive complexity, parameter bloat, boolean traps, fake helper splits, `arch.toml` layer boundary violations, LCOM4 splits, plus `--infer` / `--write` automatic layer generation. |
| 3 | `codeknife clones` | MinHash + LSH structural AST clone clusters, duplicate DTO/schema field overlap, and `--changed` reinvented helper detection. |
| 4 | `codeknife dead` | Whole-repo reachability from binary/lib/route/test entrypoints, dead files/exports/symbols, one-caller wrappers, single-implementation traits, and opt-in safe private dead-code removal (`--fix --write`). |
| 5 | `codeknife slop` | Swallowed catches & ignored errors, `any`/`@ts-ignore`/unwrap escapes, repeated env/validation guard scatter, async/timer leaks, N+1 loops, lock-across-await, unclosed files, placeholder/localhost leaks. |
| 6 | `codeknife sec` | Taint sources-to-sinks, interpolated SQL injection, shell command injection, unsafe XSS/eval/deserialization/SSRF sinks, weak crypto/JWT/RNG, hardcoded API keys/tokens, wildcard CORS with credentials, insecure IaC/CI defaults, and missing auth across sibling routes. |
| 7 | `codeknife tests` | Test Theater (`CK_TEST_ZERO_ASSERT`, weak truthiness asserts, mock-heavy wiring, branching/flaky smells) plus CRAP & Diff-CRAP scoring over LCOV, `llvm-cov` JSON, Go `coverprofile`, Istanbul, and Cobertura reports. |
| 8 | `codeknife mutate` | Diff-scoped, coverage-gated, blast-filtered mutation testing with compile-once `CK_MUT` mutant schemata and CoW-parallel worker fallback (`--scan`, `--top`, `--test-command`, `--jobs`, `--mutate-all`, `--no-schemata`), distinguishing `Unviable` compile errors cleanly from `Killed`. |
| 9 | `codeknife churn` | Pure-Rust `gix` history forensics: Complexity × Churn hotspots, rapid bloat velocity, commit thrash, and hidden temporal coupling across directories. |
| 10 | `codeknife blast` | Reverse-BFS transitive caller cone, entrypoint/test impact tracing, and SQL/HTTP/env boundary contract matching (`--symbol` or `--changed`). |
| 11 | `codeknife deps` | Declared-vs-imported unused & undeclared phantom deps across workspace packages, duplicate major versions in lockfiles, npm install scripts, and opt-in live registry slopsquatting verification (`--verify-registry`). |
| 12 | `codeknife docs` | Markdown & docstring drift against actual repository files, AST symbols, package scripts, HTTP routes, and real project CLI flags. |
| 13 | `codeknife map` | Self-contained offline interactive HTML Garden Map visualizing module health score, cycles, CRAP, churn, clone clusters, and `arch.toml` `--proposal` diffs. |

---

## Deterministic Fix, Verify & Agent Intelligence Commands

| Subcommand | Purpose |
| --- | --- |
| `codeknife fix` | Transactional zero-LLM cascading autofix (`--write`, `--verify`, `--verify-cmd`, `--aggressive`, `--toolchains`, `--max-passes`) with automatic binary-search rollback if a patch breaks compilation/tests. |
| `codeknife verify` | Single-call verification loop: optional deterministic `--fix`, full strict check, blast-scoped tests (`--test-cmd` / `--skip-tests`), and synthesized Root-Cause Work Orders on failure. |
| `codeknife test` | Blast-scoped test selector & runner executing only the minimal test suite covering changed symbols (`--dry-run`, `--test-cmd`). |
| `codeknife dossier` | Token-budgeted context package for LLMs (`--target <file_or_symbol>`, `--top`, `--budget`), bundling metrics, blast cone, covering tests, arch rules, reuse peers, deterministic refactor recipes (AST-diff clone parameterization & LCOM4 split partitions), and work orders. |
| `codeknife reuse` | Pre-write Reuse Oracle (`codeknife reuse <QUERY>`, `--lang`, `--snippet`, `--top`) surfacing existing helpers, types, signatures, and copy-pasteable import paths before writing duplicate code. |
| `codeknife score` | 0–100 Repository Health Scorecard with A+..F letter grade across 6 engineering pillars plus `--record` & `--history` trend tracking in `.codeknife/history.jsonl`. |
| `codeknife plan --grouped` | Groups noisy overlapping diagnostics into prioritized Root-Cause Work Orders ranked by severity × blast × churn × CRAP. |
| `codeknife check --deep` | Fuses findings from installed native compilers/linters (`cargo clippy`, `ruff`, `tsc`, `go vet`) into the unified CodeKnife gate. |
| `codeknife mcp` | Native stdio JSON-RPC 2.0 Model Context Protocol (MCP) server exposing 7 deterministic tools (`codeknife_check`, `codeknife_fix`, `codeknife_dossier`, `codeknife_reuse`, `codeknife_blast`, `codeknife_test`, `codeknife_verify`). |

---

## Installation

### Homebrew

```bash
brew install robertguss/tap/codeknife
```

Or install bleeding-edge from `main`:

```bash
brew install --HEAD robertguss/tap/codeknife
```

### Quick Install Script

```bash
curl -fsSL https://raw.githubusercontent.com/robertguss/codeknife/main/scripts/install.sh | bash
```

### Build from Source

Requires Rust `1.88+` (Edition `2024`):

```bash
git clone https://github.com/robertguss/codeknife.git
cd codeknife
cargo install --path crates/codeknife-cli
```

---

## Quickstart

```bash
# Before writing a new utility, check if the repo already has one
codeknife reuse "parse coverage report"

# Apply safe deterministic zero-LLM cleanups & roll back anything breaking
codeknife fix --write --verify

# Run the unified Tier 0+1 gate (or fuse clippy/ruff/tsc/go vet via --deep)
codeknife check
codeknife --strict --deep check

# Scope to current git diff & render a GitHub PR Markdown brief
codeknife --changed check --format markdown

# Get ranked Root-Cause Work Orders or a focused LLM dossier
codeknife plan --grouped --top 5 --format agent
codeknife dossier --top 5 --budget 12000

# Run only tests in the changed blast cone, or run end-to-end verify
codeknife test --dry-run
codeknife verify --fix

# Track 0-100 codebase health trend & infer clean architecture rules
codeknife score --record
codeknife arch --infer > arch.toml

# Run read-only analysis without creating `.codeknife/` cache/IR files
codeknife --no-cache check --format json

# Generate offline interactive HTML Garden Map
codeknife map --out codeknife-map.html

# Initialize starter codeknife.toml, codeknife.baseline, and arch.toml
codeknife init
```

---

## AI Coding Agent (AX) Integration

CodeKnife provides built-in primitives for Claude Code, Cursor, Codex, and Antigravity:

- **Native MCP Server (`codeknife mcp`)**: Run `codeknife mcp` as a stdio JSON-RPC 2.0 MCP server so any coding agent can invoke `codeknife_reuse`, `codeknife_dossier`, `codeknife_fix`, `codeknife_blast`, `codeknife_test`, `codeknife_check`, and `codeknife_verify` in-process without shell overhead.
- **Token-budgeted agent & Markdown formats**: non-TTY invocations default to `--format agent`, pass `--format agent --max-items 20`, or render PR summaries with `--format markdown`.
- **Bundled Skill**: print the agent workflow skill with `codeknife skill`.
- **PreToolUse Anti-Tamper Hooks**: configure `codeknife hook claude` or `codeknife hook cursor` to read PreToolUse JSON on stdin and deny `--no-verify`, `core.hooksPath` redirects, low-level plumbing commits, or deletions/edits to `codeknife.toml` / `codeknife.baseline` / `arch.toml`.
- **Baseline Ratchet & Merge Driver**: capture legacy findings cleanly via `codeknife baseline update`, shrink resolved entries with `codeknife baseline prune`, and resolve git conflicts automatically via `codeknife baseline merge-driver`.

---

## Configuration

See [codeknife.toml](codeknife.toml) for this repository's configuration, or generate a documented starter config with `codeknife init`.

Key global flags (combinable with any subcommand):

- `--path <PATH>` — Repository root (defaults to `.`)
- `--format <auto|human|agent|json|sarif|markdown>` — Output format
- `--strict` — Enable strict greenfield thresholds
- `--changed` / `--since <REF>` — Scope findings & loosening checks to git diff
- `--no-cache` — Strict read-only mode (skips writing `.codeknife/` artifacts)
- `--max-items <N>` — Limit rendered items in agent output

Run `codeknife --help` or `codeknife <subcommand> --help` for full option details, or `codeknife usage` for the machine-readable `usage` spec.

---

## Workspace Architecture

CodeKnife is organized as a modular Cargo workspace under `crates/`:

- `crates/codeknife-core/` — Config loader, baseline ratchet, loosening guard, git forensics helpers, IR schemas, dependency graph.
- `crates/codeknife-lang/` — Polyglot tree-sitter parsers, symbol/import/route/SQL extractors, mutation site discovery, parse cache, comment stripping helpers.
- `crates/codeknife-format/` — Human, Agent, Markdown, JSON, and SARIF formatters.
- `crates/codeknife-comments/` .. `crates/codeknife-map/` — Dedicated blade crates (Blades 1–13).
- `crates/codeknife-fix/` — Transactional zero-LLM cascading autofix engine and blast-scoped smart test runner.
- `crates/codeknife-intel/` — Root-Cause Work Orders, focused dossiers, Pre-Write Reuse Oracle, and 0–100 Health Scorecard.
- `crates/codeknife-cli/` — CLI entry point (`codeknife`), parallel suite orchestration, `--deep` toolchain fusion, stdio MCP server, PreToolUse hooks, and end-to-end tests.

---

## OSS Corpus Torture Test

Reproduce multi-language OSS calibration checks (`ripgrep`, `zod`, `httpx`, `chi`, `fd`) using:

```bash
./tests/oss-corpus/run_corpus.sh
```

---

## Development & Verification

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build --release
./target/release/codeknife --no-cache check --strict
./target/release/codeknife --no-cache docs
```

## License

Dual-licensed under either [LICENSE-MIT](LICENSE-MIT) or [LICENSE-APACHE](LICENSE-APACHE) at your option.
