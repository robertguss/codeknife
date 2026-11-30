# CodeKnife

> **The Swiss Army Knife for deterministic code quality (DX + AX).**

CodeKnife is a single-binary, offline-first, Rust-powered static analysis, security, test-value, git-forensics, mutation-testing, and architecture enforcement suite built for both **developer experience (DX)** and **AI coding agent experience (AX)**.

It parses repositories once into a shared polyglot AST & symbol graph across **Rust**, **TypeScript / JavaScript**, **Python**, and **Go**, runs 12 static blades in parallel in milliseconds, emits token-budgeted work orders for humans or coding agents, and blocks gate tampering automatically.

---

## Why CodeKnife

AI coding agents and fast-moving teams rarely fail on syntax—they fail on subtle structural drift:

- **AI comment theater** — apologetic sermons explaining broken code, narrating obvious lines, or leaving commented-out dead blocks behind.
- **Shallow wrappers & structural rot** — tangled cyclic modules, bloated files, field leaks, single-caller pass-throughs, and fake splits.
- **Reinvention & clone sprawl** — re-implementing existing helpers or duplicating DTO schemas across files.
- **Silent reliability gaps** — empty catch blocks, `as any` / `@ts-ignore` escapes, swallowed errors, unbounded HTTP timeouts, and hardcoded secrets.
- **Test Theater (`scrap`)** — zero-assertion tests, weak truthiness-only checks, heavy mock wiring, and high-complexity uncovered code (CRAP).
- **Supply-chain & docs drift** — hallucinated/phantom dependencies, lockfile major-version bloat, and stale file/symbol/flag documentation.

CodeKnife runs deterministically without LLM calls in the hot loop, supports shrink-only ratcheting baselines (`codeknife.baseline`), and refuses suppression or gate-loosening shortcuts without expiry dates.

---

## Supported Languages (Tier 1)

| Language | Extensions | Tree-sitter Parser | Manifest / Lockfile Support |
| --- | --- | --- | --- |
| Rust | `.rs` | `tree-sitter-rust` | `Cargo.toml`, `Cargo.lock` |
| TypeScript / JavaScript | `.ts`, `.tsx`, `.mts`, `.cts`, `.js`, `.jsx`, `.mjs`, `.cjs` | `tree-sitter-typescript`, `tree-sitter-javascript` | `package.json`, `package-lock.json` |
| Python | `.py` | `tree-sitter-python` | `pyproject.toml`, `requirements.txt` |
| Go | `.go` | `tree-sitter-go` | `go.mod` |

---

## The 13 Blades

| # | Subcommand | What It Detects & Produces |
| --- | --- | --- |
| 1 | `codeknife comments` | Narration comments, banner dividers, commented-out code corpses, conversational AI residue, apology sermons, linter suppressions without expiry; supports `--strip` (dry-run) & `--write`. |
| 2 | `codeknife arch` | Ousterhout shallow modules, cross-module cycles & tangles, internal field leaks, long files/functions, deep nesting, cognitive complexity, parameter bloat, boolean traps, fake helper splits, `arch.toml` layer boundary violations, LCOM4 cohesion splits. |
| 3 | `codeknife clones` | MinHash + LSH structural AST clone clusters, duplicate DTO/schema field overlap, and `--changed` reinvented helper detection. |
| 4 | `codeknife dead` | Whole-repo reachability from binary/lib/route/test entrypoints, dead files/exports/symbols, one-caller wrappers, single-implementation traits, and opt-in safe private dead-code removal (`--fix --write`). |
| 5 | `codeknife slop` | Swallowed catches & ignored errors, `any`/`@ts-ignore`/unwrap escapes, repeated env/validation guard scatter, unclosed async/timer resources, placeholder/localhost leaks, over-mocked stubs. |
| 6 | `codeknife sec` | Interpolated SQL injection, shell command injection, unsafe XSS/eval sinks, weak auth crypto/RNG, hardcoded API keys/tokens, wildcard CORS with credentials, and missing auth middleware across sibling routes. |
| 7 | `codeknife tests` | Test Theater (`CK_TEST_ZERO_ASSERT`, weak truthiness asserts, mock-heavy wiring, branching/flaky smells) plus CRAP & Diff-CRAP scoring over LCOV, `llvm-cov` JSON, Go `coverprofile`, Istanbul, and Cobertura reports. |
| 8 | `codeknife mutate` | Diff-scoped & coverage-gated CoW-parallel (`cp -cR` / `--reflink=auto`) mutation testing (`--scan`, `--top`, `--test-command`, `--jobs`, `--mutate-all`). |
| 9 | `codeknife churn` | Pure-Rust `gix` history forensics: Complexity × Churn hotspots, rapid bloat velocity, commit thrash, and hidden temporal coupling across directories. |
| 10 | `codeknife blast` | Reverse-BFS transitive caller cone, entrypoint/test impact tracing, and SQL/HTTP/env boundary contract matching (`--symbol` or `--changed`). |
| 11 | `codeknife deps` | Declared-vs-imported unused & undeclared phantom deps, duplicate major versions in lockfiles, npm install scripts, and opt-in live registry slopsquatting verification (`--verify-registry`). |
| 12 | `codeknife docs` | Markdown & docstring drift against actual repository files, AST symbols, package scripts, and real `codeknife` CLI flags. |
| 13 | `codeknife map` | Self-contained offline interactive HTML Garden Map visualizing module health, cycles, CRAP, churn, clone clusters, and `arch.toml` `--proposal` diffs. |

---

## Installation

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
# Run the full Tier 0+1 static gate + ratchet + guard checks
codeknife check

# Run with strict greenfield thresholds
codeknife --strict check

# Scope findings to current git diff & emit a PR risk brief
codeknife --changed check --format agent

# Get top 5 prioritized refactor work orders (impact x churn + CRAP)
codeknife plan --top 5 --format agent

# Dry-run safe comment stripping vs. writing to disk
codeknife comments --strip
codeknife comments --strip --write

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

- **Token-budgeted agent format**: non-TTY invocations default to `--format agent`, or pass `--format agent --max-items 20` explicitly.
- **Bundled Skill**: print the agent workflow skill with `codeknife skill`.
- **PreToolUse Anti-Tamper Hooks**: configure `codeknife hook claude` or `codeknife hook cursor` to read PreToolUse JSON on stdin and deny `--no-verify`, `core.hooksPath` redirects, low-level plumbing commits, or deletions/edits to `codeknife.toml` / `codeknife.baseline` / `arch.toml`.
- **Baseline Ratchet & Merge Driver**: capture legacy findings cleanly via `codeknife baseline update`, shrink resolved entries with `codeknife baseline prune`, and resolve git conflicts automatically via `codeknife baseline merge-driver`.

---

## Configuration

See [codeknife.toml](codeknife.toml) for this repository's configuration, or generate a documented starter config with `codeknife init`.

Key global flags (combinable with any subcommand):

- `--path <PATH>` — Repository root (defaults to `.`)
- `--format <auto|human|agent|json|sarif>` — Output format
- `--strict` — Enable strict greenfield thresholds
- `--changed` / `--since <REF>` — Scope findings & loosening checks to git diff
- `--no-cache` — Strict read-only mode (skips writing `.codeknife/` artifacts)
- `--max-items <N>` — Limit rendered items in agent output

Run `codeknife --help` or `codeknife <subcommand> --help` for full option details, or `codeknife usage` for the machine-readable `usage` spec.

---

## Workspace Architecture

CodeKnife is organized as a modular Cargo workspace under `crates/`:

- `crates/codeknife-core/` — Config loader, baseline ratchet, loosening guard, git forensics helpers, IR schemas, dependency graph.
- `crates/codeknife-lang/` — Polyglot tree-sitter parsers, symbol/import/route/SQL extractors, mutation site discovery, comment stripping helpers.
- `crates/codeknife-format/` — Human, Agent, JSON, and SARIF formatters.
- `crates/codeknife-comments/` .. `crates/codeknife-map/` — One dedicated crate per blade (Blades 1–13).
- `crates/codeknife-cli/` — CLI entry point (`codeknife`), parallel blade suite orchestration, PreToolUse hooks, and end-to-end tests.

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
