//! Bundled `SKILL.md` emitted by `codeknife skill` for AI coding agents.

pub const BUNDLED_SKILL: &str = r#"---
name: codeknife
description: "Deterministic polyglot code-quality gate, transactional autofixer, reuse oracle, focused dossier generator, and stdio MCP server (comments, architecture, clones, dead code, slop, security, tests/CRAP, mutation, churn, blast, deps, docs, map)."
---

# CodeKnife — Deterministic Codebase Swiss Army Knife (AX Guide)

Run CodeKnife before writing code, during refactoring, and before declaring any task done. Let CodeKnife handle deterministic fixes cleanly so you only make architectural and semantic judgments.

## Recommended Agent Loop

1. **Before writing new helpers**: `codeknife reuse "<intent>" --format agent` to reuse existing utilities and avoid `CK_CLONE_*`.
2. **Orient on unfamiliar modules**: `codeknife dossier --top 5 --budget 12000 --format agent` (or `codeknife dossier --target <symbol_or_file>`) for grouped Root-Cause Work Orders, blast radius, arch rules, and budgeted excerpts in one call.
3. **Strip mechanical noise first**: `codeknife fix --write --verify` cleans narration comments, dead symbols/imports, debug leftovers, expired suppressions, and broken doc links with compiler-verified binary-search rollback.
4. **Verify end-to-end**: `codeknife verify` runs `--strict`-compatible checks and blast-scoped smart tests (`codeknife test`) in one command, or pass `--deep` to `codeknife check` to fuse `cargo clippy`, `ruff`, `tsc`, and `go vet`.
5. **Native MCP Server**: run `codeknife mcp` in stdio JSON-RPC 2.0 mode to invoke `codeknife_reuse`, `codeknife_dossier`, `codeknife_fix`, `codeknife_blast`, `codeknife_test`, `codeknife_check`, and `codeknife_verify`.

## Core Commands & Blades

- `codeknife check --format agent` — Fast Tier 0+1 gate across the repo (exit `0` pass, `1` findings, `2` usage/config error).
- `codeknife check --changed --deep --format markdown` — Diff-scoped gate + native linters + GFM PR Risk Brief.
- `codeknife plan --grouped --top 5 --format agent` — Root-Cause Work Orders ordered by severity, impact, blast, churn, and CRAP.
- `codeknife score --record` — 0–100 Health Scorecard across 6 pillars + `.codeknife/history.jsonl` trend sparkline.
- `codeknife comments --strip` / `codeknife dead --fix` — Dry-run previews (add `--write` to apply).
- `codeknife arch --infer` — Automatically infer Clean Architecture `[[layers]]` and `[[deny]]` rules.
- `codeknife clones --changed --format agent` — AST clone clusters + reinvented helper check.
- `codeknife sec --format agent` / `codeknife slop --format agent` — Taint/OWASP/IaC/secrets & reliability checks.
- `codeknife tests --format agent` / `codeknife mutate --changed --format agent` — Test Theater, CRAP/Diff-CRAP, and CoW mutation testing.
- `codeknife churn --format agent` / `codeknife blast --changed --format agent` — Git forensics, caller cones, and SQL/HTTP/env contracts.
- `codeknife deps --verify-registry` / `codeknife docs --format agent` — Supply-chain slopsquatting and doc drift.
- `codeknife map --out codeknife-map.html` — Offline interactive HTML Garden Map.

## Rules When Fixing CodeKnife Findings

1. Fix from first principles — never game metrics by splitting one function into single-caller helper chains or silencing linters without an approved `until: YYYY-MM-DD` expiry.
2. When `CK_TEST_ZERO_ASSERT` or `CK_MUTATE_SURVIVOR` fires, assert observable behavior, not mocks or internal helpers.
3. Always re-run `codeknife verify` (or `codeknife --strict --no-cache check`) after edits to confirm zero regressions.
"#;
