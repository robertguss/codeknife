//! Bundled `SKILL.md` emitted by `codeknife skill` for AI coding agents.

pub const BUNDLED_SKILL: &str = r#"---
name: codeknife
description: "Deterministic polyglot code-quality gate and codebase gardener (comments, deep-module architecture, AST clones, dead code, AI slop, security, test theater/CRAP, diff-scoped mutation, git churn, blast radius, dependency slopsquatting, doc drift, and interactive HTML map)."
---

# CodeKnife — Deterministic Quality Gate (AX Guide)

Run CodeKnife instead of guessing about code quality, test value, or architecture.

## Core Commands

- `codeknife check --format agent` — Fast Tier 0+1 gate across the repo (exit `0` pass, `1` findings, `2` usage/config error).
- `codeknife check --changed --format agent` — Diff-scoped gate + PR Reviewability Risk Brief.
- `codeknife plan --top 5 --format agent` — Ranked refactor work orders ordered by impact, churn, and CRAP.
- `codeknife comments --strip` — Dry-run preview stripping narration, banners, and commented-out code corpses (add `--write` to apply safely).
- `codeknife arch --format agent` — Check Ousterhout depth (`module-cycle`, `tangle`, `field-leak`, `shallow-module`), Cognitive Complexity, and LCOM4 split hints.
- `codeknife clones --changed --format agent` — AST clone clusters + reinvented existing helper detection.
- `codeknife dead --format agent` — Reachability, dead symbols/files, 1-caller wrappers, single-impl traits.
- `codeknife slop --format agent` — Swallowed errors, type escapes, boundary scatter, async/resource leaks, hygiene.
- `codeknife sec --format agent` — SQL/shell/XSS sinks, weak crypto, secrets, sibling route auth parity.
- `codeknife tests --format agent` — Test Theater (`scrap`) + CRAP & Diff-CRAP across coverage reports.
- `codeknife mutate --changed --format agent` — Surgical diff-scoped, coverage-gated mutation testing.
- `codeknife churn --format agent` — Complexity x Churn hotspots, temporal coupling, agent thrash loops.
- `codeknife blast --changed --format agent` — Transitive caller cone + cross-boundary SQL/HTTP/env contracts.
- `codeknife deps --verify-registry` — Unused/phantom deps + slopsquatting verification on new deps.
- `codeknife docs --format agent` — README / AGENTS.md / docstring path, symbol, flag, and script drift.
- `codeknife map --out codeknife-map.html` — Self-contained offline HTML architecture & risk map.

## Rules When Fixing CodeKnife Findings

1. Fix from first principles — never game metrics by splitting one function into chains of single-caller helpers or silencing linters without an approved `until: YYYY-MM-DD` expiry.
2. When `CK_TEST_ZERO_ASSERT` or `CK_MUTATE_SURVIVOR` fires, assert observable user behavior, not mocks or internal helpers.
3. Re-run `codeknife check --format agent` after refactoring to confirm the fix and verify zero regressions.
"#;
