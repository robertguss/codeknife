# AGENTS.md — Operating Guide for AI Coding Agents in `codeknife`

CodeKnife self-hosts its own quality gate. Every contribution must keep `codeknife` clean under strict mode.

## Non-Negotiable Quality Rules

1. **Zero suppression attributes or panics in production code:**
   - Do not use `#[allow(...)]` in non-test code under `crates/*/src/`.
   - Do not use `.unwrap()`, `todo!()`, or `unimplemented!()` in non-test production code.
2. **Honest configuration:**
   - Do not weaken thresholds in `codeknife.toml` to hide findings; refactor code cleanly from first principles.
   - Respect Ousterhout deep-module boundaries (`<= 400` production lines per file, `<= 40` lines per function, cognitive complexity `<= 10`, nesting `<= 3`, `<= 4` parameters per function, acyclic module dependencies, no single-caller helper chains passing `>= 4` parameters).
3. **Zero narration or doc drift:**
   - Only add comments that explain *why* (non-obvious invariants, edge cases, protocol constraints). Do not add section banners or line-by-line narration.
   - Any referenced file paths, symbols, scripts, or CLI flags in Markdown docs must exist in the repository (`codeknife --no-cache docs` must report 0 findings).
4. **Read-only audit discipline on external repositories:**
   - Always pass `--no-cache` when inspecting external or user repositories outside this repo so `.codeknife/` is never created in target projects.

## Required Verification Commands

Run these before committing or concluding work:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build --release
./target/release/codeknife --no-cache check --strict
./target/release/codeknife --no-cache docs
```

For quick agent-formatted feedback during refactoring, run:

```bash
cargo run --quiet -p codeknife-cli -- --strict --no-cache check --format agent
cargo run --quiet -p codeknife-cli -- --no-cache plan --top 5 --format agent
```
