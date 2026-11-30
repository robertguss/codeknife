//! Opt-in bridge to native ecosystem formatters and autofixers (`cargo`, `ruff`, `biome`, `gofmt`).

use std::path::Path;
use std::process::Command;

/// Executes available native ecosystem formatters/fixers and returns execution summary notes.
pub fn run_native_toolchains(root: &Path, aggressive: bool) -> Vec<String> {
    let mut notes = Vec::new();
    run_rust_toolchains(root, aggressive, &mut notes);
    if (root.join("pyproject.toml").is_file() || has_ext(root, "py"))
        && has_tool("ruff", &["--version"])
    {
        notes.push(run_tool(root, "ruff", &["check", "--fix", "."]));
        notes.push(run_tool(root, "ruff", &["format", "."]));
    }
    if root.join("package.json").is_file() && has_tool("npx", &["biome", "--version"]) {
        notes.push(run_tool(root, "npx", &["biome", "check", "--write", "."]));
    }
    if root.join("go.mod").is_file() && has_tool("gofmt", &["-h"]) {
        notes.push(run_tool(root, "gofmt", &["-w", "."]));
    }
    notes
}

fn run_rust_toolchains(root: &Path, aggressive: bool, notes: &mut Vec<String>) {
    if !root.join("Cargo.toml").is_file() || !has_tool("cargo", &["--version"]) {
        return;
    }
    notes.push(run_tool(root, "cargo", &["fmt", "--all"]));
    if aggressive {
        notes.push(run_tool(
            root,
            "cargo",
            &["clippy", "--fix", "--allow-dirty", "--allow-staged"],
        ));
    }
}

fn has_tool(bin: &str, args: &[&str]) -> bool {
    Command::new(bin)
        .args(args)
        .output()
        .is_ok_and(|o| o.status.success())
}

fn has_ext(root: &Path, ext: &str) -> bool {
    let Ok(entries) = std::fs::read_dir(root) else {
        return false;
    };
    entries
        .flatten()
        .any(|e| e.path().extension().and_then(|s| s.to_str()) == Some(ext))
}

fn run_tool(root: &Path, bin: &str, args: &[&str]) -> String {
    let label = format!("{bin} {}", args.join(" "));
    match Command::new(bin).args(args).current_dir(root).output() {
        Ok(o) if o.status.success() => format!("toolchain ok: `{label}`"),
        Ok(o) => format!(
            "toolchain exited {}: `{label}`",
            o.status.code().unwrap_or(1)
        ),
        Err(e) => format!("toolchain error `{label}`: {e}"),
    }
}
