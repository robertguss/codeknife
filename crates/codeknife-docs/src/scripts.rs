//! Markdown discovery, project script indexing, and CLI/script staleness checks.

use std::collections::BTreeSet;
use std::path::Path;

use codeknife_core::finding::{Blade, Finding, Severity, Span};
use ignore::WalkBuilder;

use crate::project_cli::ProjectCli;

#[derive(Default)]
pub(crate) struct ProjectScripts {
    pub npm_scripts: BTreeSet<String>,
    pub has_package_json: bool,
    pub just_targets: BTreeSet<String>,
    pub has_justfile: bool,
    pub make_targets: BTreeSet<String>,
    pub has_makefile: bool,
}

pub(crate) fn collect_markdown_files(root: &Path) -> Vec<(std::path::PathBuf, String)> {
    let mut out = Vec::new();
    let walker = WalkBuilder::new(root)
        .hidden(true)
        .git_ignore(true)
        .filter_entry(|e| {
            let n = e.file_name().to_string_lossy();
            !matches!(
                n.as_ref(),
                "target" | "node_modules" | ".git" | "vendor" | ".codeknife"
            )
        })
        .build();
    for entry in walker.flatten() {
        if entry.file_type().is_some_and(|ft| ft.is_file())
            && entry.path().extension().and_then(|s| s.to_str()) == Some("md")
            && let Ok(rel) = entry.path().strip_prefix(root)
        {
            out.push((
                entry.path().to_path_buf(),
                rel.to_string_lossy().replace('\\', "/"),
            ));
        }
    }
    out.sort_by(|a, b| a.1.cmp(&b.1));
    out
}

pub(crate) fn collect_project_scripts(root: &Path) -> ProjectScripts {
    let mut ps = ProjectScripts::default();
    load_package_scripts(root, &mut ps);
    load_just_targets(root, &mut ps);
    load_makefile_targets(root, &mut ps);
    ps
}

fn load_package_scripts(root: &Path, ps: &mut ProjectScripts) {
    let Ok(raw) = std::fs::read_to_string(root.join("package.json")) else {
        return;
    };
    let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) else {
        return;
    };
    ps.has_package_json = true;
    if let Some(obj) = val.get("scripts").and_then(|v| v.as_object()) {
        ps.npm_scripts.extend(obj.keys().cloned());
    }
}

fn load_just_targets(root: &Path, ps: &mut ProjectScripts) {
    let Ok(raw) = std::fs::read_to_string(root.join("justfile")) else {
        return;
    };
    ps.has_justfile = true;
    for line in raw.lines() {
        if !line.starts_with([' ', '\t', '#'])
            && let Some((name, _)) = line.split_once(':')
        {
            let clean = name.split_whitespace().next().unwrap_or("");
            if !clean.is_empty() && !clean.contains('=') {
                ps.just_targets.insert(clean.to_string());
            }
        }
    }
}

fn load_makefile_targets(root: &Path, ps: &mut ProjectScripts) {
    let Ok(raw) = std::fs::read_to_string(root.join("Makefile")) else {
        return;
    };
    ps.has_makefile = true;
    for line in raw.lines() {
        if !line.starts_with(['\t', '#', '.'])
            && let Some((name, _)) = line.split_once(':')
        {
            let clean = name.trim();
            if !clean.is_empty() && !clean.contains(' ') {
                ps.make_targets.insert(clean.to_string());
            }
        }
    }
}

pub(crate) fn check_cli_command_flags(
    (cmd, project_cli): (&str, &ProjectCli),
    (rel, ln): (&str, usize),
    out: &mut Vec<Finding>,
) {
    let mut parts = cmd.split_whitespace();
    let Some(first) = parts.next() else {
        return;
    };
    let bin = first.rsplit('/').next().unwrap_or(first);
    let Some(known_cli_flags) = project_cli.binaries.get(bin).filter(|f| !f.is_empty()) else {
        return;
    };
    for tok in parts.filter(|t| t.starts_with("--") && t.len() > 2) {
        let flag = tok.split('=').next().unwrap_or(tok);
        if !known_cli_flags.contains(flag) {
            out.push(
                Finding::new(
                    "CK_DOC_DEAD_FLAG",
                    Blade::Docs,
                    Severity::Warning,
                    Span::lines(rel, ln, ln).with_symbol(flag),
                )
                .with_advice(
                    format!("documented CLI flag `{flag}` is not defined by `{bin}`"),
                    "Update the documented flag to match the current CLI interface.",
                )
                .with_impact(40.0),
            );
        }
    }
}

pub(crate) fn check_script_ref(
    (txt, scripts): (&str, &ProjectScripts),
    (rel, ln): (&str, usize),
    out: &mut Vec<Finding>,
) {
    let missing = detect_missing_script(txt, scripts);
    if let Some(msg) = missing {
        out.push(
            Finding::new(
                "CK_DOC_STALE_COMMAND",
                Blade::Docs,
                Severity::Warning,
                Span::lines(rel, ln, ln).with_symbol(txt),
            )
            .with_advice(msg, "Update docs or restore the missing script target.")
            .with_impact(35.0),
        );
    }
}

fn detect_missing_script(txt: &str, scripts: &ProjectScripts) -> Option<String> {
    if let Some(target) = txt
        .strip_prefix("npm run ")
        .and_then(|r| r.split_whitespace().next())
        && scripts.has_package_json
        && !scripts.npm_scripts.contains(target)
    {
        return Some(format!(
            "documented `npm run {target}` script missing from package.json"
        ));
    }
    if let Some(target) = txt
        .strip_prefix("just ")
        .and_then(|r| r.split_whitespace().next())
        .filter(|t| !t.starts_with('-'))
        && scripts.has_justfile
        && !scripts.just_targets.contains(target)
    {
        return Some(format!(
            "documented `just {target}` recipe missing from justfile"
        ));
    }
    if let Some(target) = txt
        .strip_prefix("make ")
        .and_then(|r| r.split_whitespace().next())
        .filter(|t| !t.starts_with('-'))
        && scripts.has_makefile
        && !scripts.make_targets.contains(target)
    {
        return Some(format!(
            "documented `make {target}` target missing from Makefile"
        ));
    }
    None
}
