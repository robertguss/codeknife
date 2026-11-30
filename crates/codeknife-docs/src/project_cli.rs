//! Generic target-repo CLI binary & flag discovery for Markdown documentation verification.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use codeknife_core::model::{CodeModel, Language};
use ignore::WalkBuilder;
use regex::Regex;

#[derive(Debug, Default)]
pub(crate) struct ProjectCli {
    pub binaries: BTreeMap<String, BTreeSet<String>>,
}

/// Discovers CLI binaries from manifests and extracts defined `--flag`s from source files.
pub(crate) fn discover_project_cli(
    model: &CodeModel,
    extra_codeknife_flags: &BTreeSet<String>,
) -> ProjectCli {
    let bin_names = discover_binary_names(&model.root);
    let extracted_flags = extract_repo_cli_flags(model);
    let mut binaries: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for name in bin_names {
        let entry = binaries.entry(name).or_default();
        if !extracted_flags.is_empty() {
            entry.extend(extracted_flags.iter().cloned());
            entry.insert("--help".into());
            entry.insert("--version".into());
        }
    }
    if !extra_codeknife_flags.is_empty() {
        binaries
            .entry("codeknife".into())
            .or_default()
            .extend(extra_codeknife_flags.iter().cloned());
    }
    ProjectCli { binaries }
}

fn discover_binary_names(root: &Path) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    for abs in walk_manifest_files(root) {
        let Some(fname) = abs.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        match fname {
            "Cargo.toml" => collect_cargo_bins(&abs, &mut names),
            "package.json" => collect_npm_bins(&abs, &mut names),
            "pyproject.toml" => collect_pyproject_bins(&abs, &mut names),
            "go.mod" => collect_go_cmd_bins(root, &mut names),
            _ => {}
        }
    }
    names
}

fn walk_manifest_files(root: &Path) -> Vec<PathBuf> {
    let walker = WalkBuilder::new(root)
        .hidden(true)
        .git_ignore(true)
        .filter_entry(|e| {
            let n = e.file_name().to_string_lossy();
            !matches!(
                n.as_ref(),
                "target" | "node_modules" | ".git" | "vendor" | ".codeknife" | "fixtures"
            )
        })
        .build();
    let mut out = Vec::new();
    for entry in walker.flatten() {
        if entry.file_type().is_some_and(|ft| ft.is_file()) {
            let fname = entry.file_name().to_string_lossy();
            if matches!(
                fname.as_ref(),
                "Cargo.toml" | "package.json" | "pyproject.toml" | "go.mod"
            ) {
                out.push(entry.into_path());
            }
        }
    }
    out.sort();
    out
}

fn collect_cargo_bins(manifest: &Path, names: &mut BTreeSet<String>) {
    let Ok(raw) = std::fs::read_to_string(manifest) else {
        return;
    };
    let mut section = String::new();
    let mut pkg_name: Option<String> = None;
    for t in non_comment_trimmed_lines(&raw) {
        if let Some(sec) = parse_toml_section(t) {
            section = sec.to_string();
        } else if let Some(val) = parse_toml_kv_str(t, "name") {
            match section.as_str() {
                "package" => pkg_name = Some(val),
                "bin" => {
                    names.insert(val);
                }
                _ => {}
            }
        }
    }
    if let Some(pkg) = pkg_name
        && manifest
            .parent()
            .is_some_and(|d| d.join("src/main.rs").is_file())
    {
        names.insert(pkg);
    }
}

fn non_comment_trimmed_lines(raw: &str) -> impl Iterator<Item = &str> {
    raw.lines()
        .map(str::trim)
        .filter(|t| !t.is_empty() && !t.starts_with('#'))
}

fn parse_toml_section(t: &str) -> Option<&str> {
    (t.starts_with('[') && t.ends_with(']')).then(|| t.trim_matches(['[', ']']))
}

fn parse_toml_kv_str(line: &str, key_expected: &str) -> Option<String> {
    let (k, v) = line.split_once('=')?;
    if k.trim() != key_expected {
        return None;
    }
    let clean = v
        .split('#')
        .next()
        .unwrap_or(v)
        .trim()
        .trim_matches(['"', '\'']);
    (!clean.is_empty()).then(|| clean.to_string())
}

fn collect_npm_bins(manifest: &Path, names: &mut BTreeSet<String>) {
    let Ok(raw) = std::fs::read_to_string(manifest) else {
        return;
    };
    let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) else {
        return;
    };
    match val.get("bin") {
        Some(serde_json::Value::String(_)) => {
            if let Some(pkg) = val.get("name").and_then(|v| v.as_str()) {
                let short = pkg.rsplit('/').next().unwrap_or(pkg);
                if !short.is_empty() {
                    names.insert(short.to_string());
                }
            }
        }
        Some(serde_json::Value::Object(map)) => {
            names.extend(map.keys().filter(|k| !k.is_empty()).cloned());
        }
        _ => {}
    }
}

fn collect_pyproject_bins(manifest: &Path, names: &mut BTreeSet<String>) {
    let Ok(raw) = std::fs::read_to_string(manifest) else {
        return;
    };
    let mut in_scripts = false;
    for t in non_comment_trimmed_lines(&raw) {
        if let Some(sec) = parse_toml_section(t) {
            in_scripts = matches!(sec, "project.scripts" | "tool.poetry.scripts");
        } else if in_scripts && let Some((k, _)) = t.split_once('=') {
            let bin = k.trim().trim_matches(['"', '\'']);
            if !bin.is_empty() {
                names.insert(bin.to_string());
            }
        }
    }
}

fn collect_go_cmd_bins(root: &Path, names: &mut BTreeSet<String>) {
    let Ok(entries) = std::fs::read_dir(root.join("cmd")) else {
        return;
    };
    for entry in entries.flatten() {
        if entry.path().is_dir()
            && let Some(name) = entry.file_name().to_str()
        {
            names.insert(name.to_string());
        }
    }
}

struct CliFlagMatchers {
    long_flag_re: Regex,
    clap_long_re: Regex,
    go_flag_re: Regex,
}

impl CliFlagMatchers {
    fn build() -> Option<Self> {
        Some(Self {
            long_flag_re: Regex::new(r"--([a-zA-Z0-9][a-zA-Z0-9_-]*)").ok()?,
            clap_long_re: Regex::new(r#"long\s*(?:=|\()\s*"([a-zA-Z0-9][a-zA-Z0-9_-]*)""#).ok()?,
            go_flag_re: Regex::new(
                r#"(?:flag\.|Flags\(\)\.)[A-Za-z0-9_]+\(\s*"([a-zA-Z0-9][a-zA-Z0-9_-]*)""#,
            )
            .ok()?,
        })
    }
}

fn extract_repo_cli_flags(model: &CodeModel) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let Some(re) = CliFlagMatchers::build() else {
        return out;
    };
    for file in &model.files {
        if file.is_test_file {
            continue;
        }
        match file.language {
            Language::Rust => extract_rust_clap_flags(&file.source, &re, &mut out),
            Language::Python => extract_line_flags(&file.source, &re.long_flag_re, true, &mut out),
            Language::TypeScript | Language::JavaScript => {
                extract_line_flags(&file.source, &re.long_flag_re, false, &mut out)
            }
            Language::Go => extract_go_flags(&file.source, &re.go_flag_re, &mut out),
        }
    }
    out
}

fn extract_rust_clap_flags(src: &str, re: &CliFlagMatchers, out: &mut BTreeSet<String>) {
    if !src.contains("clap") && !src.contains("#[arg(") && !src.contains("Arg::new") {
        return;
    }
    for cap in re.clap_long_re.captures_iter(src) {
        out.insert(format!("--{}", &cap[1]));
    }
    let mut expect_field = false;
    for t in src.lines().map(str::trim) {
        step_clap_flag_line(t, &mut expect_field, out);
    }
}

fn step_clap_flag_line(t: &str, expect_field: &mut bool, out: &mut BTreeSet<String>) {
    if t.contains("#[arg(") && t.contains("long") && !t.contains("long =") && !t.contains("long(") {
        *expect_field = true;
        return;
    }
    if *expect_field && let Some(flag) = clap_field_to_flag(t) {
        out.insert(flag);
        *expect_field = false;
    } else if !t.starts_with('#') && !t.is_empty() && !t.starts_with("long") {
        *expect_field = false;
    }
}

fn clap_field_to_flag(line: &str) -> Option<String> {
    let rest = line.strip_prefix("pub ")?.trim();
    let ident = rest.split(':').next()?.trim().trim_start_matches("r#");
    (!ident.is_empty() && ident.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'))
        .then(|| format!("--{}", ident.replace('_', "-")))
}

fn extract_line_flags(src: &str, flag_re: &Regex, is_py: bool, out: &mut BTreeSet<String>) {
    for line in src.lines().filter(|l| is_cli_flag_line(l, is_py)) {
        for cap in flag_re.captures_iter(line) {
            out.insert(format!("--{}", &cap[1]));
        }
    }
}

fn is_cli_flag_line(line: &str, is_py: bool) -> bool {
    if is_py {
        line.contains("add_argument")
            || line.contains("click.option")
            || line.contains("typer.Option")
    } else {
        line.contains(".option(") || line.contains(".options(")
    }
}

fn extract_go_flags(src: &str, go_re: &Regex, out: &mut BTreeSet<String>) {
    for cap in go_re.captures_iter(src) {
        out.insert(format!("--{}", &cap[1]));
    }
}
