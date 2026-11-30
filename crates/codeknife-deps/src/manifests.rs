//! Manifest & lockfile parsing for Cargo, npm, Python, and Go.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use codeknife_core::model::Language;
use ignore::WalkBuilder;

pub use crate::lockfiles::DuplicateMajor;
use crate::lockfiles::{parse_cargo_lock, parse_npm_lock};
use crate::lockfiles_extra::{parse_bun_lock, parse_pnpm_lock, parse_yarn_lock};
use crate::manifests_python::{parse_pyproject, parse_requirements_txt};

pub use crate::manifest_types::DeclaredDep;
#[derive(Debug, Clone, Default)]
pub struct ManifestInventory {
    pub declared: Vec<DeclaredDep>,
    pub duplicates: Vec<DuplicateMajor>,
    pub npm_lifecycle_scripts: Vec<(String, String)>,
    pub workspace_crates: BTreeSet<String>,
    pub js_workspace_pkgs: BTreeSet<String>,
    pub go_modules: Vec<String>,
    pub python_packages: BTreeSet<String>,
}

/// Scans all manifests and lockfiles inside `root`.
#[must_use]
pub fn collect_manifests(root: &Path) -> ManifestInventory {
    let mut inv = ManifestInventory::default();
    for abs in sorted_repo_files(root) {
        let Ok(rel) = abs.strip_prefix(root) else {
            continue;
        };
        let rel_str = rel.to_string_lossy().replace('\\', "/");
        dispatch_manifest(&abs, &rel_str, &mut inv);
    }
    inv
}

fn sorted_repo_files(root: &Path) -> Vec<PathBuf> {
    let walker = WalkBuilder::new(root)
        .hidden(true)
        .git_ignore(true)
        .filter_entry(|e| {
            let n = e.file_name().to_string_lossy();
            !matches!(
                n.as_ref(),
                "target"
                    | "node_modules"
                    | ".git"
                    | "vendor"
                    | "dist"
                    | "build"
                    | ".venv"
                    | ".codeknife"
            )
        })
        .build();
    let mut paths: Vec<PathBuf> = walker
        .flatten()
        .filter(|e| e.file_type().is_some_and(|ft| ft.is_file()))
        .map(ignore::DirEntry::into_path)
        .collect();
    paths.sort();
    paths
}

fn dispatch_manifest(abs: &Path, rel_str: &str, inv: &mut ManifestInventory) {
    let fname = abs.file_name().and_then(|s| s.to_str()).unwrap_or("");
    match fname {
        "Cargo.toml" => {
            parse_cargo_toml(abs, rel_str, &mut inv.declared, &mut inv.workspace_crates)
        }
        "Cargo.lock" | "uv.lock" | "poetry.lock" => {
            parse_cargo_lock(abs, rel_str, &mut inv.duplicates)
        }
        "package.json" => {
            parse_package_json(abs, rel_str, &mut inv.declared, &mut inv.js_workspace_pkgs)
        }
        "package-lock.json" => parse_npm_lock(
            abs,
            rel_str,
            &mut inv.duplicates,
            &mut inv.npm_lifecycle_scripts,
        ),
        "pnpm-lock.yaml" => parse_pnpm_lock(abs, rel_str, &mut inv.duplicates),
        "yarn.lock" => parse_yarn_lock(abs, rel_str, &mut inv.duplicates),
        "bun.lock" => parse_bun_lock(abs, rel_str, &mut inv.duplicates),
        "pyproject.toml" => {
            parse_pyproject(abs, rel_str, &mut inv.declared, &mut inv.python_packages)
        }
        "requirements.txt" => parse_requirements_txt(abs, rel_str, &mut inv.declared),
        "go.mod" => parse_go_mod(abs, rel_str, &mut inv.declared, &mut inv.go_modules),
        _ => {}
    }
}

fn parse_cargo_toml(
    abs: &Path,
    rel: &str,
    out: &mut Vec<DeclaredDep>,
    workspace_crates: &mut BTreeSet<String>,
) {
    let Ok(raw) = std::fs::read_to_string(abs) else {
        return;
    };
    let mut section = String::new();
    for (idx, line) in raw.lines().enumerate() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        if t.starts_with('[') && t.ends_with(']') {
            section = t.trim_matches(['[', ']']).to_string();
            record_cargo_table_dep(
                CargoTableCtx {
                    raw: &raw,
                    rel,
                    section: &section,
                },
                idx + 1,
                out,
            );
            continue;
        }
        parse_cargo_kv((idx + 1, t, rel, &section), out, workspace_crates);
    }
}

fn parse_cargo_kv(
    (line, t, rel, section): (usize, &str, &str, &str),
    out: &mut Vec<DeclaredDep>,
    workspace_crates: &mut BTreeSet<String>,
) {
    let Some((key, val)) = t.split_once('=') else {
        return;
    };
    if section == "package" && key.trim() == "name" {
        let pkg = val
            .trim()
            .trim_matches('"')
            .replace('-', "_")
            .to_ascii_lowercase();
        if !pkg.is_empty() {
            workspace_crates.insert(pkg);
        }
        return;
    }
    let is_dep_sec = cargo_dep_section(section).is_some();
    let name = key.trim().trim_matches('"');
    if !is_dep_sec || val.contains("path =") || name.is_empty() || name.contains('.') {
        return;
    }
    out.push(DeclaredDep {
        name: name.to_string(),
        ecosystem: Language::Rust,
        manifest_path: rel.to_string(),
        line,
        is_dev: cargo_dep_section(section).unwrap_or(true),
    });
}

fn cargo_dep_section(section: &str) -> Option<bool> {
    match section {
        "dependencies" | "workspace.dependencies" => return Some(false),
        "dev-dependencies" | "build-dependencies" => return Some(true),
        _ => {}
    }
    let target_dep = section.starts_with("target.")
        && (section.ends_with(".dependencies")
            || section.ends_with(".dev-dependencies")
            || section.ends_with(".build-dependencies"));
    target_dep.then_some(true)
}

fn cargo_table_dep_header(section: &str) -> Option<(String, bool)> {
    for (prefix, is_dev) in [
        ("workspace.dependencies.", false),
        ("dependencies.", false),
        ("dev-dependencies.", true),
        ("build-dependencies.", true),
    ] {
        if let Some(name) = section.strip_prefix(prefix) {
            return clean_cargo_table_name(name).map(|n| (n, is_dev));
        }
    }
    if !section.starts_with("target.") {
        return None;
    }
    for marker in [
        ".dependencies.",
        ".dev-dependencies.",
        ".build-dependencies.",
    ] {
        if let Some(pos) = section.find(marker) {
            let name = &section[pos + marker.len()..];
            return clean_cargo_table_name(name).map(|n| (n, true));
        }
    }
    None
}

fn clean_cargo_table_name(raw: &str) -> Option<String> {
    let name = raw.trim().trim_matches('"').trim_matches('\'');
    (!name.is_empty() && !name.contains(['[', ']'])).then(|| name.to_string())
}

struct CargoTableCtx<'a> {
    raw: &'a str,
    rel: &'a str,
    section: &'a str,
}

fn record_cargo_table_dep(ctx: CargoTableCtx<'_>, header_line: usize, out: &mut Vec<DeclaredDep>) {
    let Some((name, is_dev)) = cargo_table_dep_header(ctx.section) else {
        return;
    };
    let body = cargo_table_body(ctx.raw, header_line);
    if body.lines().any(|l| l.trim_start().starts_with("path =")) {
        return;
    }
    let package = body.lines().find_map(|l| {
        l.trim_start()
            .strip_prefix("package")
            .and_then(|r| r.trim_start().strip_prefix('='))
            .map(|v| v.trim().trim_matches('"').to_string())
    });
    out.push(DeclaredDep {
        name: package.unwrap_or(name),
        ecosystem: Language::Rust,
        manifest_path: ctx.rel.to_string(),
        line: header_line,
        is_dev,
    });
}

fn cargo_table_body(raw: &str, header_line: usize) -> String {
    raw.lines()
        .skip(header_line)
        .take_while(|l| !(l.trim().starts_with('[') && l.trim().ends_with(']')))
        .collect::<Vec<_>>()
        .join("\n")
}

fn parse_package_json(
    abs: &Path,
    rel: &str,
    out: &mut Vec<DeclaredDep>,
    js_pkgs: &mut BTreeSet<String>,
) {
    let Ok(raw) = std::fs::read_to_string(abs) else {
        return;
    };
    let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) else {
        return;
    };
    if let Some(pkg_name) = val.get("name").and_then(|v| v.as_str()) {
        let norm = normalize_js_pkg(pkg_name);
        if !norm.is_empty() {
            js_pkgs.insert(norm);
        }
    }
    for (field, is_dev) in [
        ("dependencies", false),
        ("devDependencies", true),
        ("peerDependencies", true),
        ("optionalDependencies", true),
    ] {
        if let Some(obj) = val.get(field).and_then(|v| v.as_object()) {
            collect_pkg_json_section(obj, (&raw, rel, is_dev), out);
        }
    }
}

/// Normalizes an npm/JS package name (preserving `@scope/name` while stripping subpaths).
pub(crate) fn normalize_js_pkg(raw: &str) -> String {
    if raw.starts_with('@') {
        let mut parts = raw.splitn(3, '/');
        if let (Some(scope), Some(name)) = (parts.next(), parts.next()) {
            return format!("{scope}/{name}")
                .replace('-', "_")
                .to_ascii_lowercase();
        }
        return raw.replace('-', "_").to_ascii_lowercase();
    }
    raw.split('/')
        .next()
        .unwrap_or(raw)
        .replace('-', "_")
        .to_ascii_lowercase()
}

fn collect_pkg_json_section(
    obj: &serde_json::Map<String, serde_json::Value>,
    (raw, rel, is_dev): (&str, &str, bool),
    out: &mut Vec<DeclaredDep>,
) {
    for name in obj.keys() {
        if name.starts_with("@types/") {
            continue;
        }
        let line = raw
            .lines()
            .position(|l| l.contains(&format!("\"{name}\"")))
            .map_or(1, |i| i + 1);
        out.push(DeclaredDep {
            name: name.clone(),
            ecosystem: Language::TypeScript,
            manifest_path: rel.to_string(),
            line,
            is_dev,
        });
    }
}

fn parse_go_mod(abs: &Path, rel: &str, out: &mut Vec<DeclaredDep>, go_modules: &mut Vec<String>) {
    let Ok(raw) = std::fs::read_to_string(abs) else {
        return;
    };
    let mut in_require = false;
    for (idx, line) in raw.lines().enumerate() {
        let t = line.trim();
        if let Some(mod_name) = t
            .strip_prefix("module ")
            .and_then(|r| r.split_whitespace().next())
        {
            go_modules.push(mod_name.to_ascii_lowercase());
            continue;
        }
        in_require = next_go_require_state(t, in_require);
        if let Some(mod_path) = extract_go_require_mod(t, in_require) {
            out.push(DeclaredDep {
                name: mod_path.to_string(),
                ecosystem: Language::Go,
                manifest_path: rel.to_string(),
                line: idx + 1,
                is_dev: false,
            });
        }
    }
}

fn next_go_require_state(line: &str, prev: bool) -> bool {
    if line.starts_with("require (") {
        true
    } else if prev && line == ")" {
        false
    } else {
        prev
    }
}

fn extract_go_require_mod(line: &str, in_require: bool) -> Option<&str> {
    let candidate = if let Some(rest) = line.strip_prefix("require ") {
        if rest.contains('(') {
            return None;
        }
        rest
    } else if in_require && !line.starts_with("require (") {
        line
    } else {
        return None;
    };
    if candidate.contains("// indirect") {
        return None;
    }
    candidate
        .split_whitespace()
        .next()
        .filter(|m| m.contains('.'))
}
