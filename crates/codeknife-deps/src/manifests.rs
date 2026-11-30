//! Manifest & lockfile parsing for Cargo, npm, Python, and Go.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use codeknife_core::model::Language;
use ignore::WalkBuilder;

pub use crate::lockfiles::DuplicateMajor;
use crate::lockfiles::{parse_cargo_lock, parse_npm_lock};

#[derive(Debug, Clone)]
pub struct DeclaredDep {
    pub name: String,
    pub ecosystem: Language,
    pub manifest_path: String,
    pub line: usize,
    pub is_dev: bool,
}

#[derive(Debug, Clone, Default)]
pub struct ManifestInventory {
    pub declared: Vec<DeclaredDep>,
    pub duplicates: Vec<DuplicateMajor>,
    pub npm_lifecycle_scripts: Vec<(String, String)>,
    pub workspace_crates: BTreeSet<String>,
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
        "Cargo.lock" => parse_cargo_lock(abs, rel_str, &mut inv.duplicates),
        "package.json" => parse_package_json(abs, rel_str, &mut inv.declared),
        "package-lock.json" => parse_npm_lock(
            abs,
            rel_str,
            &mut inv.duplicates,
            &mut inv.npm_lifecycle_scripts,
        ),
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
    let is_dep_sec = matches!(
        section,
        "dependencies" | "workspace.dependencies" | "dev-dependencies" | "build-dependencies"
    );
    let name = key.trim().trim_matches('"');
    if !is_dep_sec || val.contains("path =") || name.is_empty() || name.contains('.') {
        return;
    }
    out.push(DeclaredDep {
        name: name.to_string(),
        ecosystem: Language::Rust,
        manifest_path: rel.to_string(),
        line,
        is_dev: !matches!(section, "dependencies" | "workspace.dependencies"),
    });
}

fn parse_package_json(abs: &Path, rel: &str, out: &mut Vec<DeclaredDep>) {
    let Ok(raw) = std::fs::read_to_string(abs) else {
        return;
    };
    let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) else {
        return;
    };
    for (field, is_dev) in [("dependencies", false), ("devDependencies", true)] {
        if let Some(obj) = val.get(field).and_then(|v| v.as_object()) {
            collect_pkg_json_section(obj, (&raw, rel, is_dev), out);
        }
    }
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

fn parse_pyproject(
    abs: &Path,
    rel: &str,
    out: &mut Vec<DeclaredDep>,
    py_pkgs: &mut BTreeSet<String>,
) {
    let Ok(raw) = std::fs::read_to_string(abs) else {
        return;
    };
    let Ok(val) = toml::from_str::<toml::Value>(&raw) else {
        return;
    };
    let Some(project) = val.get("project") else {
        return;
    };
    if let Some(norm) = project
        .get("name")
        .and_then(|n| n.as_str())
        .map(|s| s.replace('-', "_").to_ascii_lowercase())
        .filter(|s| !s.is_empty())
    {
        py_pkgs.insert(norm);
    }
    if let Some(deps) = project.get("dependencies").and_then(|d| d.as_array()) {
        collect_pyproject_deps(deps, rel, out);
    }
}

fn collect_pyproject_deps(deps: &[toml::Value], rel: &str, out: &mut Vec<DeclaredDep>) {
    for name in deps
        .iter()
        .filter_map(|d| d.as_str())
        .map(extract_py_req_name)
    {
        if !name.is_empty() {
            out.push(DeclaredDep {
                name,
                ecosystem: Language::Python,
                manifest_path: rel.to_string(),
                line: 1,
                is_dev: false,
            });
        }
    }
}

fn parse_requirements_txt(abs: &Path, rel: &str, out: &mut Vec<DeclaredDep>) {
    let Ok(raw) = std::fs::read_to_string(abs) else {
        return;
    };
    for (idx, line) in raw.lines().enumerate() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') || t.starts_with('-') {
            continue;
        }
        let name = extract_py_req_name(t);
        if !name.is_empty() {
            out.push(DeclaredDep {
                name,
                ecosystem: Language::Python,
                manifest_path: rel.to_string(),
                line: idx + 1,
                is_dev: false,
            });
        }
    }
}

fn extract_py_req_name(spec: &str) -> String {
    spec.split(['=', '<', '>', '!', ';', '[', ' '])
        .next()
        .unwrap_or("")
        .trim()
        .to_string()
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
