//! Manifest & lockfile parsing for Cargo, npm, Python, and Go.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use codeknife_core::model::Language;
use ignore::WalkBuilder;

#[derive(Debug, Clone)]
pub struct DeclaredDep {
    pub name: String,
    pub ecosystem: Language,
    pub manifest_path: String,
    pub line: usize,
    pub is_dev: bool,
}

#[derive(Debug, Clone)]
pub struct DuplicateMajor {
    pub name: String,
    pub versions: Vec<String>,
    pub lockfile: String,
}

#[derive(Debug, Clone, Default)]
pub struct ManifestInventory {
    pub declared: Vec<DeclaredDep>,
    pub duplicates: Vec<DuplicateMajor>,
    pub npm_lifecycle_scripts: Vec<(String, String)>,
}

/// Scans all manifests and lockfiles inside `root`.
#[must_use]
pub fn collect_manifests(root: &Path) -> ManifestInventory {
    let mut inv = ManifestInventory::default();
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

    let mut paths = Vec::new();
    for entry in walker.flatten() {
        if entry.file_type().is_some_and(|ft| ft.is_file()) {
            paths.push(entry.into_path());
        }
    }
    paths.sort();

    for abs in paths {
        let Ok(rel) = abs.strip_prefix(root) else {
            continue;
        };
        let rel_str = rel.to_string_lossy().replace('\\', "/");
        let fname = abs.file_name().and_then(|s| s.to_str()).unwrap_or("");
        match fname {
            "Cargo.toml" => parse_cargo_toml(&abs, &rel_str, &mut inv.declared),
            "Cargo.lock" => parse_cargo_lock(&abs, &rel_str, &mut inv.duplicates),
            "package.json" => parse_package_json(&abs, &rel_str, &mut inv.declared),
            "package-lock.json" => parse_npm_lock(
                &abs,
                &rel_str,
                &mut inv.duplicates,
                &mut inv.npm_lifecycle_scripts,
            ),
            "pyproject.toml" => parse_pyproject(&abs, &rel_str, &mut inv.declared),
            "requirements.txt" => parse_requirements_txt(&abs, &rel_str, &mut inv.declared),
            "go.mod" => parse_go_mod(&abs, &rel_str, &mut inv.declared),
            _ => {}
        }
    }

    inv
}

fn parse_cargo_toml(abs: &Path, rel: &str, out: &mut Vec<DeclaredDep>) {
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
        let is_dep_sec = section == "dependencies"
            || section == "workspace.dependencies"
            || section == "dev-dependencies"
            || section == "build-dependencies";
        if !is_dep_sec {
            continue;
        }
        if let Some((key, val)) = t.split_once('=') {
            let name = key.trim().trim_matches('"');
            if val.contains("path =") || name.is_empty() || name.contains('.') {
                continue;
            }
            out.push(DeclaredDep {
                name: name.to_string(),
                ecosystem: Language::Rust,
                manifest_path: rel.to_string(),
                line: idx + 1,
                is_dev: section != "dependencies" && section != "workspace.dependencies",
            });
        }
    }
}

fn parse_cargo_lock(abs: &Path, rel: &str, dups: &mut Vec<DuplicateMajor>) {
    let Ok(raw) = std::fs::read_to_string(abs) else {
        return;
    };
    let mut versions_by_pkg: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut cur_name: Option<String> = None;
    for line in raw.lines() {
        let t = line.trim();
        if t == "[[package]]" {
            cur_name = None;
        } else if let Some(rest) = t.strip_prefix("name = ") {
            cur_name = Some(rest.trim_matches('"').to_string());
        } else if let Some(rest) = t.strip_prefix("version = ")
            && let Some(ref name) = cur_name
        {
            let ver = rest.trim_matches('"');
            let major = ver.split('.').next().unwrap_or(ver).to_string();
            versions_by_pkg
                .entry(name.clone())
                .or_default()
                .insert(major);
        }
    }
    for (name, majors) in versions_by_pkg {
        if majors.len() > 1 {
            dups.push(DuplicateMajor {
                name,
                versions: majors.into_iter().collect(),
                lockfile: rel.to_string(),
            });
        }
    }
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
            for name in obj.keys() {
                if name.starts_with("@types/") {
                    continue;
                }
                let line = raw
                    .lines()
                    .position(|l| l.contains(&format!("\"{name}\"")))
                    .map(|i| i + 1)
                    .unwrap_or(1);
                out.push(DeclaredDep {
                    name: name.clone(),
                    ecosystem: Language::TypeScript,
                    manifest_path: rel.to_string(),
                    line,
                    is_dev,
                });
            }
        }
    }
}

fn parse_npm_lock(
    abs: &Path,
    rel: &str,
    dups: &mut Vec<DuplicateMajor>,
    scripts: &mut Vec<(String, String)>,
) {
    let Ok(raw) = std::fs::read_to_string(abs) else {
        return;
    };
    let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) else {
        return;
    };
    let mut versions_by_pkg: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    if let Some(pkgs) = val.get("packages").and_then(|v| v.as_object()) {
        for (path_key, meta) in pkgs {
            if path_key.is_empty() {
                continue;
            }
            let pkg_name = path_key.rsplit("node_modules/").next().unwrap_or(path_key);
            if let Some(ver) = meta.get("version").and_then(|v| v.as_str()) {
                let major = ver.split('.').next().unwrap_or(ver).to_string();
                versions_by_pkg
                    .entry(pkg_name.to_string())
                    .or_default()
                    .insert(major);
            }
            if meta.get("hasInstallScript").and_then(|v| v.as_bool()) == Some(true) {
                scripts.push((pkg_name.to_string(), rel.to_string()));
            }
        }
    }
    for (name, majors) in versions_by_pkg {
        if majors.len() > 1 {
            dups.push(DuplicateMajor {
                name,
                versions: majors.into_iter().collect(),
                lockfile: rel.to_string(),
            });
        }
    }
}

fn parse_pyproject(abs: &Path, rel: &str, out: &mut Vec<DeclaredDep>) {
    let Ok(raw) = std::fs::read_to_string(abs) else {
        return;
    };
    let Ok(val) = toml::from_str::<toml::Value>(&raw) else {
        return;
    };
    if let Some(deps) = val
        .get("project")
        .and_then(|p| p.get("dependencies"))
        .and_then(|d| d.as_array())
    {
        for d in deps {
            if let Some(s) = d.as_str() {
                let name = extract_py_req_name(s);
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

fn parse_go_mod(abs: &Path, rel: &str, out: &mut Vec<DeclaredDep>) {
    let Ok(raw) = std::fs::read_to_string(abs) else {
        return;
    };
    let mut in_require = false;
    for (idx, line) in raw.lines().enumerate() {
        let t = line.trim();
        if t.starts_with("require (") {
            in_require = true;
            continue;
        }
        if in_require && t == ")" {
            in_require = false;
            continue;
        }
        let candidate = if let Some(rest) = t.strip_prefix("require ") {
            if rest.contains('(') {
                continue;
            }
            rest
        } else if in_require {
            t
        } else {
            continue;
        };
        if candidate.contains("// indirect") {
            continue;
        }
        if let Some(mod_path) = candidate.split_whitespace().next()
            && mod_path.contains('.')
        {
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
