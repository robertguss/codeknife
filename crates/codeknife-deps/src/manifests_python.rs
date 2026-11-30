//! Python manifest parsing (`pyproject.toml` and `requirements.txt`).

use std::collections::BTreeSet;
use std::path::Path;

use codeknife_core::model::Language;

use crate::manifest_types::DeclaredDep;

pub(crate) fn parse_pyproject(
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
    if let Some(project) = val.get("project") {
        record_python_package(project, py_pkgs);
        collect_project_deps(project, rel, out);
    }
    collect_dependency_groups(&val, rel, out);
    collect_poetry_sections(&val, rel, out);
}

fn record_python_package(project: &toml::Value, py_pkgs: &mut BTreeSet<String>) {
    if let Some(norm) = project
        .get("name")
        .and_then(|n| n.as_str())
        .map(|s| s.replace('-', "_").to_ascii_lowercase())
        .filter(|s| !s.is_empty())
    {
        py_pkgs.insert(norm);
    }
}

fn collect_project_deps(project: &toml::Value, rel: &str, out: &mut Vec<DeclaredDep>) {
    if let Some(deps) = project.get("dependencies").and_then(|d| d.as_array()) {
        collect_pyproject_deps(deps, rel, false, out);
    }
    if let Some(optional) = project
        .get("optional-dependencies")
        .and_then(|d| d.as_table())
    {
        for deps in optional.values().filter_map(|v| v.as_array()) {
            collect_pyproject_deps(deps, rel, true, out);
        }
    }
}

fn collect_dependency_groups(val: &toml::Value, rel: &str, out: &mut Vec<DeclaredDep>) {
    let Some(groups) = val.get("dependency-groups").and_then(|g| g.as_table()) else {
        return;
    };
    for deps in groups.values().filter_map(|v| v.as_array()) {
        collect_pyproject_deps(deps, rel, true, out);
    }
}

fn collect_poetry_sections(val: &toml::Value, rel: &str, out: &mut Vec<DeclaredDep>) {
    let Some(poetry) = val
        .get("tool")
        .and_then(|t| t.get("poetry"))
        .and_then(|p| p.as_table())
    else {
        return;
    };
    if let Some(deps) = poetry.get("dependencies").and_then(|d| d.as_table()) {
        collect_poetry_deps(deps, rel, false, out);
    }
    if let Some(deps) = poetry.get("dev-dependencies").and_then(|d| d.as_table()) {
        collect_poetry_deps(deps, rel, true, out);
    }
    if let Some(groups) = poetry.get("group").and_then(|g| g.as_table()) {
        for group in groups.values().filter_map(|g| g.as_table()) {
            if let Some(deps) = group.get("dependencies").and_then(|d| d.as_table()) {
                collect_poetry_deps(deps, rel, true, out);
            }
        }
    }
}

fn collect_poetry_deps(
    deps: &toml::map::Map<String, toml::Value>,
    rel: &str,
    is_dev: bool,
    out: &mut Vec<DeclaredDep>,
) {
    for name in deps.keys().filter(|n| n.as_str() != "python") {
        out.push(DeclaredDep {
            name: name.clone(),
            ecosystem: Language::Python,
            manifest_path: rel.to_string(),
            line: 1,
            is_dev,
        });
    }
}

fn collect_pyproject_deps(
    deps: &[toml::Value],
    rel: &str,
    is_dev: bool,
    out: &mut Vec<DeclaredDep>,
) {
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
                is_dev,
            });
        }
    }
}

pub(crate) fn parse_requirements_txt(abs: &Path, rel: &str, out: &mut Vec<DeclaredDep>) {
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
