//! Lockfile parsing (`Cargo.lock`, `package-lock.json`) for major duplicate & script detection.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

#[derive(Debug, Clone)]
pub struct DuplicateMajor {
    pub name: String,
    pub versions: Vec<String>,
    pub lockfile: String,
}

struct NpmLockAcc<'a> {
    rel: &'a str,
    versions: &'a mut BTreeMap<String, BTreeSet<String>>,
    scripts: &'a mut Vec<(String, String)>,
}

pub(crate) fn parse_cargo_lock(abs: &Path, rel: &str, dups: &mut Vec<DuplicateMajor>) {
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
    push_duplicate_majors(versions_by_pkg, rel, dups);
}

pub(crate) fn parse_npm_lock(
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
    let mut acc = NpmLockAcc {
        rel,
        versions: &mut versions_by_pkg,
        scripts,
    };
    if let Some(pkgs) = val.get("packages").and_then(|v| v.as_object()) {
        for (path_key, meta) in pkgs {
            collect_npm_pkg_entry(path_key, meta, &mut acc);
        }
    }
    push_duplicate_majors(versions_by_pkg, rel, dups);
}

fn collect_npm_pkg_entry(path_key: &str, meta: &serde_json::Value, acc: &mut NpmLockAcc<'_>) {
    if path_key.is_empty() {
        return;
    }
    let pkg_name = path_key.rsplit("node_modules/").next().unwrap_or(path_key);
    if let Some(ver) = meta.get("version").and_then(|v| v.as_str()) {
        let major = ver.split('.').next().unwrap_or(ver).to_string();
        acc.versions
            .entry(pkg_name.to_string())
            .or_default()
            .insert(major);
    }
    if meta.get("hasInstallScript").and_then(|v| v.as_bool()) == Some(true) {
        acc.scripts
            .push((pkg_name.to_string(), acc.rel.to_string()));
    }
}

pub(crate) fn push_duplicate_majors(
    versions_by_pkg: BTreeMap<String, BTreeSet<String>>,
    rel: &str,
    dups: &mut Vec<DuplicateMajor>,
) {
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
