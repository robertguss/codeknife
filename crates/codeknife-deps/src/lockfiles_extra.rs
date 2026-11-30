//! Additional lockfile parsers (`pnpm-lock.yaml`, `yarn.lock`, `bun.lock`) for duplicate majors.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use crate::lockfiles::{DuplicateMajor, push_duplicate_majors};

pub(crate) fn parse_pnpm_lock(abs: &Path, rel: &str, dups: &mut Vec<DuplicateMajor>) {
    let Ok(raw) = std::fs::read_to_string(abs) else {
        return;
    };
    let mut versions_by_pkg: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut in_packages = false;
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if !line.starts_with(' ') {
            in_packages = trimmed == "packages:";
            continue;
        }
        if in_packages
            && line.starts_with("  ")
            && !line.starts_with("   ")
            && let Some((name, major)) = parse_pnpm_pkg_key(trimmed)
        {
            versions_by_pkg.entry(name).or_default().insert(major);
        }
    }
    push_duplicate_majors(versions_by_pkg, rel, dups);
}

fn parse_pnpm_pkg_key(line: &str) -> Option<(String, String)> {
    let key = line.trim_end_matches(':').trim_matches(['\'', '"']);
    let no_slash = key.strip_prefix('/').unwrap_or(key);
    let core = no_slash.split('(').next().unwrap_or(no_slash);
    let (raw_name, ver) = core.rsplit_once('@')?;
    if raw_name.is_empty()
        || ver.is_empty()
        || !ver.chars().next().is_some_and(|c| c.is_ascii_digit())
    {
        return None;
    }
    let major = ver.split('.').next().unwrap_or(ver).to_string();
    Some((raw_name.to_string(), major))
}

pub(crate) fn parse_yarn_lock(abs: &Path, rel: &str, dups: &mut Vec<DuplicateMajor>) {
    let Ok(raw) = std::fs::read_to_string(abs) else {
        return;
    };
    let mut versions_by_pkg: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut cur_names: Vec<String> = Vec::new();
    for line in raw.lines() {
        record_yarn_line(line, &mut cur_names, &mut versions_by_pkg);
    }
    push_duplicate_majors(versions_by_pkg, rel, dups);
}

fn record_yarn_line(
    line: &str,
    cur_names: &mut Vec<String>,
    versions_by_pkg: &mut BTreeMap<String, BTreeSet<String>>,
) {
    let t = line.trim();
    if t.is_empty() || t.starts_with('#') {
        return;
    }
    if !line.starts_with(' ') && t.ends_with(':') {
        *cur_names = parse_yarn_header_names(t);
        return;
    }
    if !cur_names.is_empty()
        && let Some(major) = parse_yarn_version_line(t)
    {
        for name in cur_names.drain(..) {
            versions_by_pkg
                .entry(name)
                .or_default()
                .insert(major.clone());
        }
    }
}

fn parse_yarn_header_names(header: &str) -> Vec<String> {
    let body = header.trim_end_matches(':').trim();
    if body == "__metadata" {
        return Vec::new();
    }
    let mut names = BTreeSet::new();
    for part in body.split(',') {
        let clean = part.trim().trim_matches(['"', '\'']);
        if let Some((name, _)) = clean.rsplit_once('@')
            && !name.is_empty()
        {
            names.insert(name.to_string());
        }
    }
    names.into_iter().collect()
}

fn parse_yarn_version_line(t: &str) -> Option<String> {
    let ver = t
        .strip_prefix("version ")
        .or_else(|| t.strip_prefix("version: "))?
        .trim()
        .trim_matches(['"', '\'']);
    (!ver.is_empty()).then(|| ver.split('.').next().unwrap_or(ver).to_string())
}

pub(crate) fn parse_bun_lock(abs: &Path, rel: &str, dups: &mut Vec<DuplicateMajor>) {
    let Ok(raw) = std::fs::read_to_string(abs) else {
        return;
    };
    let cleaned = strip_trailing_json_commas(&raw);
    let Ok(val) = serde_json::from_str::<serde_json::Value>(&cleaned) else {
        return;
    };
    let mut versions_by_pkg: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    if let Some(pkgs) = val.get("packages").and_then(|v| v.as_object()) {
        record_bun_packages(pkgs, &mut versions_by_pkg);
    }
    push_duplicate_majors(versions_by_pkg, rel, dups);
}

fn record_bun_packages(
    pkgs: &serde_json::Map<String, serde_json::Value>,
    versions_by_pkg: &mut BTreeMap<String, BTreeSet<String>>,
) {
    for (key, meta) in pkgs {
        let Some(spec) = meta
            .as_array()
            .and_then(|a| a.first())
            .and_then(|v| v.as_str())
        else {
            continue;
        };
        let Some((name, ver)) = spec.rsplit_once('@') else {
            continue;
        };
        let pkg_name = if name.is_empty() { key.as_str() } else { name };
        let major = ver.split('.').next().unwrap_or(ver).to_string();
        versions_by_pkg
            .entry(pkg_name.to_string())
            .or_default()
            .insert(major);
    }
}

fn strip_trailing_json_commas(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut in_str = false;
    let mut i = 0usize;
    while i < raw.len() {
        let ch = raw[i..].chars().next().unwrap_or(' ');
        if in_str {
            out.push(ch);
            if ch == '\\'
                && let Some(nxt) = raw[i + 1..].chars().next()
            {
                out.push(nxt);
                i += 1 + nxt.len_utf8();
                continue;
            }
            in_str = ch != '"';
        } else if ch == '"' {
            in_str = true;
            out.push('"');
        } else if !(ch == ',' && raw[i + 1..].trim_start().starts_with(['}', ']'])) {
            out.push(ch);
        }
        i += ch.len_utf8();
    }
    out
}
