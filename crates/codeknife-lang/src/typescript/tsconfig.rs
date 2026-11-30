//! JSONC-aware `tsconfig.json` parser and `baseUrl` / `paths` alias resolver.

use std::path::Path;

use crate::types::PackageRoot;

const TS_EXTENSIONS: &[&str] = &[".mts", ".cts", ".tsx", ".ts", ".jsx", ".js", ".mjs", ".cjs"];

pub(crate) fn load_tsconfig(
    root: &Path,
    pkg_dir: &Path,
) -> (Option<String>, Vec<(String, Vec<String>)>) {
    let local = pkg_dir.join("tsconfig.json");
    let candidate = if local.is_file() {
        local
    } else {
        root.join("tsconfig.json")
    };
    let Ok(raw) = std::fs::read_to_string(&candidate) else {
        return (None, Vec::new());
    };
    let cleaned = strip_jsonc(&raw);
    let Ok(val) = serde_json::from_str::<serde_json::Value>(&cleaned) else {
        return (None, Vec::new());
    };
    let Some(opts) = val.get("compilerOptions") else {
        return (None, Vec::new());
    };
    let cfg_dir_rel = candidate
        .parent()
        .and_then(|d| d.strip_prefix(root).ok())
        .map(|p| p.to_string_lossy().replace('\\', "/"))
        .unwrap_or_default();
    let explicit_base = opts.get("baseUrl").and_then(|v| v.as_str());
    let base_rel = explicit_base.map(|b| join_rel_path(&cfg_dir_rel, b));
    let paths = parse_ts_paths(opts.get("paths"), &cfg_dir_rel, base_rel.as_deref());
    (base_rel, paths)
}

fn parse_ts_paths(
    val: Option<&serde_json::Value>,
    cfg_dir_rel: &str,
    base_rel: Option<&str>,
) -> Vec<(String, Vec<String>)> {
    let Some(obj) = val.and_then(|v| v.as_object()) else {
        return Vec::new();
    };
    let anchor = base_rel.unwrap_or(cfg_dir_rel);
    obj.iter()
        .filter_map(|(alias, targets)| {
            let arr = targets.as_array()?;
            let mapped: Vec<String> = arr
                .iter()
                .filter_map(|t| t.as_str())
                .map(|t| join_rel_path(anchor, t))
                .collect();
            (!mapped.is_empty()).then(|| (alias.clone(), mapped))
        })
        .collect()
}

pub(crate) fn resolve_ts_alias(
    root: &Path,
    pkg: Option<&PackageRoot>,
    spec: &str,
) -> Option<String> {
    if spec.starts_with('.') || spec.is_empty() {
        return None;
    }
    let pkg = pkg?;
    if let Some(mapped) = match_ts_paths(root, &pkg.ts_paths, spec) {
        return Some(mapped);
    }
    let base = pkg.ts_base_url.as_deref()?;
    let candidate = join_rel_path(base, spec);
    ts_module_exists_on_disk(root, &candidate).then_some(candidate)
}

fn match_ts_paths(root: &Path, paths: &[(String, Vec<String>)], spec: &str) -> Option<String> {
    for (pattern, targets) in paths {
        let Some(stem) = match_path_pattern(pattern, spec) else {
            continue;
        };
        let candidates: Vec<String> = targets.iter().map(|t| substitute_star(t, stem)).collect();
        if let Some(hit) = candidates
            .iter()
            .find(|c| ts_module_exists_on_disk(root, c))
        {
            return Some(hit.clone());
        }
        if let Some(first) = candidates.into_iter().next() {
            return Some(first);
        }
    }
    None
}

fn match_path_pattern<'a>(pattern: &str, spec: &'a str) -> Option<&'a str> {
    if let Some((pfx, sfx)) = pattern.split_once('*') {
        let after_pfx = spec.strip_prefix(pfx)?;
        return after_pfx.strip_suffix(sfx);
    }
    (pattern == spec).then_some("")
}

fn substitute_star(target: &str, stem: &str) -> String {
    if target.contains('*') {
        target.replacen('*', stem, 1)
    } else {
        target.to_string()
    }
}

fn ts_module_exists_on_disk(root: &Path, rel_no_leading: &str) -> bool {
    let base = rel_no_leading.trim_start_matches('/');
    let stripped = strip_ts_ext_any(base);
    if root.join(base).is_file() {
        return true;
    }
    TS_EXTENSIONS.iter().any(|ext| {
        root.join(format!("{stripped}{ext}")).is_file()
            || root.join(format!("{stripped}/index{ext}")).is_file()
    })
}

fn strip_ts_ext_any(path: &str) -> &str {
    for ext in TS_EXTENSIONS {
        if let Some(s) = path.strip_suffix(ext) {
            return s;
        }
    }
    path
}

fn join_rel_path(base: &str, rel: &str) -> String {
    let mut parts: Vec<&str> = base.split('/').filter(|s| !s.is_empty()).collect();
    for seg in rel.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            s => parts.push(s),
        }
    }
    parts.join("/")
}

/// Strips `//` comments, `/* ... */` comments, and trailing commas without altering string literals.
pub(crate) fn strip_jsonc(raw: &str) -> String {
    let no_comments = strip_jsonc_comments(raw);
    strip_trailing_commas(&no_comments)
}

fn strip_jsonc_comments(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = String::with_capacity(raw.len());
    let mut i = 0usize;
    let mut in_str = false;
    while i < bytes.len() {
        if in_str {
            i = copy_json_str_char(raw, i, &mut out, &mut in_str);
            continue;
        }
        if bytes[i] == b'"' {
            in_str = true;
            out.push('"');
            i += 1;
        } else if bytes.get(i..i + 2) == Some(b"//") {
            i = skip_to_newline(bytes, i + 2);
        } else if bytes.get(i..i + 2) == Some(b"/*") {
            i = skip_block_comment(bytes, i + 2);
        } else {
            let ch = raw[i..].chars().next().unwrap_or(' ');
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

fn copy_json_str_char(raw: &str, i: usize, out: &mut String, in_str: &mut bool) -> usize {
    let ch = raw[i..].chars().next().unwrap_or('"');
    out.push(ch);
    if ch == '\\'
        && let Some(next_ch) = raw[i + 1..].chars().next()
    {
        out.push(next_ch);
        return i + 1 + next_ch.len_utf8();
    }
    if ch == '"' {
        *in_str = false;
    }
    i + ch.len_utf8()
}

fn skip_to_newline(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() && bytes[i] != b'\n' {
        i += 1;
    }
    i
}

fn skip_block_comment(bytes: &[u8], mut i: usize) -> usize {
    while i + 1 < bytes.len() && bytes.get(i..i + 2) != Some(b"*/") {
        i += 1;
    }
    (i + 2).min(bytes.len())
}

fn strip_trailing_commas(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut in_str = false;
    let mut i = 0usize;
    while i < raw.len() {
        if in_str {
            i = copy_json_str_char(raw, i, &mut out, &mut in_str);
            continue;
        }
        let ch = raw[i..].chars().next().unwrap_or(' ');
        if ch == '"' {
            in_str = true;
            out.push('"');
        } else if !(ch == ',' && is_followed_by_close(&raw[i + 1..])) {
            out.push(ch);
        }
        i += ch.len_utf8();
    }
    out
}

fn is_followed_by_close(rest: &str) -> bool {
    rest.trim_start().starts_with(['}', ']'])
}
