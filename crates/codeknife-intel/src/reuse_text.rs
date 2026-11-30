//! Text tokenization, synonym expansion, doc/signature extraction, and import hints for Reuse Oracle.

use std::collections::{BTreeMap, BTreeSet};

use codeknife_core::ids::Language;
use codeknife_core::model::{Item, ItemKind, Visibility};

const STOP_WORDS: &[&str] = &[
    "a", "an", "and", "are", "as", "at", "by", "do", "for", "from", "get", "in", "into", "is",
    "it", "of", "on", "or", "set", "that", "the", "to", "use", "with", "fn", "def", "func", "let",
    "var", "const", "return", "pub", "export",
];

const SYNONYMS: &[&[&str]] = &[
    &["parse", "decode", "load", "deserial", "read"],
    &["format", "render", "serial", "stringif", "print"],
    &["validat", "check", "verif", "audit", "assert"],
    &["http", "fetch", "request", "client", "endpoint"],
    &["hash", "digest", "checksum", "sha", "xxh"],
    &["path", "file", "dir", "fs", "walk"],
    &["date", "time", "clock", "durat", "timeout"],
    &["auth", "token", "jwt", "session", "secret"],
    &["cache", "store", "memo", "index"],
    &["diff", "patch", "delta", "edit", "chang"],
    &["graph", "cycle", "bfs", "dfs", "scc", "tangle"],
];

pub(crate) fn tokenize_text(input: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for raw in split_camel_snake(input).split_whitespace() {
        let tok = stem_light(raw);
        if tok.len() >= 2 && !STOP_WORDS.contains(&tok.as_str()) {
            out.insert(tok);
        }
    }
    out
}

fn split_camel_snake(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 16);
    let mut prev_lower = false;
    for ch in s.chars() {
        if ch.is_ascii_alphanumeric() {
            if prev_lower && ch.is_ascii_uppercase() {
                out.push(' ');
            }
            out.push(ch.to_ascii_lowercase());
            prev_lower = ch.is_ascii_lowercase();
        } else {
            out.push(' ');
            prev_lower = false;
        }
    }
    out
}

fn stem_light(tok: &str) -> String {
    for suffix in ["ing", "ed", "es", "s"] {
        if tok.len() > suffix.len() + 3
            && let Some(trimmed) = tok.strip_suffix(suffix)
        {
            return trimmed.to_string();
        }
    }
    tok.to_string()
}

pub(crate) fn expand_terms(base: BTreeSet<String>) -> BTreeMap<String, f32> {
    let mut weighted = BTreeMap::new();
    for term in base {
        add_term_synonyms(&mut weighted, &term);
        weighted.insert(term, 1.0);
    }
    weighted
}

fn add_term_synonyms(weighted: &mut BTreeMap<String, f32>, term: &str) {
    for group in SYNONYMS {
        if !group.iter().any(|stem| term.starts_with(stem)) {
            continue;
        }
        for &syn in *group {
            weighted.entry(syn.to_string()).or_insert(0.55);
        }
    }
}

pub(crate) fn extract_leading_doc(source: &str, start_line: usize) -> Option<String> {
    let lines: Vec<&str> = source.lines().collect();
    if start_line <= 1 || start_line > lines.len() + 1 {
        return None;
    }
    let mut collected = Vec::new();
    for raw in lines[..start_line - 1].iter().rev() {
        if !collect_doc_line(raw.trim(), &mut collected) || collected.len() >= 3 {
            break;
        }
    }
    if collected.is_empty() {
        return None;
    }
    collected.reverse();
    Some(collected.join(" "))
}

fn collect_doc_line<'a>(line: &'a str, out: &mut Vec<&'a str>) -> bool {
    if let Some(body) = strip_doc_prefix(line) {
        if !body.is_empty() {
            out.push(body);
        }
        return true;
    }
    line.starts_with("#[") || line.starts_with('@')
}

fn strip_doc_prefix(line: &str) -> Option<&str> {
    for p in ["///", "//!", "//", "#", "*", "/**"] {
        if let Some(rest) = line.strip_prefix(p) {
            return Some(rest.trim_end_matches("*/").trim());
        }
    }
    None
}

pub(crate) fn extract_signature(source: &str, start_line: usize) -> String {
    let lines: Vec<&str> = source.lines().collect();
    if start_line == 0 || start_line > lines.len() {
        return String::new();
    }
    let joined = lines[start_line - 1..]
        .iter()
        .take(2)
        .map(|l| l.trim())
        .collect::<Vec<_>>()
        .join(" ");
    let cut = joined.find('{').unwrap_or(joined.len()).min(160);
    joined[..cut].trim().to_string()
}

pub(crate) fn build_reuse_hint(item: &Item, file: &str, lang: Language) -> String {
    match lang {
        Language::Rust => rust_reuse_hint(item),
        Language::TypeScript | Language::JavaScript => {
            let mod_path = file.trim_end_matches(".ts").trim_end_matches(".js");
            format!("import {{ {} }} from './{}'", item.name, mod_path)
        }
        Language::Python => {
            let mod_path = file.trim_end_matches(".py").replace('/', ".");
            format!("from {} import {}", mod_path, item.name)
        }
        Language::Go => {
            let dir = file.rsplit_once('/').map_or(".", |(d, _)| d);
            format!("import \"{}\" -> {}", dir, item.name)
        }
    }
}

fn rust_reuse_hint(item: &Item) -> String {
    let mut parts = item.qual_name.splitn(2, "::");
    let first = parts.next().unwrap_or("");
    let crate_ident = first.replace('-', "_");
    match parts.next() {
        Some(rest) if item.qual_name.contains("::") => format!("use {crate_ident}::{rest};"),
        _ => format!("use crate::{};", item.name),
    }
}

pub(crate) fn item_kind_label(kind: ItemKind) -> &'static str {
    match kind {
        ItemKind::Function => "fn",
        ItemKind::Method => "method",
        ItemKind::Struct => "struct",
        ItemKind::Class => "class",
        ItemKind::Enum => "enum",
        ItemKind::Trait => "trait",
        ItemKind::Interface => "interface",
        ItemKind::Field => "field",
        ItemKind::Const => "const",
        ItemKind::Route => "route",
        ItemKind::Test => "test",
    }
}

pub(crate) fn vis_label(vis: Visibility) -> &'static str {
    match vis {
        Visibility::Public => "public",
        Visibility::Module => "module",
        Visibility::Private => "private",
    }
}
