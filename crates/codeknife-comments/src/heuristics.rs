//! Heuristic detectors for comment classification (corpse code, sermons, banners, AI residue, narration).

use std::collections::HashSet;

use codeknife_core::model::{CommentStyle, Language, RawComment};
use codeknife_lang::common::parse_source;
use tree_sitter::Node;

const MEANINGFUL_AST_KINDS: &[&str] = &[
    "function_item",
    "function_declaration",
    "function_definition",
    "let_declaration",
    "lexical_declaration",
    "assignment",
    "return_statement",
    "return_expression",
    "call_expression",
    "call",
    "if_expression",
    "if_statement",
    "import_statement",
    "use_declaration",
    "struct_item",
    "class_declaration",
    "expression_statement",
];

pub(crate) fn is_apology_sermon(
    comment: &RawComment,
    lower: &str,
    max_inline_lines: usize,
) -> bool {
    let triggers = [
        "do not remove",
        "do not touch",
        "don't remove",
        "don't touch",
        "workaround",
        "for now",
        "too risky",
        "hack:",
        "kludge",
        "important:",
    ];
    if triggers.iter().any(|t| lower.contains(t)) {
        return true;
    }
    let line_span = comment.end_line.saturating_sub(comment.start_line) + 1;
    comment.inside_function_body && line_span > max_inline_lines
}

pub(crate) fn is_banner(lower: &str, body: &str) -> bool {
    let repeated_punct = body
        .chars()
        .filter(|c| matches!(c, '=' | '-' | '*' | '~' | '#'))
        .count();
    if repeated_punct >= 6 && repeated_punct * 2 >= body.len() {
        return true;
    }
    matches!(
        lower.trim(),
        "helpers"
            | "helper functions"
            | "utilities"
            | "types"
            | "constants"
            | "imports"
            | "exports"
            | "getters"
            | "setters"
            | "constructor"
            | "methods"
            | "tests"
            | "main"
    )
}

pub(crate) fn is_commented_out_code(body: &str, lang: Language, path: &str) -> bool {
    if body.is_empty()
        || body.starts_with("```")
        || body.starts_with(">>>")
        || body.starts_with("... ")
    {
        return false;
    }
    let lower = body.trim_start().to_ascii_lowercase();
    let prose_prefixes = [
        "e.g.", "i.e.", "note:", "example:", "usage:", "see ", "returns ", "format:",
    ];
    if prose_prefixes.iter().any(|p| lower.starts_with(p)) || !has_code_syntax_cue(body) {
        return false;
    }
    let Some(tree) = parse_source(lang, path, body) else {
        return false;
    };
    let root = tree.root_node();
    if root.has_error() {
        return false;
    }
    let (total, meaningful, errors) = count_ast_nodes(root);
    total >= 3 && meaningful >= 1 && errors * 100 <= total * 15
}

fn has_code_syntax_cue(body: &str) -> bool {
    [
        ";", "{", "}", "=>", "->", "::", "==", "!=", " = ", "()", "fn ", "let ", "const ", "def ",
        "func ", "return ", "import ",
    ]
    .iter()
    .any(|cue| body.contains(cue))
}

fn count_ast_nodes(root: Node<'_>) -> (usize, usize, usize) {
    let (mut total, mut meaningful, mut errors) = (0usize, 0usize, 0usize);
    let mut stack = vec![root];
    while let Some(n) = stack.pop() {
        total += 1;
        let k = n.kind();
        if n.is_error() || k == "ERROR" {
            errors += 1;
        }
        if MEANINGFUL_AST_KINDS.contains(&k) {
            meaningful += 1;
        }
        let mut cursor = n.walk();
        for c in n.children(&mut cursor) {
            stack.push(c);
        }
    }
    (total, meaningful, errors)
}

pub(crate) fn is_ai_residue(lower: &str, comment: &RawComment) -> bool {
    let strong_tells = [
        "added as requested",
        "updated to handle",
        "step 1:",
        "step 2:",
        "step 3:",
        "step 4:",
        "initialize variables",
        "return the result",
    ];
    if strong_tells.iter().any(|p| lower.contains(p)) {
        return true;
    }
    if comment.inside_function_body
        && (lower.starts_with("this helper ") || lower.starts_with("this function "))
    {
        return true;
    }
    is_trivial_doc_echo(comment, lower)
}

pub(crate) fn is_trivial_doc_echo(comment: &RawComment, lower: &str) -> bool {
    if comment.style != CommentStyle::Doc || comment.start_line != comment.end_line {
        return false;
    }
    let Some(next) = comment.next_node_text.as_deref() else {
        return false;
    };
    let c_words = content_words(lower);
    if c_words.len() < 2 || c_words.len() > 5 {
        return false;
    }
    let next_words = content_words(next);
    !next_words.is_empty() && c_words.iter().all(|w| next_words.contains(w))
}

pub(crate) fn is_narration(lower: &str, comment: &RawComment, threshold: f64) -> bool {
    if !comment.inside_function_body && !comment.is_inline_trailing {
        return false;
    }
    let starters = [
        "increment ",
        "decrement ",
        "loop through ",
        "iterate over ",
        "check if ",
        "create a new ",
        "set the ",
        "return ",
    ];
    if starters.iter().any(|s| lower.starts_with(s)) {
        return true;
    }
    let Some(next) = comment.next_node_text.as_deref() else {
        return false;
    };
    let c_words = content_words(lower);
    let n_words = content_words(next);
    if c_words.len() < 2 || c_words.len() > 14 || n_words.is_empty() {
        return false;
    }
    let overlap = c_words.iter().filter(|w| n_words.contains(*w)).count();
    (overlap as f64 / c_words.len() as f64) >= threshold
}

fn content_words(raw: &str) -> HashSet<String> {
    const STOP: &[&str] = &[
        "the", "a", "an", "to", "of", "for", "in", "on", "with", "and", "or", "is", "are", "be",
        "this", "that", "from", "into", "by", "as", "fn", "def", "func", "let", "const", "var",
        "pub", "return", "async",
    ];
    raw.split(|c: char| !c.is_ascii_alphanumeric())
        .flat_map(split_camel_snake)
        .map(|w| stem_simple(&w))
        .filter(|w| w.len() >= 2 && !STOP.contains(&w.as_str()))
        .collect()
}

fn split_camel_snake(word: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut cur = String::new();
    for ch in word.chars() {
        if ch.is_uppercase() && !cur.is_empty() {
            parts.push(cur.to_ascii_lowercase());
            cur.clear();
        }
        cur.push(ch);
    }
    if !cur.is_empty() {
        parts.push(cur.to_ascii_lowercase());
    }
    parts
}

fn stem_simple(w: &str) -> String {
    for suffix in ["ing", "ed", "es", "s"] {
        if w.len() > suffix.len() + 2 && w.ends_with(suffix) {
            return w[..w.len() - suffix.len()].to_string();
        }
    }
    w.to_string()
}
