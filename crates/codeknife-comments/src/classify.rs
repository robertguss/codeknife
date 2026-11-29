//! Deterministic AST-backed comment classification (Keep-list, Strippable Slop, and MUST-RESHAPE triage).

use std::collections::HashSet;

use codeknife_core::config::Config;
use codeknife_core::model::{CommentStyle, Language, RawComment};
use codeknife_lang::common::parse_source;
use tree_sitter::Node;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommentClass {
    Keep,
    Narration,
    Banner,
    Corpse,
    AiResidue,
    ApologySermon,
}

#[derive(Debug, Clone)]
pub struct ClassifiedComment {
    pub class: CommentClass,
    pub reason: String,
    pub strippable: bool,
}

/// Strips comment delimiters (`//`, `///`, `#`, `/*`, `*/`, leading `*`) into clean text lines.
#[must_use]
pub fn clean_comment_body(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.starts_with("/*") && trimmed.ends_with("*/") && trimmed.len() >= 4 {
        let inner = &trimmed[2..trimmed.len() - 2];
        return inner
            .lines()
            .map(|l| l.trim().trim_start_matches('*').trim())
            .filter(|l| !l.is_empty())
            .collect::<Vec<_>>()
            .join("\n");
    }
    trimmed
        .lines()
        .map(|l| {
            let t = l.trim();
            if let Some(rest) = t.strip_prefix("///") {
                rest.strip_prefix(' ').unwrap_or(rest)
            } else if let Some(rest) = t.strip_prefix("//!") {
                rest.strip_prefix(' ').unwrap_or(rest)
            } else if let Some(rest) = t.strip_prefix("//") {
                rest.strip_prefix(' ').unwrap_or(rest)
            } else if let Some(rest) = t.strip_prefix('#') {
                rest.strip_prefix(' ').unwrap_or(rest)
            } else {
                t
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Classifies a single `RawComment` cleanly with strict keep-list precedence.
#[must_use]
pub fn classify_comment(
    comment: &RawComment,
    lang: Language,
    path: &str,
    cfg: &Config,
    strip_pub_docs: bool,
) -> ClassifiedComment {
    let raw = comment.text.trim();
    let body = clean_comment_body(raw);
    let body_trimmed = body.trim();
    let lower = body_trimmed.to_ascii_lowercase();

    // 1. Hard Keep-List (never auto-stripped).
    if is_keep_listed(raw, &lower, comment, cfg, strip_pub_docs) {
        return ClassifiedComment {
            class: CommentClass::Keep,
            reason: "protected keep-list".into(),
            strippable: false,
        };
    }

    // 2. Apology / Workaround Sermons -> MUST-RESHAPE (never silently deleted).
    if is_apology_sermon(comment, &lower, cfg.comments.max_inline_prose_lines) {
        return ClassifiedComment {
            class: CommentClass::ApologySermon,
            reason:
                "workaround or fear sermon — reshape the symbol or encode invariant in types/tests"
                    .into(),
            strippable: false,
        };
    }

    // 3. Divider / LLM Section Banners.
    if is_banner(&lower, body_trimmed) {
        return ClassifiedComment {
            class: CommentClass::Banner,
            reason: "section divider banner".into(),
            strippable: true,
        };
    }

    // 4. Commented-out Code Corpse (re-parsed via tree-sitter).
    if is_commented_out_code(body_trimmed, lang, path) {
        return ClassifiedComment {
            class: CommentClass::Corpse,
            reason: "commented-out dead code corpse".into(),
            strippable: true,
        };
    }

    // 5. Conversational AI Residue / Boilerplate Docs.
    if is_ai_residue(&lower, comment) {
        return ClassifiedComment {
            class: CommentClass::AiResidue,
            reason: "conversational AI residue or trivial boilerplate".into(),
            strippable: true,
        };
    }

    // 6. Narration restating adjacent AST node.
    if is_narration(&lower, comment, cfg.comments.narration_overlap_threshold) {
        return ClassifiedComment {
            class: CommentClass::Narration,
            reason: "narration restating adjacent code".into(),
            strippable: true,
        };
    }

    ClassifiedComment {
        class: CommentClass::Keep,
        reason: "non-slop comment".into(),
        strippable: false,
    }
}

fn is_keep_listed(
    raw: &str,
    lower: &str,
    comment: &RawComment,
    cfg: &Config,
    strip_pub_docs: bool,
) -> bool {
    // Shebangs & license headers
    if raw.starts_with("#!")
        || lower.contains("spdx-license-identifier")
        || lower.contains("copyright (c)")
        || lower.contains("licensed under")
        || lower.contains("mit license")
        || lower.contains("apache license")
    {
        return true;
    }

    // Compiler, bundler, and formatter directives
    if raw.starts_with("//go:")
        || raw.starts_with("// +build")
        || raw.starts_with("//!")
        || raw.starts_with("# type:")
        || raw.starts_with("# coding:")
        || raw.starts_with("# -*-")
        || lower.contains("@jsx")
        || lower.contains("prettier-ignore")
        || lower.contains("rustfmt::skip")
        || lower.contains("fmt: off")
        || lower.contains("fmt: on")
        || lower.contains("fmt: skip")
        || lower.contains("codegen")
    {
        return true;
    }

    // SAFETY comments explaining unsafe blocks
    if comment.on_unsafe_block || lower.starts_with("safety:") {
        return true;
    }

    // Issue or RFC URLs explaining external constraints
    if lower.contains("http://") || lower.contains("https://") || contains_issue_ref(lower) {
        return true;
    }

    // Keep lint suppressions intact during `--strip` (they are triaged by guard/MUST-RESHAPE instead).
    if codeknife_lang::common::detect_suppression_marker(raw).is_some() {
        return true;
    }

    // Preserve public API docstrings unless trivial boilerplate or --strip-pub-docs is set
    if comment.style == CommentStyle::Doc && !strip_pub_docs && cfg.comments.keep_pub_docs {
        return !is_trivial_doc_echo(lower, comment.next_node_text.as_deref());
    }

    false
}

fn contains_issue_ref(lower: &str) -> bool {
    for (idx, _) in lower.match_indices('#') {
        if lower[idx + 1..]
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_digit())
        {
            return true;
        }
    }
    false
}

fn is_apology_sermon(comment: &RawComment, lower: &str, max_inline_lines: usize) -> bool {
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

fn is_banner(lower: &str, body: &str) -> bool {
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

fn is_commented_out_code(body: &str, lang: Language, path: &str) -> bool {
    if body.is_empty() || body.starts_with("```") {
        return false;
    }
    // Must contain strong syntactic code cues before invoking parser so English prose isn't misparsed as bare idents.
    let has_code_syntax = body.contains(';')
        || body.contains('{')
        || body.contains('}')
        || body.contains("=>")
        || body.contains("->")
        || body.contains("::")
        || body.contains("==")
        || body.contains("!=")
        || body.contains(" = ")
        || body.contains("()")
        || body.contains("fn ")
        || body.contains("let ")
        || body.contains("const ")
        || body.contains("def ")
        || body.contains("func ")
        || body.contains("return ")
        || body.contains("import ");

    if !has_code_syntax {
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

fn count_ast_nodes(root: Node<'_>) -> (usize, usize, usize) {
    let mut total = 0usize;
    let mut meaningful = 0usize;
    let mut errors = 0usize;
    let mut stack = vec![root];
    while let Some(n) = stack.pop() {
        total += 1;
        let k = n.kind();
        if n.is_error() || k == "ERROR" {
            errors += 1;
        }
        if matches!(
            k,
            "function_item"
                | "function_declaration"
                | "function_definition"
                | "let_declaration"
                | "lexical_declaration"
                | "assignment"
                | "return_statement"
                | "return_expression"
                | "call_expression"
                | "call"
                | "if_expression"
                | "if_statement"
                | "import_statement"
                | "use_declaration"
                | "struct_item"
                | "class_declaration"
                | "expression_statement"
        ) {
            meaningful += 1;
        }
        let mut cursor = n.walk();
        for c in n.children(&mut cursor) {
            stack.push(c);
        }
    }
    (total, meaningful, errors)
}

fn is_ai_residue(lower: &str, comment: &RawComment) -> bool {
    let tells = [
        "added as requested",
        "updated to handle",
        "here we ",
        "step 1:",
        "step 2:",
        "step 3:",
        "step 4:",
        "note: we ",
        "this helper ",
        "this function ",
        "this method ",
        "initialize variables",
        "return the result",
    ];
    if tells.iter().any(|p| lower.contains(p)) {
        return true;
    }
    is_trivial_doc_echo(lower, comment.next_node_text.as_deref())
}

fn is_trivial_doc_echo(lower: &str, next_text: Option<&str>) -> bool {
    let Some(next) = next_text else {
        return false;
    };
    let c_words = content_words(lower);
    if c_words.is_empty() || c_words.len() > 6 {
        return false;
    }
    let next_words = content_words(next);
    if next_words.is_empty() {
        return false;
    }
    let overlap = c_words.iter().filter(|w| next_words.contains(*w)).count();
    overlap == c_words.len()
}

fn is_narration(lower: &str, comment: &RawComment, threshold: f64) -> bool {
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
    if !comment.inside_function_body && !comment.is_inline_trailing {
        return false;
    }
    if starters.iter().any(|s| lower.starts_with(s)) {
        return true;
    }
    let Some(next) = comment.next_node_text.as_deref() else {
        return false;
    };
    let c_words = content_words(lower);
    if c_words.len() < 2 || c_words.len() > 14 {
        return false;
    }
    let n_words = content_words(next);
    if n_words.is_empty() {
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
