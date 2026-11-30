//! Deterministic AST-backed comment classification (Keep-list, Strippable Slop, and MUST-RESHAPE triage).

use codeknife_core::config::Config;
use codeknife_core::model::{CommentStyle, Language, RawComment};

use crate::heuristics::{
    is_ai_residue, is_apology_sermon, is_banner, is_commented_out_code, is_narration,
    is_trivial_doc_echo,
};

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

pub struct ClassifyRequest<'a> {
    pub comment: &'a RawComment,
    pub lang: Language,
    pub path: &'a str,
    pub cfg: &'a Config,
    pub strip_pub_docs: bool,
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
        .map(strip_line_prefix)
        .collect::<Vec<_>>()
        .join("\n")
}

fn strip_line_prefix(line: &str) -> &str {
    let t = line.trim();
    for prefix in ["///", "//!", "//", "#"] {
        if let Some(rest) = t.strip_prefix(prefix) {
            return rest.strip_prefix(' ').unwrap_or(rest);
        }
    }
    t
}

/// Classifies a single `RawComment` cleanly with strict keep-list precedence.
#[must_use]
pub fn classify_comment(req: &ClassifyRequest<'_>) -> ClassifiedComment {
    let raw = req.comment.text.trim();
    let body = clean_comment_body(raw);
    let trimmed = body.trim();
    let lower = trimmed.to_ascii_lowercase();
    if is_keep_listed(raw, &lower, req) {
        return verdict(CommentClass::Keep, "protected keep-list", false);
    }
    if is_apology_sermon(req.comment, &lower, req.cfg.comments.max_inline_prose_lines) {
        let msg =
            "workaround or fear sermon — reshape the symbol or encode invariant in types/tests";
        return verdict(CommentClass::ApologySermon, msg, false);
    }
    if is_banner(&lower, trimmed) {
        return verdict(CommentClass::Banner, "section divider banner", true);
    }
    if is_commented_out_code(trimmed, req.lang, req.path) {
        return verdict(CommentClass::Corpse, "commented-out dead code corpse", true);
    }
    if is_ai_residue(&lower, req.comment) {
        let msg = "conversational AI residue or trivial boilerplate";
        return verdict(CommentClass::AiResidue, msg, true);
    }
    if is_narration(
        &lower,
        req.comment,
        req.cfg.comments.narration_overlap_threshold,
    ) {
        return verdict(
            CommentClass::Narration,
            "narration restating adjacent code",
            true,
        );
    }
    verdict(CommentClass::Keep, "non-slop comment", false)
}

fn verdict(class: CommentClass, reason: &str, strippable: bool) -> ClassifiedComment {
    ClassifiedComment {
        class,
        reason: reason.into(),
        strippable,
    }
}

fn is_keep_listed(raw: &str, lower: &str, req: &ClassifyRequest<'_>) -> bool {
    if is_header_or_directive(raw, lower)
        || req.comment.on_unsafe_block
        || lower.starts_with("safety:")
        || lower.contains("http://")
        || lower.contains("https://")
        || contains_issue_ref(lower)
        || codeknife_lang::common::detect_suppression_marker(raw).is_some()
    {
        return true;
    }
    if req.comment.style == CommentStyle::Doc
        && !req.strip_pub_docs
        && req.cfg.comments.keep_pub_docs
    {
        return !is_trivial_doc_echo(req.comment, lower);
    }
    false
}

fn is_header_or_directive(raw: &str, lower: &str) -> bool {
    let license = [
        "spdx-license-identifier",
        "copyright (c)",
        "licensed under",
        "mit license",
        "apache license",
    ];
    let directive_prefixes = [
        "//go:",
        "// +build",
        "//!",
        "#!",
        "# type:",
        "# coding:",
        "# -*-",
    ];
    let directive_contains = [
        "@jsx",
        "prettier-ignore",
        "rustfmt::skip",
        "fmt: off",
        "fmt: on",
        "fmt: skip",
        "codegen",
    ];
    directive_prefixes.iter().any(|p| raw.starts_with(p))
        || license.iter().any(|p| lower.contains(p))
        || directive_contains.iter().any(|p| lower.contains(p))
}

fn contains_issue_ref(lower: &str) -> bool {
    lower.match_indices('#').any(|(idx, _)| {
        lower[idx + 1..]
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_digit())
    })
}
