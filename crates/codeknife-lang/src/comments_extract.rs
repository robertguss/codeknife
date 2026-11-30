//! AST comment, suppression, and function-range extraction helpers.

use codeknife_core::model::{CommentStyle, FileId, RawComment, Suppression, SuppressionKind};
use tree_sitter::{Node, Tree};

#[derive(Debug, Clone)]
pub struct FnRange {
    pub start_line: usize,
    pub end_line: usize,
    pub name: String,
}

struct ExtractCtx<'a> {
    source: &'a str,
    bytes: &'a [u8],
    lines: Vec<&'a str>,
    file_id: FileId,
    fn_ranges: &'a [FnRange],
}

/// Extracts all comments and inline lint/type suppressions from a parsed syntax tree.
pub fn extract_comments_and_suppressions(
    tree: &Tree,
    source: &str,
    file_id: FileId,
    fn_ranges: &[FnRange],
) -> (Vec<RawComment>, Vec<Suppression>) {
    let mut raw_nodes = Vec::new();
    collect_comment_nodes(tree.root_node(), &mut raw_nodes);

    let ctx = ExtractCtx {
        source,
        bytes: source.as_bytes(),
        lines: source.lines().collect(),
        file_id,
        fn_ranges,
    };
    let mut comments = Vec::new();
    let mut suppressions = Vec::new();

    for node in raw_nodes {
        ctx.process_comment_node(node, &mut comments, &mut suppressions);
    }
    ctx.collect_rust_allow_attrs(&mut suppressions);
    (comments, suppressions)
}

impl ExtractCtx<'_> {
    fn process_comment_node(
        &self,
        node: Node<'_>,
        comments: &mut Vec<RawComment>,
        suppressions: &mut Vec<Suppression>,
    ) {
        let cur = self.build_raw_comment(node);
        let start = cur.start_line;
        let end = cur.end_line;
        let sym = cur.enclosing_symbol.clone();
        push_or_merge_comment(comments, cur);
        self.collect_line_suppressions((start, end), sym.as_deref(), suppressions);
    }

    fn build_raw_comment(&self, node: Node<'_>) -> RawComment {
        let start_line = node.start_position().row + 1;
        let end_line = node.end_position().row + 1;
        let start_byte = node.start_byte();
        let text = node.utf8_text(self.bytes).unwrap_or("").to_string();
        let style = classify_comment_style(&text, node.kind());
        let is_inline_trailing = is_trailing_inline(self.source, start_byte);
        let enclosing_symbol = find_enclosing_fn(self.fn_ranges, start_line);
        let (next_node_text, next_node_kind, on_unsafe_block) =
            find_next_meaningful_node(node, self.bytes);

        RawComment {
            file: self.file_id,
            start_line,
            end_line,
            start_byte,
            end_byte: node.end_byte(),
            text,
            style,
            is_inline_trailing,
            next_node_text,
            next_node_kind,
            inside_function_body: enclosing_symbol.is_some(),
            enclosing_symbol,
            on_unsafe_block,
        }
    }

    fn collect_line_suppressions(
        &self,
        range: (usize, usize),
        enclosing_symbol: Option<&str>,
        out: &mut Vec<Suppression>,
    ) {
        for ln in range.0..=range.1 {
            let full_line = self.lines.get(ln.saturating_sub(1)).copied().unwrap_or("");
            if let Some((marker, kind)) = detect_suppression_marker(full_line) {
                out.push(Suppression {
                    file: self.file_id,
                    line: ln,
                    marker,
                    full_line: full_line.trim().to_string(),
                    kind,
                    enclosing_symbol: enclosing_symbol.map(str::to_string),
                });
            }
        }
    }

    fn collect_rust_allow_attrs(&self, out: &mut Vec<Suppression>) {
        for (idx, line) in self.lines.iter().enumerate() {
            let t = line.trim();
            if !t.starts_with("#[allow(") && !t.starts_with("#![allow(") {
                continue;
            }
            let ln = idx + 1;
            let is_safety = t.contains("warnings")
                || t.contains("clippy::all")
                || t.contains("dead_code")
                || t.contains("unused");
            out.push(Suppression {
                file: self.file_id,
                line: ln,
                marker: "#[allow(...)]".into(),
                full_line: t.to_string(),
                kind: if is_safety {
                    SuppressionKind::Safety
                } else {
                    SuppressionKind::Style
                },
                enclosing_symbol: find_enclosing_fn(self.fn_ranges, ln),
            });
        }
    }
}

fn push_or_merge_comment(comments: &mut Vec<RawComment>, cur: RawComment) {
    let can_merge = comments
        .last()
        .is_some_and(|prev| should_merge_comment(prev, &cur));
    if can_merge && let Some(prev) = comments.last_mut() {
        prev.end_line = cur.end_line;
        prev.end_byte = cur.end_byte;
        prev.text.push('\n');
        prev.text.push_str(&cur.text);
        if cur.next_node_text.is_some() {
            prev.next_node_text = cur.next_node_text;
            prev.next_node_kind = cur.next_node_kind;
            prev.on_unsafe_block = cur.on_unsafe_block;
        }
        return;
    }
    comments.push(cur);
}

fn find_enclosing_fn(fn_ranges: &[FnRange], line: usize) -> Option<String> {
    fn_ranges
        .iter()
        .find(|r| line >= r.start_line && line <= r.end_line)
        .map(|r| r.name.clone())
}

fn should_merge_comment(prev: &RawComment, cur: &RawComment) -> bool {
    if prev.style != CommentStyle::Doc
        || cur.style != CommentStyle::Doc
        || prev.is_inline_trailing
        || cur.is_inline_trailing
        || prev.end_line + 1 != cur.start_line
    {
        return false;
    }
    let pt = prev.text.trim_start();
    let ct = cur.text.trim_start();
    let same_prefix = (pt.starts_with("///") && ct.starts_with("///"))
        || (pt.starts_with("//!") && ct.starts_with("//!"));
    same_prefix && !is_special_single_line(pt) && !is_special_single_line(ct)
}

fn is_special_single_line(raw: &str) -> bool {
    let lower = raw.to_ascii_lowercase();
    let punct = raw
        .chars()
        .filter(|c| matches!(c, '=' | '-' | '*' | '~' | '#'))
        .count();
    (punct >= 6 && punct * 2 >= raw.trim().len().saturating_sub(3))
        || lower.contains("spdx-license-identifier")
        || lower.contains("copyright (c)")
        || lower.contains("licensed under")
        || lower.contains("safety:")
        || raw.starts_with("#!")
        || raw.starts_with("//go:")
        || raw.starts_with("// +build")
        || detect_suppression_marker(raw).is_some()
}

fn collect_comment_nodes<'a>(node: Node<'a>, out: &mut Vec<Node<'a>>) {
    let kind = node.kind();
    if kind == "comment" || kind == "line_comment" || kind == "block_comment" {
        out.push(node);
        return;
    }
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        collect_comment_nodes(child, out);
    }
}

fn classify_comment_style(text: &str, kind: &str) -> CommentStyle {
    let t = text.trim_start();
    if t.starts_with("///") || t.starts_with("//!") || t.starts_with("/**") {
        CommentStyle::Doc
    } else if kind == "block_comment" || t.starts_with("/*") {
        CommentStyle::Block
    } else {
        CommentStyle::Line
    }
}

fn is_trailing_inline(source: &str, start_byte: usize) -> bool {
    let before = &source[..start_byte];
    let line_start = before.rfind('\n').map(|i| i + 1).unwrap_or(0);
    !source[line_start..start_byte].trim().is_empty()
}

fn find_next_meaningful_node(node: Node<'_>, src: &[u8]) -> (Option<String>, Option<String>, bool) {
    let mut cur = node.next_named_sibling();
    while let Some(n) = cur {
        if !n.kind().contains("comment") {
            let txt = n
                .utf8_text(src)
                .ok()
                .map(|s| s.lines().take(2).collect::<Vec<_>>().join(" "));
            let kind = n.kind().to_string();
            let on_unsafe = kind == "unsafe_block"
                || txt
                    .as_deref()
                    .is_some_and(|t| t.trim_start().starts_with("unsafe "));
            return (txt, Some(kind), on_unsafe);
        }
        cur = n.next_named_sibling();
    }
    (None, None, false)
}

/// Identifies known lint/type suppression markers inside a comment line.
#[must_use]
pub fn detect_suppression_marker(line: &str) -> Option<(String, SuppressionKind)> {
    const PATTERNS: [(&str, SuppressionKind); 9] = [
        ("@ts-ignore", SuppressionKind::Safety),
        ("@ts-nocheck", SuppressionKind::Safety),
        ("@ts-expect-error", SuppressionKind::Safety),
        ("eslint-disable", SuppressionKind::Style),
        ("type: ignore", SuppressionKind::Safety),
        ("pyright: ignore", SuppressionKind::Safety),
        ("noqa", SuppressionKind::Style),
        ("pylint: disable", SuppressionKind::Style),
        ("nolint", SuppressionKind::Style),
    ];
    for (pat, kind) in PATTERNS {
        if line.contains(pat) {
            return Some((pat.to_string(), kind));
        }
    }
    None
}
