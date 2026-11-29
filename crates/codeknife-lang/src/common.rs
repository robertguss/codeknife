//! Shared tree-sitter parsing, complexity, AST normalization, comments, boundary tokens, and mutation site helpers.

use std::collections::HashSet;
use std::path::Path;

use codeknife_core::hash::sha256_hex;
use codeknife_core::model::{
    BoundaryKind, BoundaryToken, CommentStyle, FileId, Language, RawComment, StatementBlock,
    Suppression, SuppressionKind,
};
use tree_sitter::{Node, Parser, Tree};

/// Returns the `tree-sitter::Language` for a source file.
#[must_use]
pub fn ts_language(lang: Language, path_hint: &str) -> tree_sitter::Language {
    match lang {
        Language::Rust => tree_sitter_rust::LANGUAGE.into(),
        Language::TypeScript => {
            if path_hint.ends_with(".tsx") {
                tree_sitter_typescript::LANGUAGE_TSX.into()
            } else {
                tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into()
            }
        }
        Language::JavaScript => tree_sitter_javascript::LANGUAGE.into(),
        Language::Python => tree_sitter_python::LANGUAGE.into(),
        Language::Go => tree_sitter_go::LANGUAGE.into(),
    }
}

/// Parses source text using tree-sitter.
#[must_use]
pub fn parse_source(lang: Language, path_hint: &str, source: &str) -> Option<Tree> {
    let mut parser = Parser::new();
    parser.set_language(&ts_language(lang, path_hint)).ok()?;
    parser.parse(source, None)
}

#[derive(Debug, Clone, Copy, Default)]
pub struct ComplexityStats {
    pub cyclomatic: usize,
    pub cognitive: usize,
    pub max_nesting: usize,
    pub ast_node_count: usize,
}

/// Computes Cyclomatic Complexity, Sonar-style nesting-weighted Cognitive Complexity, max nesting, and AST node count.
#[must_use]
pub fn compute_complexity(node: Node<'_>, src: &[u8]) -> ComplexityStats {
    let mut stats = ComplexityStats {
        cyclomatic: 1,
        cognitive: 0,
        max_nesting: 0,
        ast_node_count: 0,
    };
    walk_complexity(node, src, 0, &mut stats);
    stats
}

fn walk_complexity(node: Node<'_>, src: &[u8], depth: usize, stats: &mut ComplexityStats) {
    stats.ast_node_count += 1;
    let kind = node.kind();

    let is_decision = matches!(
        kind,
        "if_expression"
            | "if_statement"
            | "elif_clause"
            | "else_clause"
            | "for_expression"
            | "for_statement"
            | "while_expression"
            | "while_statement"
            | "loop_expression"
            | "match_arm"
            | "case_clause"
            | "switch_case"
            | "default_case"
            | "catch_clause"
            | "except_clause"
            | "conditional_expression"
            | "ternary_expression"
            | "select_statement"
    );

    let is_nesting_construct = matches!(
        kind,
        "if_expression"
            | "if_statement"
            | "for_expression"
            | "for_statement"
            | "while_expression"
            | "while_statement"
            | "loop_expression"
            | "match_expression"
            | "switch_statement"
            | "try_statement"
            | "catch_clause"
            | "except_clause"
            | "closure_expression"
            | "arrow_function"
            | "lambda"
    );

    if is_decision {
        if kind != "else_clause" {
            stats.cyclomatic += 1;
        }
        stats.cognitive += 1 + if kind == "else_clause" { 0 } else { depth };
    }

    if (kind == "binary_expression" || kind == "boolean_operator")
        && let Ok(text) = node.utf8_text(src)
        && (text.contains("&&")
            || text.contains("||")
            || text.contains(" and ")
            || text.contains(" or "))
    {
        stats.cyclomatic += 1;
        stats.cognitive += 1;
    }

    let next_depth = if is_nesting_construct {
        let d = depth + 1;
        stats.max_nesting = stats.max_nesting.max(d);
        d
    } else {
        depth
    };

    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        walk_complexity(child, src, next_depth, stats);
    }
}

/// Normalizes an AST subtree into canonical structural tokens (replacing local names/literals with `$ID`/`$LIT`).
#[must_use]
pub fn normalize_ast_tokens(
    node: Node<'_>,
    src: &[u8],
    bound_vars: &HashSet<String>,
) -> Vec<String> {
    let mut all_bound = bound_vars.clone();
    collect_local_binders(node, src, &mut all_bound);
    let mut tokens = Vec::new();
    collect_norm_tokens(node, src, &all_bound, &mut tokens);
    tokens
}

fn collect_local_binders(node: Node<'_>, src: &[u8], bound: &mut HashSet<String>) {
    let mut stack = vec![node];
    while let Some(n) = stack.pop() {
        let kind = n.kind();
        match kind {
            "let_declaration" | "for_expression" => {
                if let Some(pat) = n.child_by_field_name("pattern") {
                    collect_idents_into(pat, src, bound);
                }
            }
            "variable_declarator" => {
                if let Some(name_n) = n.child_by_field_name("name") {
                    collect_idents_into(name_n, src, bound);
                }
            }
            "for_in_statement" | "for_statement" => {
                if let Some(left) = n.child_by_field_name("left") {
                    collect_idents_into(left, src, bound);
                }
            }
            "assignment" => {
                if let Some(left) = n.child_by_field_name("left")
                    && left.kind() == "identifier"
                {
                    collect_idents_into(left, src, bound);
                }
            }
            "short_var_declaration" => {
                if let Some(left) = n.child_by_field_name("left") {
                    collect_idents_into(left, src, bound);
                }
            }
            _ => {}
        }
        let mut cursor = n.walk();
        for c in n.children(&mut cursor) {
            stack.push(c);
        }
    }
}

fn collect_idents_into(node: Node<'_>, src: &[u8], bound: &mut HashSet<String>) {
    let mut stack = vec![node];
    while let Some(n) = stack.pop() {
        if n.kind() == "identifier"
            && let Ok(txt) = n.utf8_text(src)
        {
            bound.insert(txt.to_string());
        }
        let mut cursor = n.walk();
        for c in n.children(&mut cursor) {
            stack.push(c);
        }
    }
}

fn collect_norm_tokens(
    node: Node<'_>,
    src: &[u8],
    bound_vars: &HashSet<String>,
    out: &mut Vec<String>,
) {
    let kind = node.kind();
    if kind.contains("comment") {
        return;
    }

    if node.child_count() == 0 {
        let text = node.utf8_text(src).unwrap_or("");
        if matches!(
            kind,
            "integer_literal"
                | "float_literal"
                | "number"
                | "integer"
                | "float"
                | "string_literal"
                | "string"
                | "template_string"
                | "interpreted_string_literal"
                | "raw_string_literal"
                | "char_literal"
                | "true"
                | "false"
        ) {
            out.push("$LIT".into());
            return;
        }
        if matches!(
            kind,
            "identifier" | "field_identifier" | "property_identifier"
        ) {
            let parent_kind = node.parent().map(|p| p.kind()).unwrap_or("");
            if matches!(
                parent_kind,
                "field_expression" | "member_expression" | "attribute" | "selector_expression"
            ) && node.prev_named_sibling().is_some()
            {
                out.push("$FIELD".into());
                return;
            }
            if bound_vars.contains(text) {
                out.push("$ID".into());
            } else {
                out.push(text.to_string());
            }
            return;
        }
        if !text.trim().is_empty() {
            out.push(text.to_string());
        }
        return;
    }

    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        collect_norm_tokens(child, src, bound_vars, out);
    }
}

/// Extracts normalized multi-statement sliding windows (`>= 5` statements) for sub-function clone detection.
#[must_use]
pub fn extract_statement_blocks(
    body: Node<'_>,
    src: &[u8],
    bound_vars: &HashSet<String>,
) -> Vec<StatementBlock> {
    let mut cursor = body.walk();
    let stmts: Vec<Node<'_>> = body
        .named_children(&mut cursor)
        .filter(|c| !c.kind().contains("comment") && c.kind() != "{" && c.kind() != "}")
        .collect();

    if stmts.len() < 4 {
        return Vec::new();
    }

    let win = stmts.len().min(6);
    let mut blocks = Vec::new();
    for chunk in stmts.windows(win) {
        let start_line = chunk[0].start_position().row + 1;
        let end_line = chunk[chunk.len() - 1].end_position().row + 1;
        let line_count = end_line.saturating_sub(start_line) + 1;
        let mut norm_tokens = Vec::new();
        for &stmt in chunk {
            collect_norm_tokens(stmt, src, bound_vars, &mut norm_tokens);
        }
        if line_count >= 5 && norm_tokens.len() >= 20 {
            blocks.push(StatementBlock {
                start_line,
                end_line,
                line_count,
                node_count: norm_tokens.len(),
                norm_tokens,
            });
        }
    }
    blocks
}

#[derive(Debug, Clone)]
pub struct FnRange {
    pub start_line: usize,
    pub end_line: usize,
    pub name: String,
}

/// Extracts all comments and inline lint/type suppressions from a parsed syntax tree.
pub fn extract_comments_and_suppressions(
    tree: &Tree,
    source: &str,
    file_id: FileId,
    fn_ranges: &[FnRange],
) -> (Vec<RawComment>, Vec<Suppression>) {
    let bytes = source.as_bytes();
    let mut raw_nodes = Vec::new();
    collect_comment_nodes(tree.root_node(), &mut raw_nodes);

    let line_starts = compute_line_starts(source);
    let lines: Vec<&str> = source.lines().collect();

    let mut comments = Vec::new();
    let mut suppressions = Vec::new();

    for node in raw_nodes {
        let start_line = node.start_position().row + 1;
        let end_line = node.end_position().row + 1;
        let start_byte = node.start_byte();
        let end_byte = node.end_byte();
        let text = node.utf8_text(bytes).unwrap_or("").to_string();

        let style = classify_comment_style(&text, node.kind());
        let is_inline_trailing = is_trailing_inline(source, start_byte);
        let enclosing_symbol = fn_ranges
            .iter()
            .find(|r| start_line >= r.start_line && start_line <= r.end_line)
            .map(|r| r.name.clone());
        let inside_function_body = enclosing_symbol.is_some();

        let (next_node_text, next_node_kind, on_unsafe_block) =
            find_next_meaningful_node(node, bytes);

        comments.push(RawComment {
            file: file_id,
            start_line,
            end_line,
            start_byte,
            end_byte,
            text: text.clone(),
            style,
            is_inline_trailing,
            next_node_text,
            next_node_kind,
            enclosing_symbol: enclosing_symbol.clone(),
            inside_function_body,
            on_unsafe_block,
        });

        // Detect suppression directives in comment lines.
        for offset in 0..=end_line.saturating_sub(start_line) {
            let ln = start_line + offset;
            let full_line = lines.get(ln - 1).copied().unwrap_or("");
            if let Some((marker, kind)) = detect_suppression_marker(full_line) {
                suppressions.push(Suppression {
                    file: file_id,
                    line: ln,
                    marker,
                    full_line: full_line.trim().to_string(),
                    kind,
                    enclosing_symbol: enclosing_symbol.clone(),
                });
            }
        }
    }

    // Also scan non-comment attribute suppressions like Rust `#[allow(...)]`.
    for (idx, line) in lines.iter().enumerate() {
        let t = line.trim();
        if t.starts_with("#[allow(") || t.starts_with("#![allow(") {
            let ln = idx + 1;
            let kind = if t.contains("warnings")
                || t.contains("clippy::all")
                || t.contains("dead_code")
                || t.contains("unused")
            {
                SuppressionKind::Safety
            } else {
                SuppressionKind::Style
            };
            let enclosing_symbol = fn_ranges
                .iter()
                .find(|r| ln >= r.start_line && ln <= r.end_line)
                .map(|r| r.name.clone());
            suppressions.push(Suppression {
                file: file_id,
                line: ln,
                marker: "#[allow(...)]".into(),
                full_line: t.to_string(),
                kind,
                enclosing_symbol,
            });
        }
    }

    let _ = line_starts;
    (comments, suppressions)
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
        return CommentStyle::Doc;
    }
    if kind == "block_comment" || t.starts_with("/*") {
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
    let patterns: [(&str, SuppressionKind); 11] = [
        ("@ts-ignore", SuppressionKind::Safety),
        ("@ts-nocheck", SuppressionKind::Safety),
        ("@ts-expect-error", SuppressionKind::Safety),
        ("eslint-disable", SuppressionKind::Style),
        ("type: ignore", SuppressionKind::Safety),
        ("pyright: ignore", SuppressionKind::Safety),
        ("noqa", SuppressionKind::Style),
        ("pylint: disable", SuppressionKind::Style),
        ("nolint", SuppressionKind::Style),
        ("rustfmt::skip", SuppressionKind::Style),
        ("prettier-ignore", SuppressionKind::Style),
    ];
    for (pat, kind) in patterns {
        if line.contains(pat) {
            // Note: formatter skips are handled separately by comment keep-list, so only flag lint/type suppressions here.
            if pat == "rustfmt::skip" || pat == "prettier-ignore" {
                continue;
            }
            return Some((pat.to_string(), kind));
        }
    }
    None
}

/// Computes `sha256` hash of normalized source text for differential function-level caching.
#[must_use]
pub fn body_hash(text: &str) -> String {
    let compacted: String = text.split_whitespace().collect::<Vec<_>>().join(" ");
    sha256_hex(compacted.as_bytes())
}

/// Collects cross-boundary tokens (SQL tables, HTTP route paths, env var names) from string literals.
pub fn scan_string_boundaries(
    tree: &Tree,
    source: &str,
    file_id: FileId,
    fn_ranges: &[FnRange],
) -> Vec<BoundaryToken> {
    let bytes = source.as_bytes();
    let mut out = Vec::new();
    let mut stack = vec![tree.root_node()];

    while let Some(node) = stack.pop() {
        let kind = node.kind();
        if matches!(
            kind,
            "string_literal"
                | "string"
                | "interpreted_string_literal"
                | "raw_string_literal"
                | "string_fragment"
        ) && let Ok(raw) = node.utf8_text(bytes)
        {
            let trimmed = raw.trim_matches(|c| c == '"' || c == '\'' || c == '`');
            let line = node.start_position().row + 1;
            let item_name = fn_ranges
                .iter()
                .find(|r| line >= r.start_line && line <= r.end_line)
                .map(|r| r.name.clone());

            // Route literals like "/api/users/:id"
            if trimmed.starts_with('/')
                && trimmed.len() > 2
                && !trimmed.contains(' ')
                && !trimmed.starts_with("//")
            {
                out.push(BoundaryToken {
                    kind: BoundaryKind::HttpRoute,
                    token: trimmed.to_string(),
                    file: file_id,
                    line,
                    item: None,
                    extra: item_name.clone(),
                });
            }

            // SQL verbs referencing tables: FROM <tbl>, INTO <tbl>, UPDATE <tbl>, JOIN <tbl>
            let upper = trimmed.to_ascii_uppercase();
            for kw in [" FROM ", " INTO ", " UPDATE ", " JOIN "] {
                if let Some(idx) = upper.find(kw) {
                    let rest = trimmed[idx + kw.len()..].trim_start();
                    if let Some(tbl) = rest
                        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '.')
                        .next()
                        && !tbl.is_empty()
                    {
                        out.push(BoundaryToken {
                            kind: BoundaryKind::SqlTable,
                            token: tbl.to_ascii_lowercase(),
                            file: file_id,
                            line,
                            item: None,
                            extra: item_name.clone(),
                        });
                    }
                }
            }
        }

        // Check env var calls like env::var("KEY"), os.environ.get("KEY"), process.env.KEY, os.Getenv("KEY")
        if (kind == "call_expression" || kind == "call" || kind == "member_expression")
            && let Ok(txt) = node.utf8_text(bytes)
            && let Some(env_key) = extract_env_var_key(txt)
        {
            let line = node.start_position().row + 1;
            out.push(BoundaryToken {
                kind: BoundaryKind::EnvVar,
                token: env_key,
                file: file_id,
                line,
                item: None,
                extra: None,
            });
        }

        let mut cursor = node.walk();
        for child in node.children(&mut cursor) {
            stack.push(child);
        }
    }

    let _ = Path::new("");
    out
}

fn extract_env_var_key(call_txt: &str) -> Option<String> {
    if let Some(rest) = call_txt.strip_prefix("process.env.") {
        let key: String = rest
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();
        if key.len() >= 2
            && key
                .chars()
                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
        {
            return Some(key);
        }
    }
    for prefix in [
        "env::var(\"",
        "std::env::var(\"",
        "os.Getenv(\"",
        "os.getenv(\"",
        "os.environ.get(\"",
    ] {
        if let Some(idx) = call_txt.find(prefix) {
            let after = &call_txt[idx + prefix.len()..];
            if let Some(end) = after.find('"') {
                let key = &after[..end];
                if !key.is_empty() {
                    return Some(key.to_string());
                }
            }
        }
    }
    None
}

fn compute_line_starts(src: &str) -> Vec<usize> {
    let mut starts = vec![0];
    for (i, b) in src.bytes().enumerate() {
        if b == b'\n' {
            starts.push(i + 1);
        }
    }
    starts
}

/// Counts non-empty, non-comment code lines quickly.
#[must_use]
pub fn count_code_lines(source: &str, lang: Language) -> usize {
    let prefix = match lang {
        Language::Python => "#",
        _ => "//",
    };
    source
        .lines()
        .filter(|l| {
            let t = l.trim();
            !t.is_empty() && !t.starts_with(prefix)
        })
        .count()
}
