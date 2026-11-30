//! Shared tree-sitter parsing, AST normalization, boundary tokens, and re-exports.

use std::collections::HashSet;

use codeknife_core::hash::sha256_hex;
use codeknife_core::model::{BoundaryKind, BoundaryToken, FileId, Language, StatementBlock};
use tree_sitter::{Node, Parser, Tree};

pub use crate::comments_extract::{
    FnRange, detect_suppression_marker, extract_comments_and_suppressions,
};
pub use crate::complexity::{ComplexityStats, compute_complexity};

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

struct NormCtx<'a> {
    src: &'a [u8],
    bound_vars: &'a HashSet<String>,
}

impl NormCtx<'_> {
    fn collect_tokens(&self, node: Node<'_>, out: &mut Vec<String>) {
        let kind = node.kind();
        if kind.contains("comment") {
            return;
        }
        if node.child_count() == 0 {
            self.push_leaf(node, kind, out);
            return;
        }
        let mut cursor = node.walk();
        for child in node.children(&mut cursor) {
            self.collect_tokens(child, out);
        }
    }

    fn push_leaf(&self, node: Node<'_>, kind: &str, out: &mut Vec<String>) {
        let text = node.utf8_text(self.src).unwrap_or("");
        if is_literal_kind(kind) {
            out.push("$LIT".into());
        } else if matches!(
            kind,
            "identifier" | "field_identifier" | "property_identifier"
        ) {
            out.push(normalize_ident(node, text, self.bound_vars));
        } else if !text.trim().is_empty() {
            out.push(text.to_string());
        }
    }
}

/// Normalizes an AST subtree into canonical structural tokens (replacing local names/literals).
#[must_use]
pub fn normalize_ast_tokens(
    node: Node<'_>,
    src: &[u8],
    bound_vars: &HashSet<String>,
) -> Vec<String> {
    let mut all_bound = bound_vars.clone();
    collect_local_binders(node, src, &mut all_bound);
    let ctx = NormCtx {
        src,
        bound_vars: &all_bound,
    };
    let mut tokens = Vec::new();
    ctx.collect_tokens(node, &mut tokens);
    tokens
}

fn collect_local_binders(node: Node<'_>, src: &[u8], bound: &mut HashSet<String>) {
    let mut stack = vec![node];
    while let Some(n) = stack.pop() {
        record_binder_node(n, src, bound);
        let mut cursor = n.walk();
        for c in n.children(&mut cursor) {
            stack.push(c);
        }
    }
}

fn record_binder_node(n: Node<'_>, src: &[u8], bound: &mut HashSet<String>) {
    let target = match n.kind() {
        "let_declaration" | "for_expression" => n.child_by_field_name("pattern"),
        "variable_declarator" => n.child_by_field_name("name"),
        "for_in_statement" | "for_statement" | "short_var_declaration" => {
            n.child_by_field_name("left")
        }
        "assignment" => n
            .child_by_field_name("left")
            .filter(|l| l.kind() == "identifier"),
        _ => None,
    };
    if let Some(t) = target {
        collect_idents_into(t, src, bound);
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

fn is_literal_kind(kind: &str) -> bool {
    matches!(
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
    )
}

fn normalize_ident(node: Node<'_>, text: &str, bound_vars: &HashSet<String>) -> String {
    let parent_kind = node.parent().map(|p| p.kind()).unwrap_or("");
    let is_field = matches!(
        parent_kind,
        "field_expression" | "member_expression" | "attribute" | "selector_expression"
    ) && node.prev_named_sibling().is_some();
    if is_field {
        "$FIELD".into()
    } else if bound_vars.contains(text) {
        "$ID".into()
    } else {
        text.to_string()
    }
}

/// Extracts normalized multi-statement sliding windows (`>= 5` statements) for clone detection.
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
    let ctx = NormCtx { src, bound_vars };
    let win = stmts.len().min(6);
    stmts
        .windows(win)
        .filter_map(|chunk| build_statement_block(chunk, &ctx))
        .collect()
}

fn build_statement_block(chunk: &[Node<'_>], ctx: &NormCtx<'_>) -> Option<StatementBlock> {
    let start_line = chunk[0].start_position().row + 1;
    let end_line = chunk[chunk.len() - 1].end_position().row + 1;
    let line_count = end_line.saturating_sub(start_line) + 1;
    let mut norm_tokens = Vec::new();
    for &stmt in chunk {
        ctx.collect_tokens(stmt, &mut norm_tokens);
    }
    (line_count >= 5 && norm_tokens.len() >= 20).then_some(StatementBlock {
        start_line,
        end_line,
        line_count,
        node_count: norm_tokens.len(),
        norm_tokens,
    })
}

/// Computes `sha256` hash of normalized source text for differential function-level caching.
#[must_use]
pub fn body_hash(text: &str) -> String {
    let compacted: String = text.split_whitespace().collect::<Vec<_>>().join(" ");
    sha256_hex(compacted.as_bytes())
}

struct BoundaryScanner<'a> {
    bytes: &'a [u8],
    file_id: FileId,
    fn_ranges: &'a [FnRange],
    out: Vec<BoundaryToken>,
}

/// Collects cross-boundary tokens (SQL tables, HTTP route paths, env var names) from string literals.
pub fn scan_string_boundaries(
    tree: &Tree,
    source: &str,
    file_id: FileId,
    fn_ranges: &[FnRange],
) -> Vec<BoundaryToken> {
    let mut scanner = BoundaryScanner {
        bytes: source.as_bytes(),
        file_id,
        fn_ranges,
        out: Vec::new(),
    };
    let mut stack = vec![tree.root_node()];
    while let Some(node) = stack.pop() {
        scanner.visit(node);
        let mut cursor = node.walk();
        for child in node.children(&mut cursor) {
            stack.push(child);
        }
    }
    scanner.out
}

impl BoundaryScanner<'_> {
    fn visit(&mut self, node: Node<'_>) {
        let kind = node.kind();
        let line = node.start_position().row + 1;
        if is_string_node_kind(kind)
            && let Ok(raw) = node.utf8_text(self.bytes)
        {
            self.record_route_and_sql(raw, line);
        }
        if matches!(kind, "call_expression" | "call" | "member_expression")
            && let Ok(txt) = node.utf8_text(self.bytes)
            && let Some(env_key) = extract_env_var_key(txt)
        {
            self.push_token(BoundaryKind::EnvVar, env_key, line, None);
        }
    }

    fn record_route_and_sql(&mut self, raw: &str, line: usize) {
        let trimmed = raw.trim_matches(|c| c == '"' || c == '\'' || c == '`');
        let extra = self
            .fn_ranges
            .iter()
            .find(|r| line >= r.start_line && line <= r.end_line)
            .map(|r| r.name.clone());

        if trimmed.starts_with('/')
            && trimmed.len() > 2
            && !trimmed.contains(' ')
            && !trimmed.starts_with("//")
        {
            self.push_token(
                BoundaryKind::HttpRoute,
                trimmed.to_string(),
                line,
                extra.clone(),
            );
        }
        let upper = trimmed.to_ascii_uppercase();
        for kw in [" FROM ", " INTO ", " UPDATE ", " JOIN "] {
            if let Some(tbl) = sql_table_after_kw(trimmed, &upper, kw) {
                self.push_token(BoundaryKind::SqlTable, tbl, line, extra.clone());
            }
        }
    }

    fn push_token(
        &mut self,
        kind: BoundaryKind,
        token: String,
        line: usize,
        extra: Option<String>,
    ) {
        self.out.push(BoundaryToken {
            kind,
            token,
            file: self.file_id,
            line,
            item: None,
            extra,
        });
    }
}

fn is_string_node_kind(kind: &str) -> bool {
    matches!(
        kind,
        "string_literal"
            | "string"
            | "interpreted_string_literal"
            | "raw_string_literal"
            | "string_fragment"
    )
}

fn sql_table_after_kw(trimmed: &str, upper: &str, kw: &str) -> Option<String> {
    let idx = upper.find(kw)?;
    let rest = trimmed[idx + kw.len()..].trim_start();
    let tbl = rest
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '.')
        .next()?;
    (!tbl.is_empty()).then(|| tbl.to_ascii_lowercase())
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
    [
        "env::var(\"",
        "std::env::var(\"",
        "os.Getenv(\"",
        "os.getenv(\"",
        "os.environ.get(\"",
    ]
    .iter()
    .find_map(|prefix| quoted_arg_after(call_txt, prefix))
}

fn quoted_arg_after(txt: &str, prefix: &str) -> Option<String> {
    let idx = txt.find(prefix)?;
    let after = &txt[idx + prefix.len()..];
    let key = &after[..after.find('"')?];
    (!key.is_empty()).then(|| key.to_string())
}

/// Counts non-empty, non-comment code lines quickly.
#[must_use]
pub fn count_code_lines(source: &str, lang: Language) -> usize {
    let prefix = if lang == Language::Python { "#" } else { "//" };
    source
        .lines()
        .filter(|l| {
            let t = l.trim();
            !t.is_empty() && !t.starts_with(prefix)
        })
        .count()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sonar_cognitive_scores_flat_match_and_chained_or_low() {
        let flat_src = r#"
fn classify(x: i32, a: bool, b: bool, c: bool, d: bool) -> i32 {
    if a || b || c || d {
        return 0;
    }
    match x {
        1 => 10, 2 => 20, 3 => 30, 4 => 40, 5 => 50, _ => 60,
    }
}
"#;
        let flat_tree = parse_source(Language::Rust, "flat.rs", flat_src).unwrap();
        let flat_fn = flat_tree.root_node().named_child(0).unwrap();
        let flat_stats = compute_complexity(flat_fn, flat_src.as_bytes());
        assert!(flat_stats.cognitive <= 4);

        let deep_src = r#"
fn nested(n: i32) -> i32 {
    let mut s = 0;
    for i in 0..n { if i > 1 { for j in 0..i { if j % 2 == 0 { s += j; } } } }
    s
}
"#;
        let deep_tree = parse_source(Language::Rust, "deep.rs", deep_src).unwrap();
        let deep_fn = deep_tree.root_node().named_child(0).unwrap();
        let deep_stats = compute_complexity(deep_fn, deep_src.as_bytes());
        assert!(deep_stats.cognitive >= 10);
    }
}
