//! Shared helpers for manifest discovery, wrapper detection, call/field scanning, and file assembly.

use std::collections::HashSet;
use std::path::Path;

use codeknife_core::model::RefKind;
use ignore::WalkBuilder;
use tree_sitter::Node;

use crate::common::{
    FnRange, body_hash, compute_complexity, extract_comments_and_suppressions,
    extract_statement_blocks, normalize_ast_tokens, scan_string_boundaries,
};
pub use crate::mutants_extract::collect_ast_mutations;
pub use crate::test_extract::{
    TestBodyRequest, analyze_test_body, contains_ident, detect_guarded_params,
};
use crate::types::{
    ExtractedFile, ExtractedImport, ExtractedItem, ExtractedRef, ExtractedTest, ExtractedWrapper,
    ParseContext,
};

/// Populates complexity metrics, normalized tokens, clone blocks, guarded params, and body hash.
pub fn populate_fn_body(item: &mut ExtractedItem, body: Node<'_>, src: &[u8]) {
    let param_names: Vec<String> = item.params.iter().map(|p| p.name.clone()).collect();
    let bound_vars: HashSet<String> = param_names.iter().cloned().collect();
    let stats = compute_complexity(body, src);
    item.cyclomatic = stats.cyclomatic.max(1);
    item.cognitive = stats.cognitive;
    item.max_nesting = stats.max_nesting;
    item.ast_node_count = stats.ast_node_count;
    item.norm_tokens = normalize_ast_tokens(body, src, &bound_vars);
    item.statement_blocks = extract_statement_blocks(body, src, &bound_vars);
    item.guarded_params = detect_guarded_params(body, src, &param_names);
    item.body_sha256 = body.utf8_text(src).map(body_hash).unwrap_or_default();
}

/// Module metadata computed by a language adapter for one parsed file.
pub struct FileMeta {
    pub module_qual: String,
    pub module_name: String,
    pub module_dir: String,
    pub is_test_file: bool,
    pub is_entry_file: bool,
}

/// Accumulated AST declarations, imports, calls, and tests populated by an extractor.
#[derive(Default)]
pub struct ExtractedAcc {
    pub items: Vec<ExtractedItem>,
    pub imports: Vec<ExtractedImport>,
    pub references: Vec<ExtractedRef>,
    pub tests: Vec<ExtractedTest>,
    pub fn_ranges: Vec<FnRange>,
}

/// Finalizes comments, suppressions, and boundary contracts into a complete `ExtractedFile`.
#[must_use]
pub fn finish_extracted_file(
    ctx: &ParseContext<'_>,
    meta: FileMeta,
    acc: ExtractedAcc,
) -> ExtractedFile {
    let (comments, suppressions) =
        extract_comments_and_suppressions(ctx.tree, ctx.source, ctx.file_id, &acc.fn_ranges);
    let contracts = scan_string_boundaries(ctx.tree, ctx.source, ctx.file_id, &acc.fn_ranges);
    ExtractedFile {
        module_qual: meta.module_qual,
        module_name: meta.module_name,
        module_dir: meta.module_dir,
        is_test_file: meta.is_test_file,
        is_entry_file: meta.is_entry_file,
        items: acc.items,
        imports: acc.imports,
        references: acc.references,
        comments,
        suppressions,
        contracts,
        tests: acc.tests,
    }
}

/// Parameterizes AST call/field reference extraction across TS, Python, and Go.
pub struct RefDialect<'a> {
    pub call_kind: &'a str,
    pub field_kind: &'a str,
    pub obj_field: &'a str,
    pub prop_field: &'a str,
    pub self_ident: Option<&'a str>,
}

/// Mutable sink populated while scanning a function body for calls and field accesses.
pub struct RefSink<'a> {
    pub src: &'a [u8],
    pub item_idx: usize,
    pub in_test: bool,
    pub accessed_fields: &'a mut Vec<String>,
    pub refs: &'a mut Vec<ExtractedRef>,
}

impl RefSink<'_> {
    pub fn record_field_access(
        &mut self,
        self_ident: Option<&str>,
        obj_txt: &str,
        prop_txt: &str,
        line: usize,
    ) {
        if self_ident == Some(obj_txt) {
            if !self.accessed_fields.iter().any(|f| f == prop_txt) {
                self.accessed_fields.push(prop_txt.to_string());
            }
        } else {
            self.refs.push(ExtractedRef {
                from_item_idx: Some(self.item_idx),
                target_name: prop_txt.to_string(),
                qualifier: Some(obj_txt.to_string()),
                kind: RefKind::FieldRead,
                line,
                in_test: self.in_test,
            });
        }
    }
}

/// Scans `body` using `dialect` and records calls and field reads into `sink`.
pub fn collect_refs_and_fields(dialect: &RefDialect<'_>, body: Node<'_>, sink: &mut RefSink<'_>) {
    let mut stack = vec![body];
    while let Some(node) = stack.pop() {
        record_ref_node(dialect, node, sink);
        let mut cursor = node.walk();
        for c in node.children(&mut cursor) {
            stack.push(c);
        }
    }
}

fn record_ref_node(dialect: &RefDialect<'_>, node: Node<'_>, sink: &mut RefSink<'_>) {
    let kind = node.kind();
    let line = node.start_position().row + 1;
    if kind == dialect.call_kind
        && let Some(func) = node.child_by_field_name("function")
        && let Ok(txt) = func.utf8_text(sink.src)
    {
        push_call_ref(txt, line, sink);
    } else if kind == dialect.field_kind
        && !is_call_function_node(node, dialect.call_kind)
        && let (Some(obj), Some(prop)) = (
            node.child_by_field_name(dialect.obj_field),
            node.child_by_field_name(dialect.prop_field),
        )
        && let (Ok(o_txt), Ok(p_txt)) = (obj.utf8_text(sink.src), prop.utf8_text(sink.src))
    {
        sink.record_field_access(dialect.self_ident, o_txt, p_txt, line);
    }
}

fn is_call_function_node(node: Node<'_>, call_kind: &str) -> bool {
    node.parent().is_some_and(|parent| {
        parent.kind() == call_kind
            && parent
                .child_by_field_name("function")
                .is_some_and(|f| f.id() == node.id())
    })
}

fn push_call_ref(txt: &str, line: usize, sink: &mut RefSink<'_>) {
    let (qual, name) = if let Some((l, r)) = txt.rsplit_once('.') {
        (Some(l.trim().to_string()), r.trim().to_string())
    } else {
        (None, txt.trim().to_string())
    };
    sink.refs.push(ExtractedRef {
        from_item_idx: Some(sink.item_idx),
        target_name: name,
        qualifier: qual,
        kind: RefKind::Call,
        line,
        in_test: sink.in_test,
    });
}

/// Walks `root` looking for manifest files matching `filename` (skipping vendor/build dirs).
pub fn find_manifest_dirs(root: &Path, filename: &str) -> Vec<std::path::PathBuf> {
    let mut dirs = Vec::new();
    let walker = WalkBuilder::new(root)
        .hidden(true)
        .git_ignore(true)
        .filter_entry(|entry| {
            let name = entry.file_name().to_string_lossy();
            !matches!(
                name.as_ref(),
                "target"
                    | "node_modules"
                    | ".git"
                    | "vendor"
                    | "dist"
                    | "build"
                    | ".venv"
                    | "__pycache__"
            )
        })
        .build();
    for entry in walker.flatten() {
        if entry.file_type().is_some_and(|ft| ft.is_file())
            && entry.file_name() == filename
            && let Some(parent) = entry.path().parent()
        {
            dirs.push(parent.to_path_buf());
        }
    }
    dirs.sort();
    dirs
}

/// Detects single-statement field-accessor or direct-forwarder wrappers across all languages.
#[must_use]
pub fn detect_wrapper(
    body: Node<'_>,
    src: &[u8],
    owner: Option<&str>,
    self_prefix: &str,
) -> Option<ExtractedWrapper> {
    let expr = single_return_expr(body, src)?;
    if let Some(o) = owner {
        let mutable = expr.starts_with("&mut ");
        let trimmed = expr.trim_start_matches("&mut ").trim_start_matches('&');
        if let Some(fld) = trimmed.strip_prefix(self_prefix)
            && !fld.is_empty()
            && fld.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        {
            return Some(ExtractedWrapper::FieldAccessor {
                owner_name: o.to_string(),
                field_name: fld.to_string(),
                mutable,
            });
        }
    }
    forwarder_target(expr)
}

fn single_return_expr<'a>(body: Node<'_>, src: &'a [u8]) -> Option<&'a str> {
    let mut cursor = body.walk();
    let stmts: Vec<Node<'_>> = body
        .named_children(&mut cursor)
        .filter(|c| !c.kind().contains("comment") && c.kind() != "statement_list")
        .collect();
    if stmts.len() != 1 {
        return None;
    }
    let raw = stmts[0]
        .utf8_text(src)
        .ok()?
        .trim()
        .trim_end_matches(';')
        .trim();
    Some(raw.strip_prefix("return ").unwrap_or(raw).trim())
}

fn forwarder_target(expr: &str) -> Option<ExtractedWrapper> {
    if !expr.ends_with(')') || expr.contains('\n') {
        return None;
    }
    let callee = expr.split('(').next()?.trim();
    if !callee
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | ':'))
    {
        return None;
    }
    let name = callee
        .rsplit(['.', ':'])
        .find(|seg| !seg.is_empty())
        .unwrap_or("")
        .trim();
    if !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return Some(ExtractedWrapper::Forwarder {
            target_name: name.to_string(),
        });
    }
    None
}

/// Returns `true` when `body` mutates a field on the receiver (`self.` / `this.` / `<recv>.`).
#[must_use]
pub fn body_mutates_receiver_field(body: Node<'_>, src: &[u8], self_prefix: &str) -> bool {
    if self_prefix.is_empty() {
        return false;
    }
    let mut stack = vec![body];
    while let Some(n) = stack.pop() {
        if is_receiver_field_mutation(n, src, self_prefix) {
            return true;
        }
        let mut cursor = n.walk();
        for c in n.children(&mut cursor) {
            stack.push(c);
        }
    }
    false
}

fn is_receiver_field_mutation(n: Node<'_>, src: &[u8], self_prefix: &str) -> bool {
    let lhs = match n.kind() {
        "assignment_expression"
        | "augmented_assignment_expression"
        | "assignment"
        | "augmented_assignment"
        | "assignment_statement" => n.child_by_field_name("left"),
        "update_expression" | "inc_statement" => n
            .child_by_field_name("argument")
            .or_else(|| n.named_child(0)),
        _ => None,
    };
    lhs.and_then(|l| l.utf8_text(src).ok())
        .is_some_and(|t| t.trim_start().starts_with(self_prefix))
}
