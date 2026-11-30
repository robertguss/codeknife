//! Rust function-body ref/field scanning, macro call parsing, wrapper detection, and param extraction.

use std::collections::HashSet;

use codeknife_core::model::{ParamInfo, RefKind};
use tree_sitter::Node;

use crate::shared_extract::RefSink;
use crate::types::ExtractedRef;

pub(super) fn collect_rust_refs_and_fields(body: Node<'_>, sink: &mut RefSink<'_>) {
    let mut stack = vec![body];
    while let Some(n) = stack.pop() {
        inspect_rust_body_node(n, sink);
        let mut cursor = n.walk();
        for c in n.children(&mut cursor) {
            stack.push(c);
        }
    }
}

fn inspect_rust_body_node(n: Node<'_>, sink: &mut RefSink<'_>) {
    let kind = n.kind();
    let line = n.start_position().row + 1;
    if kind == "call_expression"
        && let Some(func) = n.child_by_field_name("function")
        && let Ok(txt) = func.utf8_text(sink.src)
    {
        let (qual, name) = split_rust_call(txt);
        if !name.is_empty() {
            sink.refs.push(ExtractedRef {
                from_item_idx: Some(sink.item_idx),
                target_name: name,
                qualifier: qual,
                kind: RefKind::Call,
                line,
                in_test: sink.in_test,
            });
        }
    } else if kind == "macro_invocation" {
        collect_macro_calls(n, sink);
    } else if kind == "field_expression" {
        record_rust_field_expr(n, line, sink);
    }
}

fn record_rust_field_expr(n: Node<'_>, line: usize, sink: &mut RefSink<'_>) {
    let (Some(val), Some(fld)) = (
        n.child_by_field_name("value"),
        n.child_by_field_name("field"),
    ) else {
        return;
    };
    let (Ok(v_txt), Ok(f_txt)) = (val.utf8_text(sink.src), fld.utf8_text(sink.src)) else {
        return;
    };
    sink.record_field_access(Some("self"), v_txt, f_txt, line);
}

fn collect_macro_calls(macro_node: Node<'_>, sink: &mut RefSink<'_>) {
    let line = macro_node.start_position().row + 1;
    let Ok(txt) = macro_node.utf8_text(sink.src) else {
        return;
    };
    let bytes = txt.as_bytes();
    for (idx, &b) in bytes.iter().enumerate() {
        if b == b'('
            && let Some(raw) = ident_slice_before_paren(txt, bytes, idx)
        {
            push_macro_call_ref(raw, line, sink);
        }
    }
}

fn ident_slice_before_paren<'a>(txt: &'a str, bytes: &[u8], paren_idx: usize) -> Option<&'a str> {
    if paren_idx == 0 {
        return None;
    }
    let mut s = paren_idx;
    while s > 0
        && (bytes[s - 1].is_ascii_alphanumeric() || bytes[s - 1] == b'_' || bytes[s - 1] == b':')
    {
        s -= 1;
    }
    (s < paren_idx).then(|| &txt[s..paren_idx])
}

fn push_macro_call_ref(raw: &str, line: usize, sink: &mut RefSink<'_>) {
    let (qual, name) = split_rust_call(raw);
    if !name.is_empty() && !matches!(name.as_str(), "if" | "for" | "while" | "match") {
        sink.refs.push(ExtractedRef {
            from_item_idx: Some(sink.item_idx),
            target_name: name,
            qualifier: qual,
            kind: RefKind::Call,
            line,
            in_test: sink.in_test,
        });
    }
}

pub(super) fn extract_rust_params(node: Node<'_>, src: &[u8]) -> Vec<ParamInfo> {
    let Some(plist) = node.child_by_field_name("parameters") else {
        return Vec::new();
    };
    let mut params = Vec::new();
    let mut cursor = plist.walk();
    for c in plist.named_children(&mut cursor) {
        if c.kind() == "parameter" {
            let name = c
                .child_by_field_name("pattern")
                .and_then(|p| p.utf8_text(src).ok())
                .unwrap_or("_")
                .to_string();
            let ty = c
                .child_by_field_name("type")
                .and_then(|t| t.utf8_text(src).ok())
                .map(str::to_string);
            let is_bool = ty.as_deref().is_some_and(|t| t.trim() == "bool");
            params.push(ParamInfo { name, ty, is_bool });
        }
    }
    params
}

pub(super) fn collect_mod_decls(parent: Node<'_>, src: &[u8]) -> HashSet<String> {
    let mut mods = HashSet::new();
    let mut cursor = parent.walk();
    for ch in parent.children(&mut cursor) {
        if ch.kind() == "mod_item"
            && let Some(n) = ch.child_by_field_name("name")
            && let Ok(name) = n.utf8_text(src)
        {
            mods.insert(name.to_string());
        }
    }
    mods
}

fn split_rust_call(raw: &str) -> (Option<String>, String) {
    let clean = raw.trim();
    if let Some((recv, method)) = clean.rsplit_once('.') {
        return (Some(recv.trim().to_string()), strip_generics(method));
    }
    if let Some((q, name)) = clean.rsplit_once("::") {
        return (Some(q.trim().to_string()), strip_generics(name));
    }
    (None, strip_generics(clean))
}

fn strip_generics(s: &str) -> String {
    s.split('<').next().unwrap_or(s).trim().to_string()
}
