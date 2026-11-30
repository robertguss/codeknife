//! AST extraction helpers for Python classes, functions, imports, params, and stdlib detection.

use std::collections::HashSet;

use codeknife_core::model::{ItemKind, Language, ParamInfo, Visibility};
use tree_sitter::Node;

use crate::common::FnRange;
use crate::shared_extract::{
    ExtractedAcc, RefDialect, RefSink, TestBodyRequest, analyze_test_body,
    body_mutates_receiver_field, collect_refs_and_fields, detect_wrapper, populate_fn_body,
};
use crate::types::{ExtractedImport, ExtractedItem};

const PY_DIALECT: RefDialect<'_> = RefDialect {
    call_kind: "call",
    field_kind: "attribute",
    obj_field: "object",
    prop_field: "attribute",
    self_ident: Some("self"),
};

pub struct PyExtractor<'a> {
    pub src: &'a [u8],
    pub is_test_file: bool,
    pub acc: &'a mut ExtractedAcc,
}

impl PyExtractor<'_> {
    pub fn visit_block(&mut self, parent: Node<'_>, owner_class: Option<&str>) {
        let mut cursor = parent.walk();
        for node in parent.named_children(&mut cursor) {
            match node.kind() {
                "import_statement" | "import_from_statement" => self.extract_import(node),
                "class_definition" => self.extract_class(node),
                "function_definition" => self.extract_fn(node, owner_class, false),
                "decorated_definition" => self.visit_decorated(node, owner_class),
                _ => {}
            }
        }
    }

    fn visit_decorated(&mut self, node: Node<'_>, owner_class: Option<&str>) {
        let is_async = node
            .utf8_text(self.src)
            .is_ok_and(|t| t.contains("async def "));
        let mut dc = node.walk();
        for ch in node.named_children(&mut dc) {
            if ch.kind() == "function_definition" {
                self.extract_fn(ch, owner_class, is_async);
            } else if ch.kind() == "class_definition" {
                self.extract_class(ch);
            }
        }
    }

    fn extract_import(&mut self, node: Node<'_>) {
        let line = node.start_position().row + 1;
        let Ok(txt) = node.utf8_text(self.src) else {
            return;
        };
        let t = txt.trim();
        if let Some(rest) = t.strip_prefix("from ") {
            if let Some((mod_path, names_part)) = rest.split_once(" import ") {
                self.push_py_from_import(mod_path.trim(), names_part.trim(), line);
            }
        } else if let Some(rest) = t.strip_prefix("import ") {
            for part in rest.split(',') {
                let mod_name = part.split_whitespace().next().unwrap_or("").to_string();
                let root_pkg = mod_name.split('.').next().unwrap_or("");
                if !mod_name.is_empty() {
                    let is_external = !is_python_stdlib(root_pkg);
                    self.acc.imports.push(ExtractedImport {
                        raw_path: mod_name,
                        line,
                        is_external,
                    });
                }
            }
        }
    }

    fn push_py_from_import(&mut self, mod_path: &str, names_part: &str, line: usize) {
        if !mod_path.is_empty() && mod_path.chars().all(|c| c == '.') {
            for sym in parse_py_import_names(names_part) {
                self.acc.imports.push(ExtractedImport {
                    raw_path: format!("{mod_path}{sym}"),
                    line,
                    is_external: false,
                });
            }
            return;
        }
        let root_pkg = mod_path
            .trim_start_matches('.')
            .split('.')
            .next()
            .unwrap_or("");
        let is_external = !mod_path.starts_with('.') && !is_python_stdlib(root_pkg);
        self.acc.imports.push(ExtractedImport {
            raw_path: mod_path.to_string(),
            line,
            is_external,
        });
    }

    fn extract_class(&mut self, node: Node<'_>) {
        let Some(name) = field_text(node, "name", self.src) else {
            return;
        };
        let vis = py_visibility(&name, false);
        let mut fields = Vec::new();
        if let Some(body) = node.child_by_field_name("body") {
            let prev_len = self.acc.items.len();
            self.visit_block(body, Some(&name));
            fields = self.collect_class_fields((body, node), &name, prev_len);
        }
        self.acc.items.push(
            ExtractedItem::decl(ItemKind::Class, name, vis, node)
                .with_fields(fields)
                .with_test(self.is_test_file),
        );
    }

    fn collect_class_fields(
        &mut self,
        (body, class_node): (Node<'_>, Node<'_>),
        owner: &str,
        prev_len: usize,
    ) -> Vec<String> {
        let mut fset = HashSet::new();
        let mut fields = Vec::new();
        for (fname, attr_node) in typed_class_attrs(body, self.src) {
            if fset.insert(fname.clone()) {
                fields.push(fname.clone());
                self.push_py_field(attr_node, owner, fname);
            }
        }
        let accessed: Vec<String> = self.acc.items[prev_len..]
            .iter()
            .flat_map(|it| it.accessed_fields.iter().cloned())
            .collect();
        for af in accessed {
            if fset.insert(af.clone()) {
                fields.push(af.clone());
                self.push_py_field(class_node, owner, af);
            }
        }
        fields
    }

    fn push_py_field(&mut self, node: Node<'_>, owner: &str, fname: String) {
        let fvis = py_visibility(&fname, false);
        self.acc.items.push(
            ExtractedItem::decl(ItemKind::Field, fname, fvis, node)
                .with_owner(Some(owner))
                .with_test(self.is_test_file),
        );
    }

    fn extract_fn(&mut self, node: Node<'_>, owner_class: Option<&str>, async_hint: bool) {
        let Some(name) = field_text(node, "name", self.src) else {
            return;
        };
        let is_test_fn = name.starts_with("test_")
            && (self.is_test_file || owner_class.is_some_and(|c| c.starts_with("Test")));
        let item_idx = self.acc.items.len();
        let kind = py_fn_kind(is_test_fn, owner_class);
        let mut item = ExtractedItem::decl(kind, name.clone(), py_visibility(&name, true), node)
            .with_owner(owner_class)
            .with_test(is_test_fn || self.is_test_file);
        item.is_async = async_hint || has_async_prefix(node, self.src);
        item.is_entrypoint = name == "main";
        item.params = extract_py_params(node, self.src);
        if let Some(body) = node.child_by_field_name("body") {
            self.scan_py_body(body, &mut item, (item_idx, owner_class));
        }
        self.acc.fn_ranges.push(FnRange {
            start_line: item.start_line,
            end_line: item.end_line,
            name,
        });
        self.acc.items.push(item);
    }

    fn scan_py_body(
        &mut self,
        body: Node<'_>,
        item: &mut ExtractedItem,
        (item_idx, owner_class): (usize, Option<&str>),
    ) {
        let is_test_fn = item.kind == ItemKind::Test;
        populate_fn_body(item, body, self.src);
        let mut sink = RefSink {
            src: self.src,
            item_idx,
            in_test: is_test_fn || self.is_test_file,
            accessed_fields: &mut item.accessed_fields,
            refs: &mut self.acc.references,
        };
        collect_refs_and_fields(&PY_DIALECT, body, &mut sink);
        item.wrapper_target = detect_wrapper(body, self.src, owner_class, "self.");
        if owner_class.is_some() {
            item.is_mutating_method = body_mutates_receiver_field(body, self.src, "self.");
        }
        if is_test_fn {
            self.acc.tests.push(analyze_test_body(TestBodyRequest {
                node: body,
                src: self.src,
                item_idx,
                name: item.name.clone(),
                lang: Language::Python,
            }));
        }
    }
}

fn typed_class_attrs<'a>(body: Node<'a>, src: &[u8]) -> Vec<(String, Node<'a>)> {
    let mut out = Vec::new();
    let mut cursor = body.walk();
    for stmt in body.named_children(&mut cursor) {
        let assign = if stmt.kind() == "expression_statement" {
            stmt.named_child(0)
        } else {
            Some(stmt)
        };
        let Some(a) = assign.filter(|n| n.kind() == "assignment") else {
            continue;
        };
        if a.child_by_field_name("type").is_none() {
            continue;
        }
        if let Some(lhs) = a
            .child_by_field_name("left")
            .filter(|n| n.kind() == "identifier")
            && let Ok(fname) = lhs.utf8_text(src)
        {
            out.push((fname.to_string(), a));
        }
    }
    out
}

fn parse_py_import_names(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in raw.lines() {
        let no_comment = line.split('#').next().unwrap_or("");
        let clean = no_comment.replace(['(', ')'], " ");
        for part in clean.split(',') {
            let name = part.split(" as ").next().unwrap_or("").trim();
            if !name.is_empty() && name != "*" {
                out.push(name.to_string());
            }
        }
    }
    out
}

fn py_fn_kind(is_test_fn: bool, owner_class: Option<&str>) -> ItemKind {
    if is_test_fn {
        ItemKind::Test
    } else if owner_class.is_some() {
        ItemKind::Method
    } else {
        ItemKind::Function
    }
}

fn py_visibility(name: &str, allow_dunder: bool) -> Visibility {
    let is_private = if allow_dunder {
        name.starts_with('_') && !name.starts_with("__")
    } else {
        name.starts_with('_')
    };
    if is_private {
        Visibility::Private
    } else {
        Visibility::Public
    }
}

fn has_async_prefix(node: Node<'_>, src: &[u8]) -> bool {
    node.utf8_text(src)
        .is_ok_and(|t| t.trim_start().starts_with("async "))
}

fn field_text(node: Node<'_>, field: &str, src: &[u8]) -> Option<String> {
    node.child_by_field_name(field)?
        .utf8_text(src)
        .ok()
        .map(str::to_string)
}

fn extract_py_params(node: Node<'_>, src: &[u8]) -> Vec<ParamInfo> {
    let Some(plist) = node.child_by_field_name("parameters") else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut cursor = plist.walk();
    for p in plist.named_children(&mut cursor) {
        let raw = p.utf8_text(src).unwrap_or("").trim();
        if raw == "self" || raw == "cls" || raw.is_empty() {
            continue;
        }
        let name = raw
            .split(':')
            .next()
            .unwrap_or(raw)
            .split('=')
            .next()
            .unwrap_or(raw)
            .trim_start_matches('*')
            .trim()
            .to_string();
        let ty = raw
            .split_once(':')
            .map(|(_, t)| t.split('=').next().unwrap_or(t).trim().to_string());
        let is_bool = ty.as_deref() == Some("bool");
        out.push(ParamInfo { name, ty, is_bool });
    }
    out
}

fn is_python_stdlib(pkg: &str) -> bool {
    matches!(
        pkg,
        "os" | "sys"
            | "re"
            | "json"
            | "math"
            | "time"
            | "datetime"
            | "pathlib"
            | "typing"
            | "collections"
            | "itertools"
            | "functools"
            | "dataclasses"
            | "enum"
            | "abc"
            | "asyncio"
            | "subprocess"
            | "logging"
            | "unittest"
            | "io"
            | "csv"
            | "hashlib"
            | "secrets"
            | "uuid"
            | "random"
            | "tempfile"
            | "shutil"
            | "copy"
            | "contextlib"
            | "urllib"
            | "http"
            | "sqlite3"
            | "argparse"
            | "__future__"
    )
}
