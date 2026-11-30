//! AST extraction helpers for Go types, structs, methods, functions, and wrappers.

use codeknife_core::model::{ItemKind, Language, ParamInfo, Visibility};
use tree_sitter::Node;

use crate::common::FnRange;
use crate::shared_extract::{
    ExtractedAcc, RefDialect, RefSink, TestBodyRequest, analyze_test_body,
    body_mutates_receiver_field, collect_refs_and_fields, detect_wrapper, populate_fn_body,
};
use crate::types::{ExtractedImport, ExtractedItem};

pub struct GoExtractor<'a> {
    pub src: &'a [u8],
    pub mod_prefix: &'a str,
    pub is_test_file: bool,
    pub acc: &'a mut ExtractedAcc,
}

impl GoExtractor<'_> {
    pub fn visit_top(&mut self, root: Node<'_>) {
        let mut cursor = root.walk();
        for node in root.named_children(&mut cursor) {
            match node.kind() {
                "import_declaration" => self.extract_imports(node),
                "const_declaration" => self.extract_consts(node),
                "type_declaration" => self.extract_types(node),
                "function_declaration" => self.extract_fn(node, None, None),
                "method_declaration" => self.extract_method(node),
                _ => {}
            }
        }
    }

    fn extract_imports(&mut self, node: Node<'_>) {
        let mut stack = vec![node];
        while let Some(n) = stack.pop() {
            if n.kind() == "import_spec"
                && let Some(raw) = field_text(n, "path", self.src)
            {
                let spec = raw.trim_matches('"').to_string();
                let is_internal =
                    spec == self.mod_prefix || spec.starts_with(&format!("{}/", self.mod_prefix));
                let is_external = !is_internal && spec.contains('.');
                self.acc.imports.push(ExtractedImport {
                    raw_path: spec,
                    line: n.start_position().row + 1,
                    is_external,
                });
            }
            let mut cursor = n.walk();
            for c in n.children(&mut cursor) {
                stack.push(c);
            }
        }
    }

    fn extract_consts(&mut self, node: Node<'_>) {
        let mut cursor = node.walk();
        for spec in node.named_children(&mut cursor) {
            if spec.kind() != "const_spec" {
                continue;
            }
            let mut nc = spec.walk();
            for n in spec.children_by_field_name("name", &mut nc) {
                if let Ok(name) = n.utf8_text(self.src) {
                    let vis = go_visibility(name);
                    self.acc.items.push(
                        ExtractedItem::decl(ItemKind::Const, name.to_string(), vis, spec)
                            .with_test(self.is_test_file),
                    );
                }
            }
        }
    }

    fn extract_types(&mut self, node: Node<'_>) {
        let mut cursor = node.walk();
        for spec in node.named_children(&mut cursor) {
            if spec.kind() != "type_spec" {
                continue;
            }
            let Some(name) = field_text(spec, "name", self.src) else {
                continue;
            };
            let mut fields = Vec::new();
            let kind = self.inspect_type_spec(spec, &name, &mut fields);
            let vis = go_visibility(&name);
            self.acc.items.push(
                ExtractedItem::decl(kind, name, vis, spec)
                    .with_fields(fields)
                    .with_test(self.is_test_file),
            );
        }
    }

    fn inspect_type_spec(
        &mut self,
        spec: Node<'_>,
        owner: &str,
        fields: &mut Vec<String>,
    ) -> ItemKind {
        let Some(ty) = spec.child_by_field_name("type") else {
            return ItemKind::Struct;
        };
        if ty.kind() == "interface_type" {
            return ItemKind::Interface;
        }
        if ty.kind() == "struct_type" {
            self.collect_struct_fields(ty, owner, fields);
        }
        ItemKind::Struct
    }

    fn collect_struct_fields(
        &mut self,
        struct_node: Node<'_>,
        owner: &str,
        fields: &mut Vec<String>,
    ) {
        let mut stack = vec![struct_node];
        while let Some(n) = stack.pop() {
            if n.kind() == "field_declaration"
                && let Some(fname) = field_text(n, "name", self.src)
            {
                fields.push(fname.clone());
                let fvis = go_visibility(&fname);
                self.acc.items.push(
                    ExtractedItem::decl(ItemKind::Field, fname, fvis, n)
                        .with_owner(Some(owner))
                        .with_test(self.is_test_file),
                );
            }
            let mut cursor = n.walk();
            for c in n.children(&mut cursor) {
                stack.push(c);
            }
        }
    }

    fn extract_method(&mut self, node: Node<'_>) {
        let (recv_var, recv_ty, is_ptr) = node
            .child_by_field_name("receiver")
            .map(|r| parse_go_receiver(r, self.src))
            .unwrap_or((None, None, false));
        let recv_info = recv_var.as_deref().map(|v| (v, is_ptr));
        self.extract_fn(node, recv_ty.as_deref(), recv_info);
    }

    fn extract_fn(&mut self, node: Node<'_>, owner: Option<&str>, recv_info: Option<(&str, bool)>) {
        let Some(name) = field_text(node, "name", self.src) else {
            return;
        };
        let is_test_fn = self.is_test_file && name.starts_with("Test");
        let item_idx = self.acc.items.len();
        let kind = go_fn_kind(is_test_fn, owner);
        let vis = go_visibility(&name);
        let mut item = ExtractedItem::decl(kind, name.clone(), vis, node)
            .with_owner(owner)
            .with_test(is_test_fn || self.is_test_file);
        item.is_entrypoint = name == "main" && owner.is_none();
        item.params = extract_go_params(node, self.src);
        if let Some(body) = node.child_by_field_name("body") {
            let (recv_var, is_ptr) = recv_info.map_or((None, false), |(v, p)| (Some(v), p));
            self.populate_go_body(body, &mut item, (item_idx, owner, recv_var, is_ptr));
        }
        self.acc.fn_ranges.push(FnRange {
            start_line: item.start_line,
            end_line: item.end_line,
            name,
        });
        self.acc.items.push(item);
    }

    fn populate_go_body(
        &mut self,
        body: Node<'_>,
        item: &mut ExtractedItem,
        (item_idx, owner, recv_var, is_ptr): (usize, Option<&str>, Option<&str>, bool),
    ) {
        let is_test_fn = item.kind == ItemKind::Test;
        populate_fn_body(item, body, self.src);
        let dialect = RefDialect {
            call_kind: "call_expression",
            field_kind: "selector_expression",
            obj_field: "operand",
            prop_field: "field",
            self_ident: recv_var,
        };
        let mut sink = RefSink {
            src: self.src,
            item_idx,
            in_test: is_test_fn || self.is_test_file,
            accessed_fields: &mut item.accessed_fields,
            refs: &mut self.acc.references,
        };
        collect_refs_and_fields(&dialect, body, &mut sink);
        let prefix = recv_var.map(|rv| format!("{rv}."));
        item.wrapper_target =
            detect_wrapper(body, self.src, owner, prefix.as_deref().unwrap_or(""));
        if is_ptr && let Some(ref pfx) = prefix {
            item.is_mutating_method = body_mutates_receiver_field(body, self.src, pfx);
        }
        if is_test_fn {
            self.acc.tests.push(analyze_test_body(TestBodyRequest {
                node: body,
                src: self.src,
                item_idx,
                name: item.name.clone(),
                lang: Language::Go,
            }));
        }
    }
}

fn go_fn_kind(is_test_fn: bool, owner: Option<&str>) -> ItemKind {
    if is_test_fn {
        ItemKind::Test
    } else if owner.is_some() {
        ItemKind::Method
    } else {
        ItemKind::Function
    }
}

fn field_text(node: Node<'_>, field: &str, src: &[u8]) -> Option<String> {
    node.child_by_field_name(field)?
        .utf8_text(src)
        .ok()
        .map(str::to_string)
}

fn go_visibility(name: &str) -> Visibility {
    if name.chars().next().is_some_and(|c| c.is_ascii_uppercase()) {
        Visibility::Public
    } else {
        Visibility::Module
    }
}

fn parse_go_receiver(recv: Node<'_>, src: &[u8]) -> (Option<String>, Option<String>, bool) {
    let mut cursor = recv.walk();
    for p in recv.named_children(&mut cursor) {
        if p.kind() == "parameter_declaration" {
            let var = field_text(p, "name", src);
            let raw_ty = field_text(p, "type", src);
            let is_ptr = raw_ty
                .as_deref()
                .is_some_and(|s| s.trim_start().starts_with('*'));
            let ty = raw_ty.map(|s| s.trim_start_matches('*').trim().to_string());
            return (var, ty, is_ptr);
        }
    }
    (None, None, false)
}

fn extract_go_params(node: Node<'_>, src: &[u8]) -> Vec<ParamInfo> {
    let Some(plist) = node.child_by_field_name("parameters") else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut cursor = plist.walk();
    for p in plist.named_children(&mut cursor) {
        if p.kind() != "parameter_declaration" {
            continue;
        }
        let ty = field_text(p, "type", src);
        let is_bool = ty.as_deref() == Some("bool");
        let mut nc = p.walk();
        let names: Vec<String> = p
            .children_by_field_name("name", &mut nc)
            .filter_map(|n| n.utf8_text(src).ok().map(str::to_string))
            .collect();
        if names.is_empty() && ty.is_some() {
            out.push(ParamInfo {
                name: "_".into(),
                ty,
                is_bool,
            });
        } else {
            for name in names {
                out.push(ParamInfo {
                    name,
                    ty: ty.clone(),
                    is_bool,
                });
            }
        }
    }
    out
}
