//! AST extraction helpers for TypeScript and JavaScript modules, classes, functions, and tests.

use std::path::Path;

use codeknife_core::model::{ItemKind, Language, ParamInfo, Visibility};
use tree_sitter::Node;

use crate::common::{FnRange, compute_complexity};
use crate::shared_extract::{
    ExtractedAcc, RefDialect, RefSink, TestBodyRequest, analyze_test_body,
    body_mutates_receiver_field, collect_refs_and_fields, detect_wrapper, populate_fn_body,
};
use crate::types::{ExtractedImport, ExtractedItem, PackageRoot};

use super::tsconfig::resolve_ts_alias;

const TS_DIALECT: RefDialect<'_> = RefDialect {
    call_kind: "call_expression",
    field_kind: "member_expression",
    obj_field: "object",
    prop_field: "property",
    self_ident: Some("this"),
};

pub struct TsExtractor<'a> {
    pub root: &'a Path,
    pub package: Option<&'a PackageRoot>,
    pub src: &'a [u8],
    pub lang: Language,
    pub is_test_file: bool,
    pub acc: &'a mut ExtractedAcc,
}

impl TsExtractor<'_> {
    pub fn visit_top_level(&mut self, root: Node<'_>, exported: bool) {
        let mut cursor = root.walk();
        for node in root.named_children(&mut cursor) {
            match node.kind() {
                "export_statement" => {
                    if node.child_by_field_name("source").is_some() {
                        self.extract_import(node);
                    }
                    match node.child_by_field_name("declaration") {
                        Some(decl) => self.handle_decl(decl, true),
                        None => self.visit_top_level(node, true),
                    }
                }
                "import_statement" => self.extract_import(node),
                _ => self.handle_decl(node, exported),
            }
        }
    }

    fn handle_decl(&mut self, node: Node<'_>, exported: bool) {
        let vis = if exported {
            Visibility::Public
        } else {
            Visibility::Private
        };
        match node.kind() {
            "function_declaration" => self.extract_function(node, None, vis),
            "class_declaration" => self.extract_class(node, vis),
            "interface_declaration" | "type_alias_declaration" => {
                self.extract_interface_or_type(node, vis)
            }
            "lexical_declaration" | "variable_declaration" => self.extract_var_fn(node, vis),
            "expression_statement" => self.scan_calls_for_tests_and_requires(node),
            _ => {}
        }
    }

    fn extract_import(&mut self, node: Node<'_>) {
        if let Some(src_node) = node.child_by_field_name("source")
            && let Ok(raw) = src_node.utf8_text(self.src)
        {
            let spec = raw.trim_matches(|c| c == '\'' || c == '"').to_string();
            self.push_ts_import(spec, node.start_position().row + 1);
        }
    }

    fn push_ts_import(&mut self, spec: String, line: usize) {
        if let Some(resolved) = resolve_ts_alias(self.root, self.package, &spec) {
            self.acc.imports.push(ExtractedImport {
                raw_path: resolved,
                line,
                is_external: false,
            });
            return;
        }
        let is_external =
            !spec.starts_with('.') && !spec.starts_with("@/") && !spec.starts_with("~/");
        self.acc.imports.push(ExtractedImport {
            raw_path: spec,
            line,
            is_external,
        });
    }

    fn extract_class(&mut self, node: Node<'_>, vis: Visibility) {
        let Some(name) = field_text(node, "name", self.src) else {
            return;
        };
        let mut fields = Vec::new();
        if let Some(body) = node.child_by_field_name("body") {
            self.extract_class_members(body, &name, &mut fields);
        }
        super::implements::extract_implements_refs(
            node,
            &name,
            &mut super::implements::ImplementsCtx {
                src: self.src,
                acc: self.acc,
                is_test_file: self.is_test_file,
            },
        );
        self.acc.items.push(
            ExtractedItem::decl(ItemKind::Class, name, vis, node)
                .with_fields(fields)
                .with_test(self.is_test_file),
        );
    }

    fn extract_class_members(&mut self, body: Node<'_>, owner: &str, fields: &mut Vec<String>) {
        let mut cursor = body.walk();
        for member in body.named_children(&mut cursor) {
            match member.kind() {
                "public_field_definition" | "field_definition" | "property_signature" => {
                    if let Some(fnm) = field_text(member, "name", self.src) {
                        let mvis = ts_member_visibility(member, &fnm, self.src);
                        fields.push(fnm.clone());
                        self.acc.items.push(
                            ExtractedItem::decl(ItemKind::Field, fnm, mvis, member)
                                .with_owner(Some(owner))
                                .with_test(self.is_test_file),
                        );
                    }
                }
                "method_definition" => {
                    if let Some(mname) = field_text(member, "name", self.src) {
                        let mvis = ts_member_visibility(member, &mname, self.src);
                        self.extract_fn_parts(member, mname, Some(owner), mvis);
                    }
                }
                _ => {}
            }
        }
    }

    fn extract_interface_or_type(&mut self, node: Node<'_>, vis: Visibility) {
        let Some(name) = field_text(node, "name", self.src) else {
            return;
        };
        let mut fields = Vec::new();
        if let Some(body) = node.child_by_field_name("body") {
            let mut cursor = body.walk();
            for prop in body.named_children(&mut cursor) {
                if prop.kind() == "property_signature"
                    && let Some(pnm) = field_text(prop, "name", self.src)
                {
                    fields.push(pnm);
                }
            }
        }
        let kind = if node.kind() == "interface_declaration" {
            ItemKind::Interface
        } else {
            ItemKind::Struct
        };
        self.acc.items.push(
            ExtractedItem::decl(kind, name, vis, node)
                .with_fields(fields)
                .with_test(self.is_test_file),
        );
    }

    fn extract_var_fn(&mut self, node: Node<'_>, vis: Visibility) {
        let mut cursor = node.walk();
        for decl in node.named_children(&mut cursor) {
            if decl.kind() == "variable_declarator"
                && let (Some(name_n), Some(val_n)) = (
                    decl.child_by_field_name("name"),
                    decl.child_by_field_name("value"),
                )
                && matches!(val_n.kind(), "arrow_function" | "function_expression")
                && let Ok(name) = name_n.utf8_text(self.src)
            {
                self.extract_fn_parts(val_n, name.to_string(), None, vis);
            }
        }
    }

    fn extract_function(&mut self, node: Node<'_>, owner: Option<&str>, vis: Visibility) {
        if let Some(name) = field_text(node, "name", self.src) {
            self.extract_fn_parts(node, name, owner, vis);
        }
    }

    fn extract_fn_parts(
        &mut self,
        node: Node<'_>,
        name: String,
        owner: Option<&str>,
        vis: Visibility,
    ) {
        let item_idx = self.acc.items.len();
        let kind = if owner.is_some() {
            ItemKind::Method
        } else {
            ItemKind::Function
        };
        let mut item = ExtractedItem::decl(kind, name.clone(), vis, node)
            .with_owner(owner)
            .with_test(self.is_test_file);
        item.is_async = node
            .utf8_text(self.src)
            .is_ok_and(|t| t.trim_start().starts_with("async "));
        item.params = extract_ts_params(node, self.src);
        if let Some(body) = node.child_by_field_name("body") {
            self.populate_ts_fn_body(body, &mut item, item_idx, owner);
        }
        self.acc.fn_ranges.push(FnRange {
            start_line: item.start_line,
            end_line: item.end_line,
            name,
        });
        self.acc.items.push(item);
    }

    fn populate_ts_fn_body(
        &mut self,
        body: Node<'_>,
        item: &mut ExtractedItem,
        item_idx: usize,
        owner: Option<&str>,
    ) {
        populate_fn_body(item, body, self.src);
        let mut sink = RefSink {
            src: self.src,
            item_idx,
            in_test: self.is_test_file,
            accessed_fields: &mut item.accessed_fields,
            refs: &mut self.acc.references,
        };
        collect_refs_and_fields(&TS_DIALECT, body, &mut sink);
        item.wrapper_target = detect_wrapper(body, self.src, owner, "this.");
        if owner.is_some() {
            item.is_mutating_method = body_mutates_receiver_field(body, self.src, "this.");
        }
    }

    fn scan_calls_for_tests_and_requires(&mut self, node: Node<'_>) {
        let mut stack = vec![node];
        while let Some(cur) = stack.pop() {
            if self.try_handle_special_call(cur) {
                continue;
            }
            let mut cursor = cur.walk();
            for c in cur.children(&mut cursor) {
                stack.push(c);
            }
        }
    }

    fn try_handle_special_call(&mut self, cur: Node<'_>) -> bool {
        if cur.kind() != "call_expression" {
            return false;
        }
        let Some(fname) = field_text(cur, "function", self.src) else {
            return false;
        };
        if fname == "require" {
            self.record_require_import(cur);
            return false;
        }
        if matches!(
            fname.as_str(),
            "it" | "test" | "it.only" | "test.only" | "it.concurrent"
        ) {
            return self.try_extract_js_test_case(cur);
        }
        false
    }

    fn record_require_import(&mut self, cur: Node<'_>) {
        if let Some(args) = cur.child_by_field_name("arguments")
            && let Some(first) = args.named_child(0)
            && let Ok(arg_txt) = first.utf8_text(self.src)
        {
            let spec = arg_txt.trim_matches(|c| c == '\'' || c == '"').to_string();
            self.push_ts_import(spec, cur.start_position().row + 1);
        }
    }

    fn try_extract_js_test_case(&mut self, cur: Node<'_>) -> bool {
        let Some(args) = cur.child_by_field_name("arguments") else {
            return false;
        };
        let Some(cb) = args.named_child(1) else {
            return false;
        };
        if !matches!(cb.kind(), "arrow_function" | "function_expression") {
            return false;
        }
        let test_name = args
            .named_child(0)
            .and_then(|n| n.utf8_text(self.src).ok())
            .map(|s| {
                s.trim_matches(|c| matches!(c, '\'' | '"' | '`'))
                    .to_string()
            })
            .unwrap_or_else(|| "test".into());
        let idx = self.acc.items.len();
        let stats = compute_complexity(cb, self.src);
        self.acc.tests.push(analyze_test_body(TestBodyRequest {
            node: cb,
            src: self.src,
            item_idx: idx,
            name: test_name.clone(),
            lang: self.lang,
        }));
        self.acc.items.push(
            ExtractedItem::decl(ItemKind::Test, test_name, Visibility::Private, cur)
                .with_complexity(stats)
                .with_test(true),
        );
        true
    }
}

fn ts_member_visibility(member: Node<'_>, name: &str, src: &[u8]) -> Visibility {
    if name.starts_with('#') {
        return Visibility::Private;
    }
    let mut cursor = member.walk();
    for ch in member.children(&mut cursor) {
        if ch.kind() == "accessibility_modifier"
            && matches!(ch.utf8_text(src), Ok("private" | "protected"))
        {
            return Visibility::Private;
        }
    }
    Visibility::Public
}

fn field_text(node: Node<'_>, field: &str, src: &[u8]) -> Option<String> {
    node.child_by_field_name(field)?
        .utf8_text(src)
        .ok()
        .map(str::to_string)
}

fn extract_ts_params(node: Node<'_>, src: &[u8]) -> Vec<ParamInfo> {
    let Some(plist) = node.child_by_field_name("parameters") else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut cursor = plist.walk();
    for p in plist.named_children(&mut cursor) {
        let name = p
            .child_by_field_name("pattern")
            .or_else(|| p.named_child(0))
            .and_then(|n| n.utf8_text(src).ok())
            .unwrap_or("_")
            .to_string();
        let ty = p
            .child_by_field_name("type")
            .and_then(|t| t.utf8_text(src).ok())
            .map(|t| t.trim_start_matches(':').trim().to_string());
        let is_bool = ty.as_deref() == Some("boolean");
        out.push(ParamInfo { name, ty, is_bool });
    }
    out
}
