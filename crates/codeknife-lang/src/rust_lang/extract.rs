//! AST extraction helpers for Rust modules, structs, traits, impls, and functions.

use std::collections::HashSet;

use codeknife_core::model::{ItemKind, Language, RefKind, Visibility};
use tree_sitter::Node;

use crate::common::FnRange;
use crate::shared_extract::{
    ExtractedAcc, RefSink, TestBodyRequest, analyze_test_body, detect_wrapper, populate_fn_body,
};
use crate::types::{ExtractedImport, ExtractedItem, ExtractedRef};

use super::body::{
    collect_mod_decls, collect_rust_refs_and_fields, expand_rust_use_paths, extract_rust_params,
};

#[derive(Clone, Copy, Default)]
pub struct WalkScope<'a> {
    pub owner_type: Option<&'a str>,
    pub trait_impl: bool,
    pub in_test_mod: bool,
}

pub struct RustExtractor<'a> {
    pub src: &'a [u8],
    pub is_test_file: bool,
    pub acc: &'a mut ExtractedAcc,
}

impl RustExtractor<'_> {
    pub fn visit_children(&mut self, parent: Node<'_>, scope: WalkScope<'_>) {
        let declared_mods = collect_mod_decls(parent, self.src);
        let mut cursor = parent.walk();
        let children: Vec<Node<'_>> = parent.children(&mut cursor).collect();
        let mut pending_attrs = Vec::new();

        for node in children {
            let kind = node.kind();
            if matches!(kind, "attribute_item" | "inner_attribute_item") {
                if let Ok(txt) = node.utf8_text(self.src) {
                    pending_attrs.push(txt.to_string());
                }
                continue;
            }
            let attrs = std::mem::take(&mut pending_attrs);
            self.visit_decl_node(node, scope, &declared_mods, &attrs);
        }
    }

    fn visit_decl_node(
        &mut self,
        node: Node<'_>,
        scope: WalkScope<'_>,
        declared_mods: &HashSet<String>,
        attrs: &[String],
    ) {
        let has_cfg_test = attrs.iter().any(|a| a.contains("cfg(test)"));
        let has_test_attr = attrs.iter().any(|a| is_unit_test_attr(a));
        let in_test = scope.in_test_mod || has_cfg_test || self.is_test_file;
        let child_scope = WalkScope {
            in_test_mod: in_test,
            ..scope
        };
        match node.kind() {
            "mod_item" => self.visit_mod_item(node, child_scope),
            "use_declaration" => self.extract_use(node, declared_mods),
            "struct_item" => self.extract_struct(node, in_test),
            "enum_item" | "trait_item" => self.extract_named_type(node, in_test),
            "impl_item" => self.extract_impl(node, in_test),
            "function_item" => self.extract_fn(node, child_scope, has_test_attr, attrs),
            "const_item" | "static_item" => self.extract_const(node, scope.owner_type, in_test),
            "declaration_list" | "block" => self.visit_children(node, child_scope),
            _ => {}
        }
    }

    fn visit_mod_item(&mut self, node: Node<'_>, scope: WalkScope<'_>) {
        let Some(name) = child_ident(node, "name", self.src) else {
            return;
        };
        match node.child_by_field_name("body") {
            None if !scope.in_test_mod => self.acc.imports.push(ExtractedImport {
                raw_path: name,
                line: node.start_position().row + 1,
                is_external: false,
            }),
            None => {}
            Some(body) => self.visit_children(body, scope),
        }
    }

    fn extract_use(&mut self, node: Node<'_>, declared_mods: &HashSet<String>) {
        let Ok(txt) = node.utf8_text(self.src) else {
            return;
        };
        let line = node.start_position().row + 1;
        for raw in expand_rust_use_paths(txt) {
            self.push_expanded_use(&raw, line, declared_mods);
        }
    }

    fn push_expanded_use(&mut self, raw: &str, line: usize, declared_mods: &HashSet<String>) {
        let root_crate = raw.split("::").next().unwrap_or(raw);
        let is_local_mod = declared_mods.contains(root_crate);
        let is_internal = raw.starts_with("crate::")
            || raw.starts_with("super::")
            || raw.starts_with("self::")
            || is_local_mod;
        if is_internal {
            self.acc.imports.push(ExtractedImport {
                raw_path: if is_local_mod {
                    format!("crate::{raw}")
                } else {
                    raw.to_string()
                },
                line,
                is_external: false,
            });
        } else if !matches!(
            root_crate,
            "std" | "core" | "alloc" | "crate" | "super" | "self"
        ) {
            self.acc.imports.push(ExtractedImport {
                raw_path: raw.to_string(),
                line,
                is_external: true,
            });
        }
    }

    fn extract_struct(&mut self, node: Node<'_>, in_test: bool) {
        let Some(name) = child_ident(node, "name", self.src) else {
            return;
        };
        let vis = rust_visibility(node, self.src);
        let mut fields = Vec::new();
        if let Some(body) = node.child_by_field_name("body") {
            self.collect_struct_fields(body, &name, in_test, &mut fields);
        }
        self.acc.items.push(
            ExtractedItem::decl(ItemKind::Struct, name, vis, node)
                .with_fields(fields)
                .with_test(in_test),
        );
    }

    fn collect_struct_fields(
        &mut self,
        body: Node<'_>,
        owner: &str,
        in_test: bool,
        fields: &mut Vec<String>,
    ) {
        let mut cursor = body.walk();
        for f in body.named_children(&mut cursor) {
            if f.kind() == "field_declaration"
                && let Some(fname) = child_ident(f, "name", self.src)
            {
                let fvis = rust_visibility(f, self.src);
                fields.push(fname.clone());
                self.acc.items.push(
                    ExtractedItem::decl(ItemKind::Field, fname, fvis, f)
                        .with_owner(Some(owner))
                        .with_test(in_test),
                );
            }
        }
    }

    fn extract_named_type(&mut self, node: Node<'_>, in_test: bool) {
        let Some(name) = child_ident(node, "name", self.src) else {
            return;
        };
        let kind = if node.kind() == "trait_item" {
            ItemKind::Trait
        } else {
            ItemKind::Enum
        };
        let vis = rust_visibility(node, self.src);
        self.acc
            .items
            .push(ExtractedItem::decl(kind, name, vis, node).with_test(in_test));
    }

    fn extract_impl(&mut self, node: Node<'_>, in_test: bool) {
        let ty_name = node
            .child_by_field_name("type")
            .and_then(|n| n.utf8_text(self.src).ok())
            .map(|s| short_rust_type(s).to_string());
        let trait_node = node.child_by_field_name("trait");
        if let (Some(tn), Some(owner)) = (
            trait_node.and_then(|n| n.utf8_text(self.src).ok()),
            ty_name.as_deref(),
        ) {
            self.acc.references.push(ExtractedRef {
                from_item_idx: None,
                target_name: short_rust_type(tn).to_string(),
                qualifier: Some(owner.to_string()),
                kind: RefKind::ImplTrait,
                line: node.start_position().row + 1,
                in_test,
            });
        }
        if let Some(body) = node.child_by_field_name("body") {
            let child_scope = WalkScope {
                owner_type: ty_name.as_deref(),
                trait_impl: trait_node.is_some(),
                in_test_mod: in_test,
            };
            self.visit_children(body, child_scope);
        }
    }

    fn extract_const(&mut self, node: Node<'_>, owner_type: Option<&str>, in_test: bool) {
        let Some(name) = child_ident(node, "name", self.src) else {
            return;
        };
        let vis = rust_visibility(node, self.src);
        self.acc.items.push(
            ExtractedItem::decl(ItemKind::Const, name, vis, node)
                .with_owner(owner_type)
                .with_test(in_test),
        );
    }

    fn extract_fn(
        &mut self,
        node: Node<'_>,
        scope: WalkScope<'_>,
        has_test_attr: bool,
        attrs: &[String],
    ) {
        let Some(name) = child_ident(node, "name", self.src) else {
            return;
        };
        let item_idx = self.acc.items.len();
        let kind = rust_fn_kind(has_test_attr, scope.owner_type);
        let vis = rust_visibility(node, self.src);
        let mut item = ExtractedItem::decl(kind, name.clone(), vis, node)
            .with_owner(scope.owner_type)
            .with_test(scope.in_test_mod || has_test_attr);
        item.trait_impl = scope.trait_impl;
        item.is_async = node
            .utf8_text(self.src)
            .is_ok_and(|t| t.trim_start().contains("async fn "));
        item.is_entrypoint = is_rust_entrypoint(&name, attrs);
        item.params = extract_rust_params(node, self.src);
        if scope.owner_type.is_some() {
            item.is_mutating_method = has_mut_self_param(node, self.src);
        }
        if let Some(body) = node.child_by_field_name("body") {
            self.populate_rust_body(body, &mut item, item_idx, (scope, has_test_attr, attrs));
        }
        self.acc.fn_ranges.push(FnRange {
            start_line: item.start_line,
            end_line: item.end_line,
            name,
        });
        self.acc.items.push(item);
    }

    fn populate_rust_body(
        &mut self,
        body: Node<'_>,
        item: &mut ExtractedItem,
        item_idx: usize,
        (scope, has_test_attr, attrs): (WalkScope<'_>, bool, &[String]),
    ) {
        populate_fn_body(item, body, self.src);
        let mut sink = RefSink {
            src: self.src,
            item_idx,
            in_test: scope.in_test_mod || has_test_attr,
            accessed_fields: &mut item.accessed_fields,
            refs: &mut self.acc.references,
        };
        collect_rust_refs_and_fields(body, &mut sink);
        item.wrapper_target = detect_wrapper(body, self.src, scope.owner_type, "self.");
        if has_test_attr {
            let mut test = analyze_test_body(TestBodyRequest {
                node: body,
                src: self.src,
                item_idx,
                name: item.name.clone(),
                lang: Language::Rust,
            });
            if attrs.iter().any(|a| a.contains("should_panic")) {
                test.total_assertions += 1;
            }
            self.acc.tests.push(test);
        }
    }
}

fn rust_fn_kind(has_test_attr: bool, owner_type: Option<&str>) -> ItemKind {
    if has_test_attr {
        ItemKind::Test
    } else if owner_type.is_some() {
        ItemKind::Method
    } else {
        ItemKind::Function
    }
}

fn is_rust_entrypoint(name: &str, attrs: &[String]) -> bool {
    name == "main"
        || attrs
            .iter()
            .any(|a| a.contains("command") || a.contains("get(") || a.contains("post("))
}

fn child_ident(node: Node<'_>, field: &str, src: &[u8]) -> Option<String> {
    node.child_by_field_name(field)?
        .utf8_text(src)
        .ok()
        .map(str::to_string)
}

fn short_rust_type(raw: &str) -> &str {
    raw.split('<')
        .next()
        .unwrap_or(raw)
        .rsplit("::")
        .next()
        .unwrap_or(raw)
        .trim()
}

fn is_unit_test_attr(attr: &str) -> bool {
    let t = attr.trim();
    !t.contains("cfg(")
        && (t == "#[test]"
            || t.ends_with("::test]")
            || t.contains("::test(")
            || t.contains("rstest"))
}

fn rust_visibility(node: Node<'_>, src: &[u8]) -> Visibility {
    let mut cursor = node.walk();
    for c in node.children(&mut cursor) {
        if c.kind() == "visibility_modifier" {
            let txt = c.utf8_text(src).unwrap_or("");
            return if txt.contains("crate") || txt.contains("super") {
                Visibility::Module
            } else {
                Visibility::Public
            };
        }
    }
    Visibility::Private
}

fn has_mut_self_param(node: Node<'_>, src: &[u8]) -> bool {
    let Some(plist) = node.child_by_field_name("parameters") else {
        return false;
    };
    let mut cursor = plist.walk();
    plist.named_children(&mut cursor).any(|c| {
        c.kind() == "self_parameter"
            && c.utf8_text(src)
                .is_ok_and(|t| t.contains("mut self") || t.contains("mut\tself"))
    })
}
