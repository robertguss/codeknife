//! Tier-1 Rust language adapter (`Cargo.toml`, `mod`/`use`, `impl`, `#[cfg(test)]`, `#[test]`).

use std::collections::{HashMap, HashSet};
use std::path::Path;

use anyhow::Result;
use codeknife_core::model::ItemKind;
use codeknife_core::model::ParamInfo;
use codeknife_core::model::{Item, Language, ModuleTree, NodeId, RefKind, SourceFile, Visibility};
use tree_sitter::{Node, Tree};

use crate::adapter::{
    ExtractedFile, ExtractedImport, ExtractedItem, ExtractedRef, ExtractedTest, ExtractedWrapper,
    LanguageAdapter, MutationSite, PackageRoot, ParseContext, TestCommandSpec,
};
use crate::common::{
    FnRange, body_hash, compute_complexity, extract_comments_and_suppressions,
    extract_statement_blocks, normalize_ast_tokens, scan_string_boundaries,
};
use crate::shared_extract::{
    analyze_test_body, collect_ast_mutations, detect_guarded_params, find_manifest_dirs,
};

pub struct RustAdapter;

impl LanguageAdapter for RustAdapter {
    fn language(&self) -> Language {
        Language::Rust
    }

    fn discover_packages(&self, root: &Path) -> Result<Vec<PackageRoot>> {
        let mut pkgs = Vec::new();
        for dir in find_manifest_dirs(root, "Cargo.toml") {
            let cargo_path = dir.join("Cargo.toml");
            let Ok(raw) = std::fs::read_to_string(&cargo_path) else {
                continue;
            };
            let name = parse_cargo_package_name(&raw).unwrap_or_else(|| {
                dir.file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("crate")
                    .to_string()
            });
            let rel_dir = dir
                .strip_prefix(root)
                .map(|p| p.to_string_lossy().replace('\\', "/"))
                .unwrap_or_default();
            let is_lib = dir.join("src/lib.rs").is_file();
            if raw.contains("[package]") {
                pkgs.push(PackageRoot {
                    name,
                    rel_dir,
                    language: Language::Rust,
                    is_library_root: is_lib,
                });
            }
        }
        Ok(pkgs)
    }

    fn extract_file(&self, ctx: &ParseContext<'_>) -> Result<ExtractedFile> {
        let pkg_name = ctx.package.map(|p| p.name.as_str()).unwrap_or("crate");
        let pkg_rel = ctx.package.map(|p| p.rel_dir.as_str()).unwrap_or("");
        let (module_qual, module_name, is_entry_file) =
            compute_rust_module(ctx.rel_path, pkg_name, pkg_rel);
        let module_dir = Path::new(ctx.rel_path)
            .parent()
            .map(|p| p.to_string_lossy().replace('\\', "/"))
            .unwrap_or_default();
        let is_test_file = is_rust_test_path(ctx.rel_path);

        let bytes = ctx.source.as_bytes();
        let mut items = Vec::new();
        let mut imports = Vec::new();
        let mut references = Vec::new();
        let mut tests = Vec::new();
        let mut fn_ranges = Vec::new();

        let mut walker = RustExtractor {
            src: bytes,
            is_test_file,
            items: &mut items,
            imports: &mut imports,
            references: &mut references,
            tests: &mut tests,
            fn_ranges: &mut fn_ranges,
        };
        walker.visit_children(ctx.tree.root_node(), None, false, false);

        let (comments, suppressions) =
            extract_comments_and_suppressions(ctx.tree, ctx.source, ctx.file_id, &fn_ranges);
        let contracts = scan_string_boundaries(ctx.tree, ctx.source, ctx.file_id, &fn_ranges);

        Ok(ExtractedFile {
            module_qual,
            module_name,
            module_dir,
            is_test_file,
            is_entry_file,
            items,
            imports,
            references,
            comments,
            suppressions,
            contracts,
            tests,
        })
    }

    fn resolve_module(
        &self,
        from_module: NodeId,
        _from_file: &str,
        raw_import: &str,
        tree: &ModuleTree,
    ) -> Option<NodeId> {
        let from_qual = &tree.get(from_module)?.qual_name;
        let pkg_root = from_qual.split("::").next().unwrap_or(from_qual);
        let cleaned = raw_import
            .trim()
            .trim_start_matches("crate::")
            .trim_start_matches("self::");

        let candidate = if raw_import.starts_with("crate::") {
            format!("{pkg_root}::{cleaned}")
        } else if raw_import.starts_with("super::") {
            let parent = from_qual
                .rsplit_once("::")
                .map(|(p, _)| p)
                .unwrap_or(pkg_root);
            format!("{parent}::{}", raw_import.trim_start_matches("super::"))
        } else {
            format!("{from_qual}::{cleaned}")
        };

        // Match longest prefix module in ModuleTree.
        let mut cur = candidate.as_str();
        loop {
            if let Some(&id) = tree.by_qual.get(cur) {
                return Some(id);
            }
            match cur.rsplit_once("::") {
                Some((parent, _)) => cur = parent,
                None => break,
            }
        }
        None
    }

    fn mutation_sites(&self, file: &SourceFile, tree: &Tree, items: &[Item]) -> Vec<MutationSite> {
        collect_ast_mutations(file, tree, items)
    }

    fn test_runner_defaults(&self, _root: &Path) -> Option<TestCommandSpec> {
        Some(TestCommandSpec {
            command: "cargo test".into(),
            language: Language::Rust,
        })
    }
}

struct RustExtractor<'a> {
    src: &'a [u8],
    is_test_file: bool,
    items: &'a mut Vec<ExtractedItem>,
    imports: &'a mut Vec<ExtractedImport>,
    references: &'a mut Vec<ExtractedRef>,
    tests: &'a mut Vec<ExtractedTest>,
    fn_ranges: &'a mut Vec<FnRange>,
}

impl<'a> RustExtractor<'a> {
    fn visit_children(
        &mut self,
        parent: Node<'_>,
        owner_type: Option<&str>,
        trait_impl: bool,
        in_test_mod: bool,
    ) {
        let mut cursor = parent.walk();
        let children: Vec<Node<'_>> = parent.children(&mut cursor).collect();
        let mut pending_attrs: Vec<String> = Vec::new();

        for node in children {
            let kind = node.kind();
            if kind == "attribute_item" || kind == "inner_attribute_item" {
                if let Ok(txt) = node.utf8_text(self.src) {
                    pending_attrs.push(txt.to_string());
                }
                continue;
            }

            let has_cfg_test = pending_attrs.iter().any(|a| a.contains("cfg(test)"));
            let has_test_attr = pending_attrs
                .iter()
                .any(|a| a.contains("test") && !a.contains("cfg(test)"));
            let attrs_taken = std::mem::take(&mut pending_attrs);
            let now_in_test = in_test_mod || has_cfg_test || self.is_test_file;

            match kind {
                "mod_item" => {
                    if let Some(name) = child_ident(node, "name", self.src) {
                        if node.child_by_field_name("body").is_none() {
                            self.imports.push(ExtractedImport {
                                raw_path: name,
                                line: node.start_position().row + 1,
                                is_external: false,
                            });
                        } else if let Some(body) = node.child_by_field_name("body") {
                            self.visit_children(body, owner_type, trait_impl, now_in_test);
                        }
                    }
                }
                "use_declaration" => self.extract_use(node),
                "struct_item" => self.extract_struct(node, now_in_test),
                "enum_item" | "trait_item" => self.extract_named_type(node, kind, now_in_test),
                "impl_item" => self.extract_impl(node, now_in_test),
                "function_item" => self.extract_fn(
                    node,
                    owner_type,
                    trait_impl,
                    now_in_test || has_test_attr,
                    has_test_attr,
                    &attrs_taken,
                ),
                "const_item" | "static_item" => self.extract_const(node, owner_type, now_in_test),
                _ => {
                    if kind == "declaration_list" || kind == "block" {
                        self.visit_children(node, owner_type, trait_impl, now_in_test);
                    }
                }
            }
        }
    }

    fn extract_use(&mut self, node: Node<'_>) {
        let Ok(txt) = node.utf8_text(self.src) else {
            return;
        };
        let raw = txt
            .trim()
            .trim_start_matches("pub ")
            .trim_start_matches("use ")
            .trim_end_matches(';')
            .trim();
        let line = node.start_position().row + 1;
        let is_internal =
            raw.starts_with("crate::") || raw.starts_with("super::") || raw.starts_with("self::");
        let root_crate = raw.split("::").next().unwrap_or(raw).to_string();
        if !matches!(
            root_crate.as_str(),
            "std" | "core" | "alloc" | "crate" | "super" | "self"
        ) && !is_internal
        {
            self.imports.push(ExtractedImport {
                raw_path: root_crate,
                line,
                is_external: true,
            });
        } else if is_internal {
            self.imports.push(ExtractedImport {
                raw_path: raw.to_string(),
                line,
                is_external: false,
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
            let mut cursor = body.walk();
            for f in body.named_children(&mut cursor) {
                if f.kind() == "field_declaration"
                    && let Some(fname) = child_ident(f, "name", self.src)
                {
                    let fvis = rust_visibility(f, self.src);
                    fields.push(fname.clone());
                    self.items.push(ExtractedItem {
                        kind: ItemKind::Field,
                        name: fname,
                        owner_name: Some(name.clone()),
                        visibility: fvis,
                        trait_impl: false,
                        is_async: false,
                        is_test: in_test,
                        is_entrypoint: false,
                        start_line: f.start_position().row + 1,
                        end_line: f.end_position().row + 1,
                        start_byte: f.start_byte(),
                        end_byte: f.end_byte(),
                        cyclomatic: 1,
                        cognitive: 0,
                        max_nesting: 0,
                        ast_node_count: 1,
                        params: Vec::new(),
                        fields: Vec::new(),
                        body_sha256: String::new(),
                        norm_tokens: Vec::new(),
                        statement_blocks: Vec::new(),
                        accessed_fields: Vec::new(),
                        guarded_params: Vec::new(),
                        wrapper_target: None,
                    });
                }
            }
        }
        self.items.push(ExtractedItem {
            kind: ItemKind::Struct,
            name,
            owner_name: None,
            visibility: vis,
            trait_impl: false,
            is_async: false,
            is_test: in_test,
            is_entrypoint: false,
            start_line: node.start_position().row + 1,
            end_line: node.end_position().row + 1,
            start_byte: node.start_byte(),
            end_byte: node.end_byte(),
            cyclomatic: 1,
            cognitive: 0,
            max_nesting: 0,
            ast_node_count: 1,
            params: Vec::new(),
            fields,
            body_sha256: String::new(),
            norm_tokens: Vec::new(),
            statement_blocks: Vec::new(),
            accessed_fields: Vec::new(),
            guarded_params: Vec::new(),
            wrapper_target: None,
        });
    }

    fn extract_named_type(&mut self, node: Node<'_>, kind: &str, in_test: bool) {
        let Some(name) = child_ident(node, "name", self.src) else {
            return;
        };
        let item_kind = if kind == "trait_item" {
            ItemKind::Trait
        } else {
            ItemKind::Enum
        };
        self.items.push(ExtractedItem {
            kind: item_kind,
            name,
            owner_name: None,
            visibility: rust_visibility(node, self.src),
            trait_impl: false,
            is_async: false,
            is_test: in_test,
            is_entrypoint: false,
            start_line: node.start_position().row + 1,
            end_line: node.end_position().row + 1,
            start_byte: node.start_byte(),
            end_byte: node.end_byte(),
            cyclomatic: 1,
            cognitive: 0,
            max_nesting: 0,
            ast_node_count: 1,
            params: Vec::new(),
            fields: Vec::new(),
            body_sha256: String::new(),
            norm_tokens: Vec::new(),
            statement_blocks: Vec::new(),
            accessed_fields: Vec::new(),
            guarded_params: Vec::new(),
            wrapper_target: None,
        });
    }

    fn extract_impl(&mut self, node: Node<'_>, in_test: bool) {
        let ty_name = node
            .child_by_field_name("type")
            .and_then(|n| n.utf8_text(self.src).ok())
            .map(|s| {
                s.split('<')
                    .next()
                    .unwrap_or(s)
                    .rsplit("::")
                    .next()
                    .unwrap_or(s)
                    .trim()
                    .to_string()
            });
        let trait_node = node.child_by_field_name("trait");
        let is_trait_impl = trait_node.is_some();
        if let (Some(tn), Some(owner)) = (
            trait_node.and_then(|n| n.utf8_text(self.src).ok()),
            ty_name.as_deref(),
        ) {
            let trait_short = tn
                .split('<')
                .next()
                .unwrap_or(tn)
                .rsplit("::")
                .next()
                .unwrap_or(tn)
                .trim();
            self.references.push(ExtractedRef {
                from_item_idx: None,
                target_name: trait_short.to_string(),
                qualifier: Some(owner.to_string()),
                kind: RefKind::ImplTrait,
                line: node.start_position().row + 1,
                in_test,
            });
        }
        if let Some(body) = node.child_by_field_name("body") {
            self.visit_children(body, ty_name.as_deref(), is_trait_impl, in_test);
        }
    }

    fn extract_const(&mut self, node: Node<'_>, owner_type: Option<&str>, in_test: bool) {
        let Some(name) = child_ident(node, "name", self.src) else {
            return;
        };
        self.items.push(ExtractedItem {
            kind: ItemKind::Const,
            name,
            owner_name: owner_type.map(str::to_string),
            visibility: rust_visibility(node, self.src),
            trait_impl: false,
            is_async: false,
            is_test: in_test,
            is_entrypoint: false,
            start_line: node.start_position().row + 1,
            end_line: node.end_position().row + 1,
            start_byte: node.start_byte(),
            end_byte: node.end_byte(),
            cyclomatic: 1,
            cognitive: 0,
            max_nesting: 0,
            ast_node_count: 1,
            params: Vec::new(),
            fields: Vec::new(),
            body_sha256: String::new(),
            norm_tokens: Vec::new(),
            statement_blocks: Vec::new(),
            accessed_fields: Vec::new(),
            guarded_params: Vec::new(),
            wrapper_target: None,
        });
    }

    fn extract_fn(
        &mut self,
        node: Node<'_>,
        owner_type: Option<&str>,
        trait_impl: bool,
        in_test: bool,
        has_test_attr: bool,
        attrs: &[String],
    ) {
        let Some(name) = child_ident(node, "name", self.src) else {
            return;
        };
        let start_line = node.start_position().row + 1;
        let end_line = node.end_position().row + 1;
        let header_txt = node.utf8_text(self.src).unwrap_or("");
        let is_async = header_txt.trim_start().starts_with("pub async ")
            || header_txt.trim_start().starts_with("async ");
        let vis = rust_visibility(node, self.src);
        let is_entrypoint = name == "main"
            || attrs
                .iter()
                .any(|a| a.contains("command") || a.contains("get(") || a.contains("post("));

        let params = extract_rust_params(node, self.src);
        let param_names: Vec<String> = params.iter().map(|p| p.name.clone()).collect();
        let bound_vars: HashSet<String> = param_names.iter().cloned().collect();

        let item_idx = self.items.len();
        let mut stats = crate::common::ComplexityStats::default();
        let mut norm_tokens = Vec::new();
        let mut statement_blocks = Vec::new();
        let mut accessed_fields = Vec::new();
        let mut guarded_params = Vec::new();
        let mut wrapper_target = None;
        let mut body_hash_val = String::new();

        if let Some(body) = node.child_by_field_name("body") {
            stats = compute_complexity(body, self.src);
            norm_tokens = normalize_ast_tokens(body, self.src, &bound_vars);
            statement_blocks = extract_statement_blocks(body, self.src, &bound_vars);
            guarded_params = detect_guarded_params(body, self.src, &param_names);
            body_hash_val = body.utf8_text(self.src).map(body_hash).unwrap_or_default();

            collect_rust_refs_and_fields(
                body,
                self.src,
                item_idx,
                in_test,
                &mut accessed_fields,
                self.references,
            );
            wrapper_target = detect_rust_wrapper(body, self.src, owner_type);

            if has_test_attr {
                self.tests.push(analyze_test_body(
                    body,
                    self.src,
                    item_idx,
                    name.clone(),
                    Language::Rust,
                ));
            }
        }

        self.fn_ranges.push(FnRange {
            start_line,
            end_line,
            name: name.clone(),
        });

        let kind = if has_test_attr {
            ItemKind::Test
        } else if owner_type.is_some() {
            ItemKind::Method
        } else {
            ItemKind::Function
        };

        self.items.push(ExtractedItem {
            kind,
            name,
            owner_name: owner_type.map(str::to_string),
            visibility: vis,
            trait_impl,
            is_async,
            is_test: in_test,
            is_entrypoint,
            start_line,
            end_line,
            start_byte: node.start_byte(),
            end_byte: node.end_byte(),
            cyclomatic: stats.cyclomatic.max(1),
            cognitive: stats.cognitive,
            max_nesting: stats.max_nesting,
            ast_node_count: stats.ast_node_count,
            params,
            fields: Vec::new(),
            body_sha256: body_hash_val,
            norm_tokens,
            statement_blocks,
            accessed_fields,
            guarded_params,
            wrapper_target,
        });
    }
}

fn parse_cargo_package_name(raw: &str) -> Option<String> {
    let mut in_pkg = false;
    for line in raw.lines() {
        let t = line.trim();
        if t.starts_with('[') {
            in_pkg = t == "[package]";
            continue;
        }
        if in_pkg && let Some(rest) = t.strip_prefix("name") {
            let val = rest.trim().strip_prefix('=')?.trim().trim_matches('"');
            if !val.is_empty() {
                return Some(val.to_string());
            }
        }
    }
    None
}

fn compute_rust_module(rel_path: &str, pkg_name: &str, pkg_rel: &str) -> (String, String, bool) {
    let within = if pkg_rel.is_empty() {
        rel_path
    } else {
        rel_path
            .strip_prefix(&format!("{pkg_rel}/"))
            .unwrap_or(rel_path)
    };
    let clean = within.strip_prefix("src/").unwrap_or(within);
    let is_entry = clean == "lib.rs" || clean == "main.rs";
    if is_entry {
        return (pkg_name.to_string(), pkg_name.to_string(), true);
    }
    let trimmed = clean
        .trim_end_matches(".rs")
        .trim_end_matches("/mod")
        .replace('/', "::");
    let qual = format!("{pkg_name}::{trimmed}");
    let leaf = trimmed.rsplit("::").next().unwrap_or(&trimmed).to_string();
    (qual, leaf, false)
}

fn is_rust_test_path(rel_path: &str) -> bool {
    rel_path.starts_with("tests/")
        || rel_path.contains("/tests/")
        || rel_path.ends_with("_test.rs")
        || rel_path.ends_with("/tests.rs")
}

fn rust_visibility(node: Node<'_>, src: &[u8]) -> Visibility {
    let mut cursor = node.walk();
    for c in node.children(&mut cursor) {
        if c.kind() == "visibility_modifier" {
            let txt = c.utf8_text(src).unwrap_or("");
            if txt.contains("crate") || txt.contains("super") {
                return Visibility::Module;
            }
            return Visibility::Public;
        }
    }
    Visibility::Private
}

fn child_ident(node: Node<'_>, field: &str, src: &[u8]) -> Option<String> {
    node.child_by_field_name(field)?
        .utf8_text(src)
        .ok()
        .map(str::to_string)
}

fn extract_rust_params(node: Node<'_>, src: &[u8]) -> Vec<ParamInfo> {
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

fn collect_rust_refs_and_fields(
    body: Node<'_>,
    src: &[u8],
    item_idx: usize,
    in_test: bool,
    accessed_fields: &mut Vec<String>,
    refs: &mut Vec<ExtractedRef>,
) {
    let mut stack = vec![body];
    while let Some(n) = stack.pop() {
        let kind = n.kind();
        let line = n.start_position().row + 1;
        if kind == "call_expression"
            && let Some(func) = n.child_by_field_name("function")
            && let Ok(txt) = func.utf8_text(src)
        {
            let (qual, name) = split_rust_call(txt);
            if !name.is_empty() {
                refs.push(ExtractedRef {
                    from_item_idx: Some(item_idx),
                    target_name: name,
                    qualifier: qual,
                    kind: RefKind::Call,
                    line,
                    in_test,
                });
            }
        } else if kind == "macro_invocation" {
            collect_macro_calls(n, src, item_idx, in_test, refs);
        } else if kind == "field_expression"
            && let (Some(val), Some(fld)) = (
                n.child_by_field_name("value"),
                n.child_by_field_name("field"),
            )
            && let (Ok(v_txt), Ok(f_txt)) = (val.utf8_text(src), fld.utf8_text(src))
        {
            if v_txt == "self" {
                if !accessed_fields.contains(&f_txt.to_string()) {
                    accessed_fields.push(f_txt.to_string());
                }
            } else {
                refs.push(ExtractedRef {
                    from_item_idx: Some(item_idx),
                    target_name: f_txt.to_string(),
                    qualifier: Some(v_txt.to_string()),
                    kind: RefKind::FieldRead,
                    line,
                    in_test,
                });
            }
        }
        let mut cursor = n.walk();
        for c in n.children(&mut cursor) {
            stack.push(c);
        }
    }
}

fn collect_macro_calls(
    macro_node: Node<'_>,
    src: &[u8],
    item_idx: usize,
    in_test: bool,
    refs: &mut Vec<ExtractedRef>,
) {
    let line = macro_node.start_position().row + 1;
    let Ok(txt) = macro_node.utf8_text(src) else {
        return;
    };
    // Scan macro body for `ident(` or `path::ident(` call-like tokens inside macros such as `assert_eq!`.
    let bytes = txt.as_bytes();
    for (idx, &b) in bytes.iter().enumerate() {
        if b == b'(' && idx > 0 {
            let mut s = idx;
            while s > 0
                && (bytes[s - 1].is_ascii_alphanumeric()
                    || bytes[s - 1] == b'_'
                    || bytes[s - 1] == b':')
            {
                s -= 1;
            }
            if s < idx {
                let raw = &txt[s..idx];
                let (qual, name) = split_rust_call(raw);
                if !name.is_empty() && !matches!(name.as_str(), "if" | "for" | "while" | "match") {
                    refs.push(ExtractedRef {
                        from_item_idx: Some(item_idx),
                        target_name: name,
                        qualifier: qual,
                        kind: RefKind::Call,
                        line,
                        in_test,
                    });
                }
            }
        }
    }
}

fn split_rust_call(raw: &str) -> (Option<String>, String) {
    let clean = raw.trim();
    if let Some((recv, method)) = clean.rsplit_once('.') {
        return (
            Some(recv.trim().to_string()),
            method
                .split('<')
                .next()
                .unwrap_or(method)
                .trim()
                .to_string(),
        );
    }
    if let Some((q, name)) = clean.rsplit_once("::") {
        return (
            Some(q.trim().to_string()),
            name.split('<').next().unwrap_or(name).trim().to_string(),
        );
    }
    (
        None,
        clean.split('<').next().unwrap_or(clean).trim().to_string(),
    )
}

fn detect_rust_wrapper(
    body: Node<'_>,
    src: &[u8],
    owner: Option<&str>,
) -> Option<ExtractedWrapper> {
    let mut cursor = body.walk();
    let stmts: Vec<Node<'_>> = body
        .named_children(&mut cursor)
        .filter(|c| !c.kind().contains("comment"))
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
    let stripped = raw.strip_prefix("return ").unwrap_or(raw).trim();
    if let Some(o) = owner
        && let Some(fld) = stripped
            .strip_prefix("&self.")
            .or_else(|| stripped.strip_prefix("self."))
        && fld.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
    {
        return Some(ExtractedWrapper::FieldAccessor {
            owner_name: o.to_string(),
            field_name: fld.to_string(),
            mutable: raw.contains("&mut "),
        });
    }
    if stmts[0].kind() == "call_expression"
        || (stmts[0].kind() == "expression_statement" && stripped.ends_with(')'))
    {
        let callee = stripped.split('(').next()?.trim();
        let (_, name) = split_rust_call(callee);
        if !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            return Some(ExtractedWrapper::Forwarder { target_name: name });
        }
    }
    let _ = HashMap::<String, String>::new();
    None
}
