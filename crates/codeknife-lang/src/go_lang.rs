//! Tier-1 Go language adapter (`go.mod`, directory packages, receivers, interfaces, `_test.go`).

use std::collections::HashSet;
use std::path::Path;

use anyhow::Result;
use codeknife_core::model::{
    Item, ItemKind, Language, ModuleTree, NodeId, ParamInfo, RefKind, SourceFile, Visibility,
};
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

pub struct GoAdapter;

impl LanguageAdapter for GoAdapter {
    fn language(&self) -> Language {
        Language::Go
    }

    fn discover_packages(&self, root: &Path) -> Result<Vec<PackageRoot>> {
        let mut pkgs = Vec::new();
        for dir in find_manifest_dirs(root, "go.mod") {
            let Ok(raw) = std::fs::read_to_string(dir.join("go.mod")) else {
                continue;
            };
            let mod_name = parse_go_mod_name(&raw).unwrap_or_else(|| "main".into());
            let rel_dir = dir
                .strip_prefix(root)
                .map(|p| p.to_string_lossy().replace('\\', "/"))
                .unwrap_or_default();
            pkgs.push(PackageRoot {
                name: mod_name,
                rel_dir,
                language: Language::Go,
                is_library_root: !dir.join("main.go").is_file(),
            });
        }
        Ok(pkgs)
    }

    fn extract_file(&self, ctx: &ParseContext<'_>) -> Result<ExtractedFile> {
        let mod_name = ctx.package.map(|p| p.name.as_str()).unwrap_or("main");
        let pkg_rel = ctx.package.map(|p| p.rel_dir.as_str()).unwrap_or("");
        let dir = Path::new(ctx.rel_path)
            .parent()
            .map(|p| p.to_string_lossy().replace('\\', "/"))
            .unwrap_or_default();
        let within = if pkg_rel.is_empty() {
            dir.as_str()
        } else {
            dir.strip_prefix(pkg_rel)
                .unwrap_or(&dir)
                .trim_start_matches('/')
        };
        let module_qual = if within.is_empty() {
            mod_name.to_string()
        } else {
            format!("{mod_name}/{within}")
        };
        let module_name = module_qual
            .rsplit('/')
            .next()
            .unwrap_or(&module_qual)
            .to_string();
        let is_test_file = ctx.rel_path.ends_with("_test.go");
        let go_pkg_decl = parse_go_package_decl(ctx.source);
        let is_lib_pkg = !is_test_file && go_pkg_decl.as_deref() != Some("main");
        let is_entry_file = ctx.rel_path.ends_with("main.go") || within.is_empty() || is_lib_pkg;

        let bytes = ctx.source.as_bytes();
        let mut items = Vec::new();
        let mut imports = Vec::new();
        let mut references = Vec::new();
        let mut tests = Vec::new();
        let mut fn_ranges = Vec::new();

        let mut ext = GoExtractor {
            src: bytes,
            mod_prefix: mod_name,
            is_test_file,
            items: &mut items,
            imports: &mut imports,
            references: &mut references,
            tests: &mut tests,
            fn_ranges: &mut fn_ranges,
        };
        ext.visit_top(ctx.tree.root_node());

        let (comments, suppressions) =
            extract_comments_and_suppressions(ctx.tree, ctx.source, ctx.file_id, &fn_ranges);
        let contracts = scan_string_boundaries(ctx.tree, ctx.source, ctx.file_id, &fn_ranges);

        Ok(ExtractedFile {
            module_qual,
            module_name,
            module_dir: dir,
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
        _from_module: NodeId,
        _from_file: &str,
        raw_import: &str,
        tree: &ModuleTree,
    ) -> Option<NodeId> {
        tree.by_qual.get(raw_import.trim()).copied()
    }

    fn mutation_sites(&self, file: &SourceFile, tree: &Tree, items: &[Item]) -> Vec<MutationSite> {
        collect_ast_mutations(file, tree, items)
    }

    fn test_runner_defaults(&self, _root: &Path) -> Option<TestCommandSpec> {
        Some(TestCommandSpec {
            command: "go test ./...".into(),
            language: Language::Go,
        })
    }
}

struct GoExtractor<'a> {
    src: &'a [u8],
    mod_prefix: &'a str,
    is_test_file: bool,
    items: &'a mut Vec<ExtractedItem>,
    imports: &'a mut Vec<ExtractedImport>,
    references: &'a mut Vec<ExtractedRef>,
    tests: &'a mut Vec<ExtractedTest>,
    fn_ranges: &'a mut Vec<FnRange>,
}

impl<'a> GoExtractor<'a> {
    fn visit_top(&mut self, root: Node<'_>) {
        let mut cursor = root.walk();
        for node in root.named_children(&mut cursor) {
            match node.kind() {
                "import_declaration" => self.extract_imports(node),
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
                && let Some(path_n) = n.child_by_field_name("path")
                && let Ok(raw) = path_n.utf8_text(self.src)
            {
                let spec = raw.trim_matches('"').to_string();
                let is_internal =
                    spec == self.mod_prefix || spec.starts_with(&format!("{}/", self.mod_prefix));
                let is_external = !is_internal && spec.contains('.');
                self.imports.push(ExtractedImport {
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

    fn extract_types(&mut self, node: Node<'_>) {
        let mut cursor = node.walk();
        for spec in node.named_children(&mut cursor) {
            if spec.kind() != "type_spec" {
                continue;
            }
            let Some(name) = spec
                .child_by_field_name("name")
                .and_then(|n| n.utf8_text(self.src).ok())
                .map(str::to_string)
            else {
                continue;
            };
            let vis = go_visibility(&name);
            let mut fields = Vec::new();
            let mut kind = ItemKind::Struct;
            if let Some(ty) = spec.child_by_field_name("type") {
                if ty.kind() == "interface_type" {
                    kind = ItemKind::Interface;
                } else if ty.kind() == "struct_type" {
                    collect_go_struct_fields(
                        ty,
                        self.src,
                        &name,
                        self.is_test_file,
                        &mut fields,
                        self.items,
                    );
                }
            }
            self.items.push(ExtractedItem {
                kind,
                name,
                owner_name: None,
                visibility: vis,
                trait_impl: false,
                is_async: false,
                is_test: self.is_test_file,
                is_entrypoint: false,
                start_line: spec.start_position().row + 1,
                end_line: spec.end_position().row + 1,
                start_byte: spec.start_byte(),
                end_byte: spec.end_byte(),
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
    }

    fn extract_method(&mut self, node: Node<'_>) {
        let (recv_var, recv_ty) = node
            .child_by_field_name("receiver")
            .map(|r| parse_go_receiver(r, self.src))
            .unwrap_or((None, None));
        self.extract_fn(node, recv_ty.as_deref(), recv_var.as_deref());
    }

    fn extract_fn(&mut self, node: Node<'_>, owner: Option<&str>, recv_var: Option<&str>) {
        let Some(name) = node
            .child_by_field_name("name")
            .and_then(|n| n.utf8_text(self.src).ok())
            .map(str::to_string)
        else {
            return;
        };
        let start_line = node.start_position().row + 1;
        let end_line = node.end_position().row + 1;
        let is_test_fn = self.is_test_file && name.starts_with("Test");
        let vis = go_visibility(&name);
        let params = extract_go_params(node, self.src);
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
            collect_go_refs_and_fields(
                body,
                self.src,
                item_idx,
                is_test_fn || self.is_test_file,
                recv_var,
                &mut accessed_fields,
                self.references,
            );
            wrapper_target = detect_go_wrapper(body, self.src, owner, recv_var);
            if is_test_fn {
                self.tests.push(analyze_test_body(
                    body,
                    self.src,
                    item_idx,
                    name.clone(),
                    Language::Go,
                ));
            }
        }

        self.fn_ranges.push(FnRange {
            start_line,
            end_line,
            name: name.clone(),
        });

        let kind = if is_test_fn {
            ItemKind::Test
        } else if owner.is_some() {
            ItemKind::Method
        } else {
            ItemKind::Function
        };

        self.items.push(ExtractedItem {
            kind,
            name: name.clone(),
            owner_name: owner.map(str::to_string),
            visibility: vis,
            trait_impl: false,
            is_async: false,
            is_test: is_test_fn || self.is_test_file,
            is_entrypoint: name == "main" && owner.is_none(),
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

fn parse_go_package_decl(src: &str) -> Option<String> {
    for line in src.lines().take(30) {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("package ") {
            let pkg = rest.split_whitespace().next()?;
            return Some(pkg.to_string());
        }
    }
    None
}

fn parse_go_mod_name(raw: &str) -> Option<String> {
    for line in raw.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("module ") {
            let clean = rest.trim();
            if !clean.is_empty() {
                return Some(clean.to_string());
            }
        }
    }
    None
}

fn go_visibility(name: &str) -> Visibility {
    if name.chars().next().is_some_and(|c| c.is_ascii_uppercase()) {
        Visibility::Public
    } else {
        Visibility::Module
    }
}

fn collect_go_struct_fields(
    struct_node: Node<'_>,
    src: &[u8],
    owner: &str,
    in_test: bool,
    fields: &mut Vec<String>,
    items: &mut Vec<ExtractedItem>,
) {
    let mut stack = vec![struct_node];
    while let Some(n) = stack.pop() {
        if n.kind() == "field_declaration"
            && let Some(name_n) = n.child_by_field_name("name")
            && let Ok(fname) = name_n.utf8_text(src)
        {
            fields.push(fname.to_string());
            items.push(ExtractedItem {
                kind: ItemKind::Field,
                name: fname.to_string(),
                owner_name: Some(owner.to_string()),
                visibility: go_visibility(fname),
                trait_impl: false,
                is_async: false,
                is_test: in_test,
                is_entrypoint: false,
                start_line: n.start_position().row + 1,
                end_line: n.end_position().row + 1,
                start_byte: n.start_byte(),
                end_byte: n.end_byte(),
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
        let mut cursor = n.walk();
        for c in n.children(&mut cursor) {
            stack.push(c);
        }
    }
}

fn parse_go_receiver(recv: Node<'_>, src: &[u8]) -> (Option<String>, Option<String>) {
    let mut cursor = recv.walk();
    for p in recv.named_children(&mut cursor) {
        if p.kind() == "parameter_declaration" {
            let var = p
                .child_by_field_name("name")
                .and_then(|n| n.utf8_text(src).ok())
                .map(str::to_string);
            let ty = p
                .child_by_field_name("type")
                .and_then(|n| n.utf8_text(src).ok())
                .map(|s| s.trim_start_matches('*').trim().to_string());
            return (var, ty);
        }
    }
    (None, None)
}

fn extract_go_params(node: Node<'_>, src: &[u8]) -> Vec<ParamInfo> {
    let Some(plist) = node.child_by_field_name("parameters") else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut cursor = plist.walk();
    for p in plist.named_children(&mut cursor) {
        if p.kind() == "parameter_declaration" {
            let name = p
                .child_by_field_name("name")
                .and_then(|n| n.utf8_text(src).ok())
                .unwrap_or("_")
                .to_string();
            let ty = p
                .child_by_field_name("type")
                .and_then(|n| n.utf8_text(src).ok())
                .map(str::to_string);
            let is_bool = ty.as_deref() == Some("bool");
            out.push(ParamInfo { name, ty, is_bool });
        }
    }
    out
}

fn collect_go_refs_and_fields(
    body: Node<'_>,
    src: &[u8],
    item_idx: usize,
    in_test: bool,
    recv_var: Option<&str>,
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
            let (qual, name) = if let Some((l, r)) = txt.rsplit_once('.') {
                (Some(l.trim().to_string()), r.trim().to_string())
            } else {
                (None, txt.trim().to_string())
            };
            refs.push(ExtractedRef {
                from_item_idx: Some(item_idx),
                target_name: name,
                qualifier: qual,
                kind: RefKind::Call,
                line,
                in_test,
            });
        } else if kind == "selector_expression"
            && let (Some(op), Some(fld)) = (
                n.child_by_field_name("operand"),
                n.child_by_field_name("field"),
            )
            && let (Ok(o_txt), Ok(f_txt)) = (op.utf8_text(src), fld.utf8_text(src))
        {
            if recv_var == Some(o_txt) {
                if !accessed_fields.contains(&f_txt.to_string()) {
                    accessed_fields.push(f_txt.to_string());
                }
            } else {
                refs.push(ExtractedRef {
                    from_item_idx: Some(item_idx),
                    target_name: f_txt.to_string(),
                    qualifier: Some(o_txt.to_string()),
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

fn detect_go_wrapper(
    body: Node<'_>,
    src: &[u8],
    owner: Option<&str>,
    recv_var: Option<&str>,
) -> Option<ExtractedWrapper> {
    let mut cursor = body.walk();
    let stmts: Vec<Node<'_>> = body
        .named_children(&mut cursor)
        .filter(|c| !c.kind().contains("comment") && c.kind() != "statement_list")
        .collect();
    if stmts.len() != 1 {
        return None;
    }
    let raw = stmts[0].utf8_text(src).ok()?.trim();
    let expr = raw.strip_prefix("return ")?.trim();
    if let (Some(o), Some(rv)) = (owner, recv_var)
        && let Some(fld) = expr.strip_prefix(&format!("{rv}."))
        && fld.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
    {
        return Some(ExtractedWrapper::FieldAccessor {
            owner_name: o.to_string(),
            field_name: fld.to_string(),
            mutable: false,
        });
    }
    if expr.ends_with(')') && !expr.contains('\n') {
        let callee = expr.split('(').next()?.trim();
        let name = callee.rsplit('.').next().unwrap_or(callee).trim();
        if !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            return Some(ExtractedWrapper::Forwarder {
                target_name: name.to_string(),
            });
        }
    }
    None
}
