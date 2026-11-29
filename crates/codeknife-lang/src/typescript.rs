//! Tier-1 TypeScript & JavaScript adapter (`package.json`, `tsconfig.json`, ESM/CJS, JSX/TSX, Vitest/Jest).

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

pub struct TypeScriptAdapter {
    pub language: Language,
}

impl LanguageAdapter for TypeScriptAdapter {
    fn language(&self) -> Language {
        self.language
    }

    fn discover_packages(&self, root: &Path) -> Result<Vec<PackageRoot>> {
        if self.language == Language::JavaScript {
            return Ok(Vec::new());
        }
        let mut pkgs = Vec::new();
        for dir in find_manifest_dirs(root, "package.json") {
            let pkg_path = dir.join("package.json");
            let Ok(raw) = std::fs::read_to_string(&pkg_path) else {
                continue;
            };
            let parsed: serde_json::Value = serde_json::from_str(&raw).unwrap_or_default();
            let name = parsed
                .get("name")
                .and_then(|v| v.as_str())
                .unwrap_or("app")
                .to_string();
            let rel_dir = dir
                .strip_prefix(root)
                .map(|p| p.to_string_lossy().replace('\\', "/"))
                .unwrap_or_default();
            let is_lib = parsed.get("exports").is_some()
                || parsed.get("main").is_some()
                || parsed.get("module").is_some();

            // Register for both TS and JS since JS/TS workspaces mix `.ts` and `.js`.
            for lang in [Language::TypeScript, Language::JavaScript] {
                pkgs.push(PackageRoot {
                    name: name.clone(),
                    rel_dir: rel_dir.clone(),
                    language: lang,
                    is_library_root: is_lib,
                });
            }
        }
        Ok(pkgs)
    }

    fn extract_file(&self, ctx: &ParseContext<'_>) -> Result<ExtractedFile> {
        let module_qual = ctx
            .rel_path
            .trim_end_matches(".tsx")
            .trim_end_matches(".ts")
            .trim_end_matches(".jsx")
            .trim_end_matches(".js")
            .trim_end_matches(".mjs")
            .trim_end_matches(".cjs")
            .to_string();
        let module_name = Path::new(&module_qual)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(&module_qual)
            .to_string();
        let module_dir = Path::new(ctx.rel_path)
            .parent()
            .map(|p| p.to_string_lossy().replace('\\', "/"))
            .unwrap_or_default();
        let is_test_file = is_ts_test_path(ctx.rel_path);
        let is_entry_file = matches!(module_name.as_str(), "index" | "main" | "app" | "server");

        let bytes = ctx.source.as_bytes();
        let mut items = Vec::new();
        let mut imports = Vec::new();
        let mut references = Vec::new();
        let mut tests = Vec::new();
        let mut fn_ranges = Vec::new();

        let mut ext = TsExtractor {
            src: bytes,
            lang: self.language,
            is_test_file,
            items: &mut items,
            imports: &mut imports,
            references: &mut references,
            tests: &mut tests,
            fn_ranges: &mut fn_ranges,
        };
        ext.visit_top_level(ctx.tree.root_node(), false);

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
        _from_module: NodeId,
        from_file: &str,
        raw_import: &str,
        tree: &ModuleTree,
    ) -> Option<NodeId> {
        let base_dir = Path::new(from_file).parent()?;
        let clean = raw_import.trim();
        let normalized = if clean.starts_with('.') {
            normalize_rel_join(base_dir, clean)
        } else if let Some(rest) = clean.strip_prefix("@/") {
            format!("src/{rest}")
        } else {
            clean.to_string()
        };
        let stripped = normalized
            .trim_end_matches(".tsx")
            .trim_end_matches(".ts")
            .trim_end_matches(".jsx")
            .trim_end_matches(".js");

        for candidate in [stripped.to_string(), format!("{stripped}/index")] {
            if let Some(&id) = tree.by_qual.get(&candidate) {
                return Some(id);
            }
        }
        None
    }

    fn mutation_sites(&self, file: &SourceFile, tree: &Tree, items: &[Item]) -> Vec<MutationSite> {
        collect_ast_mutations(file, tree, items)
    }

    fn test_runner_defaults(&self, root: &Path) -> Option<TestCommandSpec> {
        let pkg = std::fs::read_to_string(root.join("package.json")).ok()?;
        let cmd = if pkg.contains("vitest") {
            "npx vitest run"
        } else if pkg.contains("jest") {
            "npx jest"
        } else {
            "npm test"
        };
        Some(TestCommandSpec {
            command: cmd.into(),
            language: self.language,
        })
    }
}

struct TsExtractor<'a> {
    src: &'a [u8],
    lang: Language,
    is_test_file: bool,
    items: &'a mut Vec<ExtractedItem>,
    imports: &'a mut Vec<ExtractedImport>,
    references: &'a mut Vec<ExtractedRef>,
    tests: &'a mut Vec<ExtractedTest>,
    fn_ranges: &'a mut Vec<FnRange>,
}

impl<'a> TsExtractor<'a> {
    fn visit_top_level(&mut self, root: Node<'_>, exported: bool) {
        let mut cursor = root.walk();
        for node in root.named_children(&mut cursor) {
            match node.kind() {
                "export_statement" => {
                    if let Some(decl) = node.child_by_field_name("declaration") {
                        self.handle_decl(decl, true);
                    } else {
                        self.visit_top_level(node, true);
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
            "expression_statement" => {
                self.scan_calls_for_tests_and_requires(node);
            }
            _ => {}
        }
    }

    fn extract_import(&mut self, node: Node<'_>) {
        if let Some(src_node) = node.child_by_field_name("source")
            && let Ok(raw) = src_node.utf8_text(self.src)
        {
            let spec = raw.trim_matches(|c| c == '\'' || c == '"').to_string();
            let is_external = !spec.starts_with('.') && !spec.starts_with("@/");
            self.imports.push(ExtractedImport {
                raw_path: spec,
                line: node.start_position().row + 1,
                is_external,
            });
        }
    }

    fn extract_class(&mut self, node: Node<'_>, vis: Visibility) {
        let Some(name) = node
            .child_by_field_name("name")
            .and_then(|n| n.utf8_text(self.src).ok())
            .map(str::to_string)
        else {
            return;
        };
        let mut fields = Vec::new();
        if let Some(body) = node.child_by_field_name("body") {
            let mut cursor = body.walk();
            for member in body.named_children(&mut cursor) {
                match member.kind() {
                    "public_field_definition" | "field_definition" | "property_signature" => {
                        if let Some(fnm) = member
                            .child_by_field_name("name")
                            .and_then(|n| n.utf8_text(self.src).ok())
                            .map(str::to_string)
                        {
                            fields.push(fnm.clone());
                            self.items.push(ExtractedItem {
                                kind: ItemKind::Field,
                                name: fnm,
                                owner_name: Some(name.clone()),
                                visibility: Visibility::Public,
                                trait_impl: false,
                                is_async: false,
                                is_test: self.is_test_file,
                                is_entrypoint: false,
                                start_line: member.start_position().row + 1,
                                end_line: member.end_position().row + 1,
                                start_byte: member.start_byte(),
                                end_byte: member.end_byte(),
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
                    "method_definition" => {
                        self.extract_function(member, Some(&name), Visibility::Public)
                    }
                    _ => {}
                }
            }
        }
        self.items.push(ExtractedItem {
            kind: ItemKind::Class,
            name,
            owner_name: None,
            visibility: vis,
            trait_impl: false,
            is_async: false,
            is_test: self.is_test_file,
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

    fn extract_interface_or_type(&mut self, node: Node<'_>, vis: Visibility) {
        let Some(name) = node
            .child_by_field_name("name")
            .and_then(|n| n.utf8_text(self.src).ok())
            .map(str::to_string)
        else {
            return;
        };
        let mut fields = Vec::new();
        if let Some(body) = node.child_by_field_name("body") {
            let mut cursor = body.walk();
            for prop in body.named_children(&mut cursor) {
                if prop.kind() == "property_signature"
                    && let Some(pnm) = prop
                        .child_by_field_name("name")
                        .and_then(|n| n.utf8_text(self.src).ok())
                        .map(str::to_string)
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
        self.items.push(ExtractedItem {
            kind,
            name,
            owner_name: None,
            visibility: vis,
            trait_impl: false,
            is_async: false,
            is_test: self.is_test_file,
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
        let Some(name) = node
            .child_by_field_name("name")
            .and_then(|n| n.utf8_text(self.src).ok())
            .map(str::to_string)
        else {
            return;
        };
        self.extract_fn_parts(node, name, owner, vis);
    }

    fn extract_fn_parts(
        &mut self,
        node: Node<'_>,
        name: String,
        owner: Option<&str>,
        vis: Visibility,
    ) {
        let start_line = node.start_position().row + 1;
        let end_line = node.end_position().row + 1;
        let is_async = node
            .utf8_text(self.src)
            .is_ok_and(|t| t.trim_start().starts_with("async "));
        let params = extract_ts_params(node, self.src);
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
            collect_ts_refs_and_fields(
                body,
                self.src,
                item_idx,
                self.is_test_file,
                &mut accessed_fields,
                self.references,
            );
            wrapper_target = detect_ts_wrapper(body, self.src, owner);
        }

        self.fn_ranges.push(FnRange {
            start_line,
            end_line,
            name: name.clone(),
        });

        self.items.push(ExtractedItem {
            kind: if owner.is_some() {
                ItemKind::Method
            } else {
                ItemKind::Function
            },
            name,
            owner_name: owner.map(str::to_string),
            visibility: vis,
            trait_impl: false,
            is_async,
            is_test: self.is_test_file,
            is_entrypoint: false,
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

    fn scan_calls_for_tests_and_requires(&mut self, node: Node<'_>) {
        let mut stack = vec![node];
        while let Some(cur) = stack.pop() {
            if cur.kind() == "call_expression"
                && let Some(func) = cur.child_by_field_name("function")
                && let Ok(fname) = func.utf8_text(self.src)
            {
                let line = cur.start_position().row + 1;
                if fname == "require"
                    && let Some(args) = cur.child_by_field_name("arguments")
                    && let Some(first) = args.named_child(0)
                    && let Ok(arg_txt) = first.utf8_text(self.src)
                {
                    let spec = arg_txt.trim_matches(|c| c == '\'' || c == '"').to_string();
                    let is_external = !spec.starts_with('.') && !spec.starts_with("@/");
                    self.imports.push(ExtractedImport {
                        raw_path: spec,
                        line,
                        is_external,
                    });
                }

                // Vitest / Jest `it("...", () => {})` or `test("...", () => {})`
                if matches!(
                    fname,
                    "it" | "test" | "it.only" | "test.only" | "it.concurrent"
                ) && let Some(args) = cur.child_by_field_name("arguments")
                {
                    let test_name = args
                        .named_child(0)
                        .and_then(|n| n.utf8_text(self.src).ok())
                        .map(|s| {
                            s.trim_matches(|c| c == '\'' || c == '"' || c == '`')
                                .to_string()
                        })
                        .unwrap_or_else(|| "test".into());
                    if let Some(cb) = args.named_child(1)
                        && matches!(cb.kind(), "arrow_function" | "function_expression")
                    {
                        let idx = self.items.len();
                        let start_line = cur.start_position().row + 1;
                        let end_line = cur.end_position().row + 1;
                        let stats = compute_complexity(cb, self.src);
                        self.tests.push(analyze_test_body(
                            cb,
                            self.src,
                            idx,
                            test_name.clone(),
                            self.lang,
                        ));
                        self.items.push(ExtractedItem {
                            kind: ItemKind::Test,
                            name: test_name,
                            owner_name: None,
                            visibility: Visibility::Private,
                            trait_impl: false,
                            is_async: false,
                            is_test: true,
                            is_entrypoint: false,
                            start_line,
                            end_line,
                            start_byte: cur.start_byte(),
                            end_byte: cur.end_byte(),
                            cyclomatic: stats.cyclomatic.max(1),
                            cognitive: stats.cognitive,
                            max_nesting: stats.max_nesting,
                            ast_node_count: stats.ast_node_count,
                            params: Vec::new(),
                            fields: Vec::new(),
                            body_sha256: String::new(),
                            norm_tokens: Vec::new(),
                            statement_blocks: Vec::new(),
                            accessed_fields: Vec::new(),
                            guarded_params: Vec::new(),
                            wrapper_target: None,
                        });
                        continue;
                    }
                }
            }
            let mut cursor = cur.walk();
            for c in cur.children(&mut cursor) {
                stack.push(c);
            }
        }
    }
}

fn is_ts_test_path(rel_path: &str) -> bool {
    rel_path.contains("__tests__/")
        || rel_path.contains(".test.")
        || rel_path.contains(".spec.")
        || rel_path.starts_with("test/")
        || rel_path.starts_with("tests/")
}

fn normalize_rel_join(base: &Path, rel: &str) -> String {
    let mut parts: Vec<String> = base
        .to_string_lossy()
        .replace('\\', "/")
        .split('/')
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();
    for seg in rel.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            s => parts.push(s.to_string()),
        }
    }
    parts.join("/")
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

fn collect_ts_refs_and_fields(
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
        } else if kind == "member_expression"
            && let (Some(obj), Some(prop)) = (
                n.child_by_field_name("object"),
                n.child_by_field_name("property"),
            )
            && let (Ok(o_txt), Ok(p_txt)) = (obj.utf8_text(src), prop.utf8_text(src))
        {
            if o_txt == "this" {
                if !accessed_fields.contains(&p_txt.to_string()) {
                    accessed_fields.push(p_txt.to_string());
                }
            } else {
                refs.push(ExtractedRef {
                    from_item_idx: Some(item_idx),
                    target_name: p_txt.to_string(),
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

fn detect_ts_wrapper(body: Node<'_>, src: &[u8], owner: Option<&str>) -> Option<ExtractedWrapper> {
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
    let expr = raw.strip_prefix("return ").unwrap_or(raw).trim();
    if let Some(o) = owner
        && let Some(fld) = expr.strip_prefix("this.")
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
