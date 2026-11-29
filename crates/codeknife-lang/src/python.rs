//! Tier-1 Python language adapter (`pyproject.toml`, `__init__.py`, classes, `pytest`/`unittest`).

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

pub struct PythonAdapter;

impl LanguageAdapter for PythonAdapter {
    fn language(&self) -> Language {
        Language::Python
    }

    fn discover_packages(&self, root: &Path) -> Result<Vec<PackageRoot>> {
        let mut pkgs = Vec::new();
        for dir in find_manifest_dirs(root, "pyproject.toml") {
            let Ok(raw) = std::fs::read_to_string(dir.join("pyproject.toml")) else {
                continue;
            };
            let name = parse_pyproject_name(&raw).unwrap_or_else(|| {
                dir.file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("pkg")
                    .to_string()
            });
            let rel_dir = dir
                .strip_prefix(root)
                .map(|p| p.to_string_lossy().replace('\\', "/"))
                .unwrap_or_default();
            pkgs.push(PackageRoot {
                name,
                rel_dir,
                language: Language::Python,
                is_library_root: true,
            });
        }
        Ok(pkgs)
    }

    fn extract_file(&self, ctx: &ParseContext<'_>) -> Result<ExtractedFile> {
        let module_qual = ctx
            .rel_path
            .trim_end_matches(".py")
            .trim_end_matches("/__init__")
            .replace('/', ".");
        let module_name = module_qual
            .rsplit('.')
            .next()
            .unwrap_or(&module_qual)
            .to_string();
        let module_dir = Path::new(ctx.rel_path)
            .parent()
            .map(|p| p.to_string_lossy().replace('\\', "/"))
            .unwrap_or_default();
        let is_test_file = is_py_test_path(ctx.rel_path);
        let is_entry_file = ctx.rel_path.ends_with("__init__.py")
            || ctx.rel_path.ends_with("__main__.py")
            || ctx.source.contains("if __name__ == \"__main__\"")
            || ctx.source.contains("if __name__ == '__main__'");

        let bytes = ctx.source.as_bytes();
        let mut items = Vec::new();
        let mut imports = Vec::new();
        let mut references = Vec::new();
        let mut tests = Vec::new();
        let mut fn_ranges = Vec::new();

        let mut ext = PyExtractor {
            src: bytes,
            is_test_file,
            items: &mut items,
            imports: &mut imports,
            references: &mut references,
            tests: &mut tests,
            fn_ranges: &mut fn_ranges,
        };
        ext.visit_block(ctx.tree.root_node(), None);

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
        let trimmed = raw_import.trim();
        let candidate = if trimmed.starts_with('.') {
            let dots = trimmed.chars().take_while(|&c| c == '.').count();
            let rest = &trimmed[dots..];
            let mut parts: Vec<&str> = from_qual.split('.').collect();
            for _ in 0..dots {
                parts.pop();
            }
            if !rest.is_empty() {
                parts.push(rest);
            }
            parts.join(".")
        } else {
            trimmed.to_string()
        };

        let mut cur = candidate.as_str();
        loop {
            if let Some(&id) = tree.by_qual.get(cur) {
                return Some(id);
            }
            match cur.rsplit_once('.') {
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
            command: "pytest -q".into(),
            language: Language::Python,
        })
    }
}

struct PyExtractor<'a> {
    src: &'a [u8],
    is_test_file: bool,
    items: &'a mut Vec<ExtractedItem>,
    imports: &'a mut Vec<ExtractedImport>,
    references: &'a mut Vec<ExtractedRef>,
    tests: &'a mut Vec<ExtractedTest>,
    fn_ranges: &'a mut Vec<FnRange>,
}

impl<'a> PyExtractor<'a> {
    fn visit_block(&mut self, parent: Node<'_>, owner_class: Option<&str>) {
        let mut cursor = parent.walk();
        for node in parent.named_children(&mut cursor) {
            match node.kind() {
                "import_statement" | "import_from_statement" => self.extract_import(node),
                "class_definition" => self.extract_class(node),
                "function_definition" => self.extract_fn(node, owner_class, false),
                "decorated_definition" => {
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
                _ => {}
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
            if let Some((mod_path, _)) = rest.split_once(" import ") {
                let raw = mod_path.trim().to_string();
                let root_pkg = raw.trim_start_matches('.').split('.').next().unwrap_or("");
                let is_ext = !raw.starts_with('.') && !is_python_stdlib(root_pkg);
                self.imports.push(ExtractedImport {
                    raw_path: raw,
                    line,
                    is_external: is_ext,
                });
            }
        } else if let Some(rest) = t.strip_prefix("import ") {
            for part in rest.split(',') {
                let mod_name = part
                    .split_whitespace()
                    .next()
                    .unwrap_or("")
                    .to_string();
                let root_pkg = mod_name.split('.').next().unwrap_or("");
                if !mod_name.is_empty() {
                    self.imports.push(ExtractedImport {
                        raw_path: mod_name.clone(),
                        line,
                        is_external: !is_python_stdlib(root_pkg),
                    });
                }
            }
        }
    }

    fn extract_class(&mut self, node: Node<'_>) {
        let Some(name) = node
            .child_by_field_name("name")
            .and_then(|n| n.utf8_text(self.src).ok())
            .map(str::to_string)
        else {
            return;
        };
        let vis = if name.starts_with('_') {
            Visibility::Private
        } else {
            Visibility::Public
        };
        let mut fields = Vec::new();
        if let Some(body) = node.child_by_field_name("body") {
            let prev_len = self.items.len();
            self.visit_block(body, Some(&name));
            // Collect `self.<field>` writes as class fields.
            let mut fset = HashSet::new();
            for it in &self.items[prev_len..] {
                for af in &it.accessed_fields {
                    if fset.insert(af.clone()) {
                        fields.push(af.clone());
                    }
                }
            }
            for fname in &fields {
                self.items.push(ExtractedItem {
                    kind: ItemKind::Field,
                    name: fname.clone(),
                    owner_name: Some(name.clone()),
                    visibility: if fname.starts_with('_') {
                        Visibility::Private
                    } else {
                        Visibility::Public
                    },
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

    fn extract_fn(&mut self, node: Node<'_>, owner_class: Option<&str>, async_hint: bool) {
        let Some(name) = node
            .child_by_field_name("name")
            .and_then(|n| n.utf8_text(self.src).ok())
            .map(str::to_string)
        else {
            return;
        };
        let start_line = node.start_position().row + 1;
        let end_line = node.end_position().row + 1;
        let is_async = async_hint
            || node
                .utf8_text(self.src)
                .is_ok_and(|t| t.trim_start().starts_with("async "));
        let is_test_fn = name.starts_with("test_") && (self.is_test_file || owner_class.is_some_and(|c| c.starts_with("Test")));
        let vis = if name.starts_with('_') && !name.starts_with("__") {
            Visibility::Private
        } else {
            Visibility::Public
        };
        let params = extract_py_params(node, self.src);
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
            collect_py_refs_and_fields(
                body,
                self.src,
                item_idx,
                is_test_fn || self.is_test_file,
                &mut accessed_fields,
                self.references,
            );
            wrapper_target = detect_py_wrapper(body, self.src, owner_class);
            if is_test_fn {
                self.tests.push(analyze_test_body(
                    body,
                    self.src,
                    item_idx,
                    name.clone(),
                    Language::Python,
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
        } else if owner_class.is_some() {
            ItemKind::Method
        } else {
            ItemKind::Function
        };

        self.items.push(ExtractedItem {
            kind,
            name: name.clone(),
            owner_name: owner_class.map(str::to_string),
            visibility: vis,
            trait_impl: false,
            is_async,
            is_test: is_test_fn || self.is_test_file,
            is_entrypoint: name == "main",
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

fn parse_pyproject_name(raw: &str) -> Option<String> {
    for line in raw.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("name")
            && let Some(val) = rest.trim().strip_prefix('=')
        {
            let clean = val.trim().trim_matches(|c| c == '"' || c == '\'');
            if !clean.is_empty() {
                return Some(clean.to_string());
            }
        }
    }
    None
}

fn is_py_test_path(rel_path: &str) -> bool {
    let fname = Path::new(rel_path)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    fname.starts_with("test_")
        || fname.ends_with("_test.py")
        || rel_path.starts_with("tests/")
        || rel_path.contains("/tests/")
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

fn collect_py_refs_and_fields(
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
        if kind == "call"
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
        } else if kind == "attribute"
            && let (Some(obj), Some(attr)) = (n.child_by_field_name("object"), n.child_by_field_name("attribute"))
            && let (Ok(o_txt), Ok(a_txt)) = (obj.utf8_text(src), attr.utf8_text(src))
        {
            if o_txt == "self" {
                if !accessed_fields.contains(&a_txt.to_string()) {
                    accessed_fields.push(a_txt.to_string());
                }
            } else {
                refs.push(ExtractedRef {
                    from_item_idx: Some(item_idx),
                    target_name: a_txt.to_string(),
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

fn detect_py_wrapper(body: Node<'_>, src: &[u8], owner: Option<&str>) -> Option<ExtractedWrapper> {
    let mut cursor = body.walk();
    let stmts: Vec<Node<'_>> = body
        .named_children(&mut cursor)
        .filter(|c| !c.kind().contains("comment"))
        .collect();
    if stmts.len() != 1 {
        return None;
    }
    let raw = stmts[0].utf8_text(src).ok()?.trim();
    let expr = raw.strip_prefix("return ")?.trim();
    if let Some(o) = owner
        && let Some(fld) = expr.strip_prefix("self.")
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
