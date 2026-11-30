//! Tier-1 Python language adapter (`pyproject.toml`, `__init__.py`, classes, `pytest`/`unittest`).

mod extract;

use std::path::Path;

use anyhow::Result;
use codeknife_core::model::{Item, Language, ModuleTree, NodeId, SourceFile};
use tree_sitter::Tree;

use crate::shared_extract::{
    ExtractedAcc, FileMeta, collect_ast_mutations, find_manifest_dirs, finish_extracted_file,
};
use crate::types::{
    ExtractedFile, LanguageAdapter, MutationSite, PackageRoot, ParseContext, TestCommandSpec,
};

use self::extract::PyExtractor;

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
                ts_base_url: None,
                ts_paths: Vec::new(),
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
        let meta = FileMeta {
            module_qual,
            module_name,
            module_dir,
            is_test_file,
            is_entry_file: is_py_entry_file(ctx.rel_path, ctx.source),
        };
        let mut acc = ExtractedAcc::default();
        PyExtractor {
            src: ctx.source.as_bytes(),
            is_test_file,
            acc: &mut acc,
        }
        .visit_block(ctx.tree.root_node(), None);
        Ok(finish_extracted_file(ctx, meta, acc))
    }

    fn resolve_module(
        &self,
        from_module: NodeId,
        from_file: &str,
        raw_import: &str,
        tree: &ModuleTree,
    ) -> Option<NodeId> {
        let from_qual = &tree.get(from_module)?.qual_name;
        let trimmed = raw_import.trim();
        let candidate = build_py_import_candidate(from_qual, from_file, trimmed);
        if let Some(id) = longest_py_module(tree, &candidate) {
            return Some(id);
        }
        resolve_sibling_py_module(tree, from_qual, trimmed)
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

fn is_py_entry_file(rel_path: &str, source: &str) -> bool {
    rel_path.ends_with("__init__.py")
        || rel_path.ends_with("__main__.py")
        || source.contains("if __name__ == \"__main__\"")
        || source.contains("if __name__ == '__main__'")
}

fn build_py_import_candidate(from_qual: &str, from_file: &str, trimmed: &str) -> String {
    if !trimmed.starts_with('.') {
        return trimmed.to_string();
    }
    let dots = trimmed.chars().take_while(|&c| c == '.').count();
    let rest = &trimmed[dots..];
    let mut parts: Vec<&str> = from_qual.split('.').collect();
    let pops = if from_file.ends_with("/__init__.py") {
        dots.saturating_sub(1)
    } else {
        dots
    };
    for _ in 0..pops {
        parts.pop();
    }
    if !rest.is_empty() {
        parts.push(rest);
    }
    parts.join(".")
}

fn longest_py_module(tree: &ModuleTree, candidate: &str) -> Option<NodeId> {
    let mut cur = candidate;
    loop {
        if let Some(&id) = tree.by_qual.get(cur) {
            return Some(id);
        }
        cur = cur.rsplit_once('.')?.0;
    }
}

fn resolve_sibling_py_module(tree: &ModuleTree, from_qual: &str, trimmed: &str) -> Option<NodeId> {
    if trimmed.starts_with('.') {
        return None;
    }
    let (parent_pkg, _) = from_qual.rsplit_once('.')?;
    let sib = format!("{parent_pkg}.{trimmed}");
    tree.by_qual
        .get(sib.as_str())
        .or_else(|| sib.rsplit_once('.').and_then(|(p, _)| tree.by_qual.get(p)))
        .copied()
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
