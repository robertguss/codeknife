//! Tier-1 Rust language adapter (`Cargo.toml`, `mod`/`use`, `impl`, `#[cfg(test)]`, `#[test]`).

mod body;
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

use self::extract::{RustExtractor, WalkScope};

pub struct RustAdapter;

impl LanguageAdapter for RustAdapter {
    fn language(&self) -> Language {
        Language::Rust
    }

    fn discover_packages(&self, root: &Path) -> Result<Vec<PackageRoot>> {
        let mut pkgs = Vec::new();
        for dir in find_manifest_dirs(root, "Cargo.toml") {
            let Ok(raw) = std::fs::read_to_string(dir.join("Cargo.toml")) else {
                continue;
            };
            if !raw.contains("[package]") {
                continue;
            }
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
            pkgs.push(PackageRoot {
                name,
                rel_dir,
                language: Language::Rust,
                is_library_root: dir.join("src/lib.rs").is_file(),
                ts_base_url: None,
                ts_paths: Vec::new(),
            });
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
        let meta = FileMeta {
            module_qual,
            module_name,
            module_dir,
            is_test_file,
            is_entry_file,
        };
        let mut acc = ExtractedAcc::default();
        RustExtractor {
            src: ctx.source.as_bytes(),
            is_test_file,
            acc: &mut acc,
        }
        .visit_children(ctx.tree.root_node(), WalkScope::default());
        Ok(finish_extracted_file(ctx, meta, acc))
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
        if let Some(hit) = longest_tree_match(tree, &candidate) {
            return Some(hit);
        }
        resolve_workspace_crate_import(tree, raw_import)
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

fn resolve_workspace_crate_import(tree: &ModuleTree, raw_import: &str) -> Option<NodeId> {
    let trimmed = raw_import.trim();
    if trimmed.starts_with("crate::")
        || trimmed.starts_with("super::")
        || trimmed.starts_with("self::")
    {
        return None;
    }
    let (root_crate, rest) = trimmed
        .split_once("::")
        .map(|(c, r)| (c, Some(r)))
        .unwrap_or((trimmed, None));
    let hyphen_crate = root_crate.replace('_', "-");
    let pkg_mod = [root_crate, hyphen_crate.as_str()]
        .into_iter()
        .find(|cand| tree.by_qual.contains_key(*cand))?;
    let full = match rest {
        Some(r) if !r.is_empty() => format!("{pkg_mod}::{r}"),
        _ => pkg_mod.to_string(),
    };
    longest_tree_match(tree, &full)
}

fn longest_tree_match(tree: &ModuleTree, candidate: &str) -> Option<NodeId> {
    let mut cur = candidate;
    loop {
        if let Some(&id) = tree.by_qual.get(cur) {
            return Some(id);
        }
        cur = cur.rsplit_once("::")?.0;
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
    let is_entry = matches!(clean, "lib.rs" | "main.rs")
        || within.starts_with("src/bin/")
        || within.starts_with("benches/")
        || within.starts_with("examples/");
    if matches!(clean, "lib.rs" | "main.rs") {
        return (pkg_name.to_string(), pkg_name.to_string(), true);
    }
    let trimmed = clean
        .trim_end_matches(".rs")
        .trim_end_matches("/mod")
        .replace('/', "::");
    let qual = format!("{pkg_name}::{trimmed}");
    let leaf = trimmed.rsplit("::").next().unwrap_or(&trimmed).to_string();
    (qual, leaf, is_entry)
}

fn is_rust_test_path(rel_path: &str) -> bool {
    rel_path.starts_with("tests/")
        || rel_path.contains("/tests/")
        || rel_path.starts_with("benches/")
        || rel_path.contains("/benches/")
        || rel_path.ends_with("_test.rs")
        || rel_path.ends_with("/tests.rs")
}
