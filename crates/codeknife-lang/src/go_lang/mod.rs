//! Tier-1 Go language adapter (`go.mod`, directory packages, receivers, interfaces, `_test.go`).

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

use self::extract::GoExtractor;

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
                ts_base_url: None,
                ts_paths: Vec::new(),
            });
        }
        Ok(pkgs)
    }

    fn extract_file(&self, ctx: &ParseContext<'_>) -> Result<ExtractedFile> {
        let mod_name = ctx.package.map(|p| p.name.as_str()).unwrap_or("main");
        let pkg_rel = ctx.package.map(|p| p.rel_dir.as_str()).unwrap_or("");
        let (module_dir, module_qual, module_name, within) =
            compute_go_module(ctx.rel_path, mod_name, pkg_rel);
        let is_test_file = ctx.rel_path.ends_with("_test.go");
        let is_lib_pkg =
            !is_test_file && parse_go_package_decl(ctx.source).as_deref() != Some("main");
        let meta = FileMeta {
            module_qual,
            module_name,
            module_dir,
            is_test_file,
            is_entry_file: ctx.rel_path.ends_with("main.go") || within.is_empty() || is_lib_pkg,
        };
        let mut acc = ExtractedAcc::default();
        GoExtractor {
            src: ctx.source.as_bytes(),
            mod_prefix: mod_name,
            is_test_file,
            acc: &mut acc,
        }
        .visit_top(ctx.tree.root_node());
        Ok(finish_extracted_file(ctx, meta, acc))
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

fn compute_go_module(
    rel_path: &str,
    mod_name: &str,
    pkg_rel: &str,
) -> (String, String, String, String) {
    let dir = Path::new(rel_path)
        .parent()
        .map(|p| p.to_string_lossy().replace('\\', "/"))
        .unwrap_or_default();
    let within = if pkg_rel.is_empty() {
        dir.clone()
    } else {
        dir.strip_prefix(pkg_rel)
            .unwrap_or(&dir)
            .trim_start_matches('/')
            .to_string()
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
    (dir, module_qual, module_name, within)
}

fn parse_go_package_decl(src: &str) -> Option<String> {
    src.lines()
        .take(30)
        .find_map(|l| l.trim().strip_prefix("package ")?.split_whitespace().next())
        .map(str::to_string)
}

fn parse_go_mod_name(raw: &str) -> Option<String> {
    raw.lines().find_map(|line| {
        let clean = line.trim().strip_prefix("module ")?.trim();
        (!clean.is_empty()).then(|| clean.to_string())
    })
}
