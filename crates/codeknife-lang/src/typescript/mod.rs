//! Tier-1 TypeScript & JavaScript adapter (`package.json`, `tsconfig.json`, ESM/CJS, JSX/TSX, Vitest/Jest).

mod extract;
mod implements;
mod tsconfig;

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

use self::extract::TsExtractor;
use self::tsconfig::load_tsconfig;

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
            let Ok(raw) = std::fs::read_to_string(dir.join("package.json")) else {
                continue;
            };
            push_js_package_pair(root, &dir, &raw, &mut pkgs);
        }
        if pkgs.is_empty() && root.join("tsconfig.json").is_file() {
            push_js_package_pair(root, root, "{}", &mut pkgs);
        }
        Ok(pkgs)
    }

    fn extract_file(&self, ctx: &ParseContext<'_>) -> Result<ExtractedFile> {
        let module_qual = strip_js_ext(ctx.rel_path).to_string();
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
        let is_entry_file = is_ts_entry_path(ctx.rel_path, &module_name);
        let meta = FileMeta {
            module_qual,
            module_name,
            module_dir,
            is_test_file,
            is_entry_file,
        };
        let mut acc = ExtractedAcc::default();
        TsExtractor {
            root: ctx.root,
            package: ctx.package,
            src: ctx.source.as_bytes(),
            lang: self.language,
            is_test_file,
            acc: &mut acc,
        }
        .visit_top_level(ctx.tree.root_node(), false);
        Ok(finish_extracted_file(ctx, meta, acc))
    }

    fn resolve_module(
        &self,
        _from_module: NodeId,
        from_file: &str,
        raw_import: &str,
        tree: &ModuleTree,
    ) -> Option<NodeId> {
        let base_dir = Path::new(from_file).parent()?;
        for normalized in ts_import_candidates(from_file, base_dir, raw_import.trim()) {
            let stripped = strip_js_ext(&normalized);
            for variant in [stripped.to_string(), format!("{stripped}/index")] {
                if let Some(&id) = tree.by_qual.get(&variant) {
                    return Some(id);
                }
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

fn push_js_package_pair(root: &Path, dir: &Path, raw: &str, pkgs: &mut Vec<PackageRoot>) {
    let parsed: serde_json::Value = serde_json::from_str(raw).unwrap_or_default();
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

    let (ts_base_url, ts_paths) = load_tsconfig(root, dir);
    for lang in [Language::TypeScript, Language::JavaScript] {
        pkgs.push(PackageRoot {
            name: name.clone(),
            rel_dir: rel_dir.clone(),
            language: lang,
            is_library_root: is_lib,
            ts_base_url: ts_base_url.clone(),
            ts_paths: ts_paths.clone(),
        });
    }
}

fn strip_js_ext(path: &str) -> &str {
    for ext in [".mts", ".cts", ".tsx", ".ts", ".jsx", ".js", ".mjs", ".cjs"] {
        if let Some(stripped) = path.strip_suffix(ext) {
            return stripped;
        }
    }
    path
}

fn ts_import_candidates(from_file: &str, base_dir: &Path, clean: &str) -> Vec<String> {
    if clean.starts_with('.') {
        return vec![normalize_rel_join(base_dir, clean)];
    }
    if let Some(rest) = clean
        .strip_prefix("@/")
        .or_else(|| clean.strip_prefix("~/"))
    {
        let mut out = Vec::new();
        if let Some(idx) = from_file.find("/src/") {
            let prefix = &from_file[..=idx];
            out.push(format!("{prefix}src/{rest}"));
            out.push(format!("{prefix}{rest}"));
        }
        out.push(format!("src/{rest}"));
        out.push(rest.to_string());
        return out;
    }
    vec![clean.to_string()]
}

fn is_ts_entry_path(rel_path: &str, module_name: &str) -> bool {
    matches!(
        module_name,
        "index" | "main" | "app" | "server" | "page" | "layout" | "route" | "loading" | "error"
    ) || rel_path.contains("/routes/")
        || rel_path.starts_with("routes/")
        || rel_path.contains("/pages/")
        || rel_path.starts_with("pages/")
        || module_name.ends_with(".config")
        || rel_path.contains(".config.")
}

fn is_ts_test_path(rel_path: &str) -> bool {
    rel_path.contains("__tests__/")
        || rel_path.contains(".test.")
        || rel_path.contains(".spec.")
        || rel_path.starts_with("test/")
        || rel_path.starts_with("tests/")
        || rel_path.starts_with("bench/")
        || rel_path.contains("/bench/")
        || rel_path.contains("/benches/")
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
