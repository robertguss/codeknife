//! `LanguageAdapter` trait and single-pass `build_code_model` pipeline.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use anyhow::Result;
use codeknife_core::config::Config;
use codeknife_core::model::{
    BoundaryToken, CodeModel, FileId, ImportEdge, Item, ItemId, ItemKind, Language, ModuleTree,
    NewNode, NodeId, NodeKind, ParamInfo, RawComment, RefKind, Reference, SourceFile,
    StatementBlock, Suppression, TestUnit, Visibility, WrapperKind,
};
use codeknife_core::walker::{build_excludes, is_generated_source, walk_source_files};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use tree_sitter::Tree;

use crate::common::{self, count_code_lines};

#[derive(Debug, Clone)]
pub struct PackageRoot {
    pub name: String,
    pub rel_dir: String,
    pub language: Language,
    pub is_library_root: bool,
}

#[derive(Debug, Clone)]
pub struct ExtractedItem {
    pub kind: ItemKind,
    pub name: String,
    pub owner_name: Option<String>,
    pub visibility: Visibility,
    pub trait_impl: bool,
    pub is_async: bool,
    pub is_test: bool,
    pub is_entrypoint: bool,
    pub start_line: usize,
    pub end_line: usize,
    pub start_byte: usize,
    pub end_byte: usize,
    pub cyclomatic: usize,
    pub cognitive: usize,
    pub max_nesting: usize,
    pub ast_node_count: usize,
    pub params: Vec<ParamInfo>,
    pub fields: Vec<String>,
    pub body_sha256: String,
    pub norm_tokens: Vec<String>,
    pub statement_blocks: Vec<StatementBlock>,
    pub accessed_fields: Vec<String>,
    pub guarded_params: Vec<String>,
    pub wrapper_target: Option<ExtractedWrapper>,
}

#[derive(Debug, Clone)]
pub enum ExtractedWrapper {
    Forwarder {
        target_name: String,
    },
    FieldAccessor {
        owner_name: String,
        field_name: String,
        mutable: bool,
    },
}

#[derive(Debug, Clone)]
pub struct ExtractedImport {
    pub raw_path: String,
    pub line: usize,
    pub is_external: bool,
}

#[derive(Debug, Clone)]
pub struct ExtractedRef {
    pub from_item_idx: Option<usize>,
    pub target_name: String,
    pub qualifier: Option<String>,
    pub kind: RefKind,
    pub line: usize,
    pub in_test: bool,
}

#[derive(Debug, Clone)]
pub struct ExtractedTest {
    pub item_idx: usize,
    pub name: String,
    pub start_line: usize,
    pub end_line: usize,
    pub total_assertions: usize,
    pub weak_assertions: usize,
    pub mock_setups: usize,
    pub mock_assertions: usize,
    pub control_flow_branches: usize,
    pub impl_coupled_assertions: usize,
    pub flake_smells: Vec<(usize, String)>,
}

#[derive(Debug, Clone)]
pub struct ExtractedFile {
    pub module_qual: String,
    pub module_name: String,
    pub module_dir: String,
    pub is_test_file: bool,
    pub is_entry_file: bool,
    pub items: Vec<ExtractedItem>,
    pub imports: Vec<ExtractedImport>,
    pub references: Vec<ExtractedRef>,
    pub comments: Vec<RawComment>,
    pub suppressions: Vec<Suppression>,
    pub contracts: Vec<BoundaryToken>,
    pub tests: Vec<ExtractedTest>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum MutationOp {
    ReturnDefault,
    BoundaryFlip,
    BoolFlip,
    DeleteGuard,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MutationSite {
    pub file: String,
    pub fn_symbol: String,
    pub line: usize,
    pub start_byte: usize,
    pub end_byte: usize,
    pub original: String,
    pub replacement: String,
    pub op: MutationOp,
    pub description: String,
}

#[derive(Debug, Clone)]
pub struct TestCommandSpec {
    pub command: String,
    pub language: Language,
}

pub struct ParseContext<'a> {
    pub root: &'a Path,
    pub rel_path: &'a str,
    pub source: &'a str,
    pub file_id: FileId,
    pub tree: &'a Tree,
    pub package: Option<&'a PackageRoot>,
}

/// Polyglot Tier-1 language adapter trait.
pub trait LanguageAdapter: Send + Sync {
    fn language(&self) -> Language;
    fn discover_packages(&self, root: &Path) -> Result<Vec<PackageRoot>>;
    fn extract_file(&self, ctx: &ParseContext<'_>) -> Result<ExtractedFile>;
    fn resolve_module(
        &self,
        from_module: NodeId,
        from_file: &str,
        raw_import: &str,
        tree: &ModuleTree,
    ) -> Option<NodeId>;
    fn mutation_sites(&self, file: &SourceFile, tree: &Tree, items: &[Item]) -> Vec<MutationSite>;
    fn test_runner_defaults(&self, root: &Path) -> Option<TestCommandSpec>;
}

/// Parses the repository once in parallel and constructs the complete `CodeModel`.
pub fn build_code_model(root: &Path, cfg: &Config) -> Result<CodeModel> {
    let excludes = build_excludes(&cfg.exclude)?;
    let discovered = walk_source_files(root, &excludes)?;
    build_code_model_for_files(root, &discovered)
}

/// Parses a pre-filtered list of discovered files into a `CodeModel`.
pub fn build_code_model_for_files(
    root: &Path,
    discovered: &[codeknife_core::walker::DiscoveredFile],
) -> Result<CodeModel> {
    let adapters = [
        crate::adapter_for(Language::Rust),
        crate::adapter_for(Language::TypeScript),
        crate::adapter_for(Language::JavaScript),
        crate::adapter_for(Language::Python),
        crate::adapter_for(Language::Go),
    ];

    let mut packages: Vec<PackageRoot> = Vec::new();
    for adp in &adapters {
        if let Ok(pkgs) = adp.discover_packages(root) {
            packages.extend(pkgs);
        }
    }

    struct ParsedRow {
        rel_path: String,
        language: Language,
        source: String,
        extracted: ExtractedFile,
        pkg_idx: Option<usize>,
    }

    let rows: Vec<ParsedRow> = discovered
        .par_iter()
        .enumerate()
        .filter_map(|(idx, df)| {
            let source = std::fs::read_to_string(&df.abs_path).ok()?;
            if is_generated_source(&source) {
                return None;
            }
            let tree = common::parse_source(df.language, &df.rel_path, &source)?;
            let pkg_idx = find_owning_package(&df.rel_path, df.language, &packages);
            let pkg = pkg_idx.map(|i| &packages[i]);
            let fid = FileId(idx as u32);
            let adapter = crate::adapter_for(df.language);
            let ctx = ParseContext {
                root,
                rel_path: &df.rel_path,
                source: &source,
                file_id: fid,
                tree: &tree,
                package: pkg,
            };
            let extracted = adapter.extract_file(&ctx).ok()?;
            Some(ParsedRow {
                rel_path: df.rel_path.clone(),
                language: df.language,
                source,
                extracted,
                pkg_idx,
            })
        })
        .collect();

    let mut model = CodeModel {
        root: PathBuf::from(root),
        tree: ModuleTree::new(),
        ..Default::default()
    };

    // Register package nodes first.
    let mut pkg_nodes: Vec<NodeId> = Vec::with_capacity(packages.len());
    for pkg in &packages {
        let qual = format!("{}:{}", pkg.language.as_str(), pkg.name);
        let nid = model.tree.add_node(NewNode {
            kind: NodeKind::Package,
            name: pkg.name.clone(),
            qual_name: qual,
            parent: NodeId(0),
            dir_path: pkg.rel_dir.clone(),
            language: Some(pkg.language),
            is_library_root: pkg.is_library_root,
        });
        pkg_nodes.push(nid);
    }

    // Reassign contiguous FileIds in deterministic sorted order.
    let mut pending_wrappers: Vec<(ItemId, NodeId, ExtractedWrapper)> = Vec::new();
    let mut pending_refs: Vec<(usize, ExtractedRef, NodeId, FileId, String)> = Vec::new();
    let mut raw_imports: Vec<(FileId, NodeId, String, ExtractedImport)> = Vec::new();
    let mut pending_tests: Vec<(ItemId, FileId, ExtractedTest)> = Vec::new();

    for (new_fid, mut row) in rows.into_iter().enumerate() {
        let file_id = FileId(new_fid as u32);
        let parent_node = row.pkg_idx.map(|i| pkg_nodes[i]).unwrap_or(NodeId(0));

        let module_id = model.tree.add_node(NewNode {
            kind: NodeKind::Module,
            name: row.extracted.module_name.clone(),
            qual_name: row.extracted.module_qual.clone(),
            parent: parent_node,
            dir_path: row.extracted.module_dir.clone(),
            language: Some(row.language),
            is_library_root: row.extracted.is_entry_file
                && row.pkg_idx.is_some_and(|i| packages[i].is_library_root),
        });

        let total_lines = row.source.lines().count().max(1);
        let code_lines = count_code_lines(&row.source, row.language);

        for c in &mut row.extracted.comments {
            c.file = file_id;
        }
        for s in &mut row.extracted.suppressions {
            s.file = file_id;
        }
        for b in &mut row.extracted.contracts {
            b.file = file_id;
        }
        model.contracts.extend(row.extracted.contracts);

        let ext_imports: Vec<String> = row
            .extracted
            .imports
            .iter()
            .filter(|i| i.is_external)
            .map(|i| i.raw_path.clone())
            .collect();

        model.files.push(SourceFile {
            id: file_id,
            path: row.rel_path.clone(),
            language: row.language,
            module: module_id,
            total_lines,
            code_lines,
            is_test_file: row.extracted.is_test_file,
            is_entry_file: row.extracted.is_entry_file,
            source: row.source,
            comments: row.extracted.comments,
            suppressions: row.extracted.suppressions,
            external_imports: ext_imports,
        });

        let base_item_id = model.items.len();
        let sep = row.language.separator();
        for ex in row.extracted.items {
            let iid = ItemId(model.items.len() as u32);
            let qual_name = match &ex.owner_name {
                Some(owner) => format!("{}{sep}{owner}{sep}{}", row.extracted.module_qual, ex.name),
                None => format!("{}{sep}{}", row.extracted.module_qual, ex.name),
            };
            if let Some(w) = ex.wrapper_target {
                pending_wrappers.push((iid, module_id, w));
            }
            model.items.push(Item {
                id: iid,
                file: file_id,
                module: module_id,
                kind: ex.kind,
                name: ex.name,
                qual_name,
                owner_name: ex.owner_name,
                owner_type: None,
                visibility: ex.visibility,
                trait_impl: ex.trait_impl,
                is_async: ex.is_async,
                is_test: ex.is_test,
                is_entrypoint: ex.is_entrypoint,
                start_line: ex.start_line,
                end_line: ex.end_line,
                start_byte: ex.start_byte,
                end_byte: ex.end_byte,
                metrics: codeknife_core::model::ItemMetrics {
                    lines: ex.end_line.saturating_sub(ex.start_line) + 1,
                    cyclomatic: ex.cyclomatic,
                    cognitive: ex.cognitive,
                    max_nesting: ex.max_nesting,
                    param_count: ex.params.len(),
                    bool_param_count: ex.params.iter().filter(|p| p.is_bool).count(),
                    ast_node_count: ex.ast_node_count,
                },
                params: ex.params,
                fields: ex.fields,
                body_sha256: ex.body_sha256,
                norm_tokens: ex.norm_tokens,
                statement_blocks: ex.statement_blocks,
                accessed_fields: ex.accessed_fields,
                guarded_params: ex.guarded_params,
            });
        }

        for r in row.extracted.references {
            pending_refs.push((
                base_item_idx(&r, base_item_id),
                r,
                module_id,
                file_id,
                row.rel_path.clone(),
            ));
        }
        for imp in row.extracted.imports {
            raw_imports.push((file_id, module_id, row.rel_path.clone(), imp));
        }
        for t in row.extracted.tests {
            let item_id = ItemId((base_item_id + t.item_idx) as u32);
            pending_tests.push((item_id, file_id, t));
        }
    }

    model.rebuild_indices();
    link_owners_wrappers_and_refs(
        &mut model,
        pending_wrappers,
        pending_refs,
        raw_imports,
        pending_tests,
    );
    Ok(model)
}

fn base_item_idx(r: &ExtractedRef, base: usize) -> usize {
    r.from_item_idx.map(|i| base + i).unwrap_or(usize::MAX)
}

fn find_owning_package(rel_path: &str, lang: Language, pkgs: &[PackageRoot]) -> Option<usize> {
    let mut best: Option<(usize, usize)> = None;
    for (idx, pkg) in pkgs.iter().enumerate() {
        if pkg.language != lang {
            continue;
        }
        let matches = pkg.rel_dir.is_empty()
            || rel_path == pkg.rel_dir
            || rel_path.starts_with(&format!("{}/", pkg.rel_dir));
        if matches {
            let len = pkg.rel_dir.len();
            if best.map(|(_, b)| len >= b).unwrap_or(true) {
                best = Some((idx, len));
            }
        }
    }
    best.map(|(i, _)| i)
}

fn link_owners_wrappers_and_refs(
    model: &mut CodeModel,
    pending_wrappers: Vec<(ItemId, NodeId, ExtractedWrapper)>,
    pending_refs: Vec<(usize, ExtractedRef, NodeId, FileId, String)>,
    raw_imports: Vec<(FileId, NodeId, String, ExtractedImport)>,
    pending_tests: Vec<(ItemId, FileId, ExtractedTest)>,
) {
    // Link owner types and fields.
    let mut type_by_mod_name: HashMap<(NodeId, String), ItemId> = HashMap::new();
    let mut type_by_name: HashMap<String, ItemId> = HashMap::new();
    let mut field_by_owner: HashMap<(ItemId, String), ItemId> = HashMap::new();

    for item in &model.items {
        if matches!(
            item.kind,
            ItemKind::Struct
                | ItemKind::Class
                | ItemKind::Enum
                | ItemKind::Trait
                | ItemKind::Interface
        ) {
            type_by_mod_name.insert((item.module, item.name.clone()), item.id);
            type_by_name.entry(item.name.clone()).or_insert(item.id);
        }
    }

    for i in 0..model.items.len() {
        if let Some(owner) = model.items[i].owner_name.clone() {
            let m = model.items[i].module;
            let owner_id = type_by_mod_name
                .get(&(m, owner.clone()))
                .or_else(|| type_by_name.get(&owner))
                .copied();
            model.items[i].owner_type = owner_id;
            if model.items[i].kind == ItemKind::Field
                && let Some(oid) = owner_id
            {
                field_by_owner.insert((oid, model.items[i].name.clone()), model.items[i].id);
            }
        }
    }

    // Resolve imports per file using the file's language adapter.
    let mut imports_by_file: HashMap<FileId, Vec<NodeId>> = HashMap::new();
    for (fid, from_mod, rel_path, imp) in raw_imports {
        let lang = model.file(fid).language;
        let adp = crate::adapter_for(lang);
        if let Some(to_mod) = adp.resolve_module(from_mod, &rel_path, &imp.raw_path, &model.tree) {
            imports_by_file.entry(fid).or_default().push(to_mod);
            model.imports.push(ImportEdge {
                from_file: fid,
                from_module: from_mod,
                to_module: to_mod,
                raw_path: imp.raw_path,
                line: imp.line,
            });
        }
    }

    // Link wrappers.
    for (wid, mod_id, w) in pending_wrappers {
        match w {
            ExtractedWrapper::Forwarder { target_name } => {
                if let Some(tid) =
                    resolve_target_item(model, mod_id, None, &target_name, &imports_by_file, None)
                {
                    model
                        .wrappers
                        .insert(wid, WrapperKind::Forwarder { target: tid });
                }
            }
            ExtractedWrapper::FieldAccessor {
                owner_name,
                field_name,
                mutable,
            } => {
                if let Some(&oid) = type_by_mod_name
                    .get(&(mod_id, owner_name.clone()))
                    .or_else(|| type_by_name.get(&owner_name))
                    && let Some(&fid) = field_by_owner.get(&(oid, field_name))
                {
                    model.wrappers.insert(
                        wid,
                        WrapperKind::FieldAccessor {
                            field: fid,
                            mutable,
                        },
                    );
                }
            }
        }
    }

    // Link references.
    for (from_idx, r, from_mod, from_file, _) in pending_refs {
        let from_item = (from_idx < model.items.len()).then_some(ItemId(from_idx as u32));
        let target_item = resolve_target_item(
            model,
            from_mod,
            r.qualifier.as_deref(),
            &r.target_name,
            &imports_by_file,
            Some(from_file),
        );
        let target_module = target_item.map(|id| model.items[id.0 as usize].module);
        model.references.push(Reference {
            from_file,
            from_module: from_mod,
            from_item,
            target_name: r.target_name,
            target_item,
            target_module,
            kind: r.kind,
            line: r.line,
            in_test: r.in_test,
        });
    }

    for (item_id, fid, t) in pending_tests {
        model.tests.push(TestUnit {
            id: item_id,
            file: fid,
            name: t.name,
            start_line: t.start_line,
            end_line: t.end_line,
            line_count: t.end_line.saturating_sub(t.start_line) + 1,
            total_assertions: t.total_assertions,
            weak_assertions: t.weak_assertions,
            mock_setups: t.mock_setups,
            mock_assertions: t.mock_assertions,
            control_flow_branches: t.control_flow_branches,
            impl_coupled_assertions: t.impl_coupled_assertions,
            flake_smells: t.flake_smells,
        });
    }
}

fn resolve_target_item(
    model: &CodeModel,
    from_mod: NodeId,
    qualifier: Option<&str>,
    target_name: &str,
    imports_by_file: &HashMap<FileId, Vec<NodeId>>,
    from_file: Option<FileId>,
) -> Option<ItemId> {
    let candidates = model.items_by_name.get(target_name)?;
    if candidates.len() == 1 {
        return Some(candidates[0]);
    }
    if let Some(q) = qualifier {
        for &cid in candidates {
            let item = &model.items[cid.0 as usize];
            if item.owner_name.as_deref() == Some(q) || item.qual_name.contains(q) {
                return Some(cid);
            }
        }
    }
    // Prefer same module, then imported modules.
    if let Some(&same) = candidates
        .iter()
        .find(|&&cid| model.items[cid.0 as usize].module == from_mod)
    {
        return Some(same);
    }
    if let Some(fid) = from_file
        && let Some(imps) = imports_by_file.get(&fid)
    {
        for &cid in candidates {
            if imps.contains(&model.items[cid.0 as usize].module) {
                return Some(cid);
            }
        }
    }
    None
}
