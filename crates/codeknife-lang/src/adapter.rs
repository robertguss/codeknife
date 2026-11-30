//! `LanguageAdapter` trait and single-pass `build_code_model` pipeline.

use std::path::{Path, PathBuf};

use anyhow::Result;
use codeknife_core::config::Config;
use codeknife_core::model::{
    CodeModel, FileId, Item, ItemId, ItemMetrics, Language, ModuleTree, NewNode, NodeId, NodeKind,
    SourceFile,
};
use codeknife_core::walker::{
    DiscoveredFile, build_excludes, is_generated_source, walk_source_files,
};
use rayon::prelude::*;

use crate::common::count_code_lines;
use crate::registry::adapter_for;
use crate::resolve::{PendingLinks, link_all};
pub use crate::types::{
    ExtractedFile, ExtractedImport, ExtractedItem, ExtractedRef, ExtractedTest, ExtractedWrapper,
    LanguageAdapter, MutationOp, MutationSite, PackageRoot, ParseContext, TestCommandSpec,
};

/// Parses the repository once in parallel and constructs the complete `CodeModel`.
pub fn build_code_model(root: &Path, cfg: &Config) -> Result<CodeModel> {
    let excludes = build_excludes(&cfg.exclude)?;
    let discovered = walk_source_files(root, &excludes)?;
    build_code_model_for_files(root, &discovered)
}

/// Parses a pre-filtered list of discovered files into a `CodeModel`.
pub fn build_code_model_for_files(root: &Path, discovered: &[DiscoveredFile]) -> Result<CodeModel> {
    let packages = discover_all_packages(root);
    let rows = parse_files_parallel(root, discovered, &packages);

    let mut builder = ModelBuilder::new(root, packages);
    builder.ingest(rows);
    Ok(builder.finish())
}

struct ParsedRow {
    rel_path: String,
    language: Language,
    source: String,
    extracted: ExtractedFile,
    pkg_idx: Option<usize>,
}

struct ModelBuilder {
    model: CodeModel,
    packages: Vec<PackageRoot>,
    pkg_nodes: Vec<NodeId>,
    pending: PendingLinks,
}

impl ModelBuilder {
    fn new(root: &Path, packages: Vec<PackageRoot>) -> Self {
        let mut model = CodeModel {
            root: PathBuf::from(root),
            tree: ModuleTree::new(),
            ..Default::default()
        };
        let pkg_nodes = packages
            .iter()
            .map(|pkg| {
                model.tree.add_node(NewNode {
                    kind: NodeKind::Package,
                    name: pkg.name.clone(),
                    qual_name: format!("{}:{}", pkg.language.as_str(), pkg.name),
                    parent: NodeId(0),
                    dir_path: pkg.rel_dir.clone(),
                    language: Some(pkg.language),
                    is_library_root: pkg.is_library_root,
                })
            })
            .collect();
        Self {
            model,
            packages,
            pkg_nodes,
            pending: PendingLinks {
                wrappers: Vec::new(),
                refs: Vec::new(),
                raw_imports: Vec::new(),
                tests: Vec::new(),
            },
        }
    }

    fn ingest(&mut self, rows: Vec<ParsedRow>) {
        for (new_fid, row) in rows.into_iter().enumerate() {
            let file_id = FileId(new_fid as u32);
            let module_id = self.register_module(&row);
            self.append_row(file_id, module_id, row);
        }
    }

    fn register_module(&mut self, row: &ParsedRow) -> NodeId {
        let parent = row.pkg_idx.map(|i| self.pkg_nodes[i]).unwrap_or(NodeId(0));
        let is_lib_root = row.extracted.is_entry_file
            && row
                .pkg_idx
                .is_some_and(|i| self.packages[i].is_library_root);
        self.model.tree.add_node(NewNode {
            kind: NodeKind::Module,
            name: row.extracted.module_name.clone(),
            qual_name: row.extracted.module_qual.clone(),
            parent,
            dir_path: row.extracted.module_dir.clone(),
            language: Some(row.language),
            is_library_root: is_lib_root,
        })
    }

    fn append_row(&mut self, file_id: FileId, module_id: NodeId, mut row: ParsedRow) {
        retag_file_records(&mut row.extracted, file_id);
        self.model.contracts.append(&mut row.extracted.contracts);
        let items = std::mem::take(&mut row.extracted.items);
        let refs = std::mem::take(&mut row.extracted.references);
        let imports = std::mem::take(&mut row.extracted.imports);
        let tests = std::mem::take(&mut row.extracted.tests);
        let mod_qual = row.extracted.module_qual.clone();
        let rel_path = row.rel_path.clone();
        let language = row.language;
        self.model
            .files
            .push(build_source_file((file_id, module_id), row, &imports));
        let scope = RowScope {
            file_id,
            module_id,
            rel_path: &rel_path,
            language,
            mod_qual: &mod_qual,
        };
        let mut payload = RowPayload {
            items,
            refs,
            imports,
            tests,
        };
        self.append_row_symbols(&scope, &mut payload);
    }

    fn append_row_symbols(&mut self, scope: &RowScope<'_>, payload: &mut RowPayload) {
        let base_item_id = self.model.items.len();
        for ex in std::mem::take(&mut payload.items) {
            let iid = ItemId(self.model.items.len() as u32);
            if let Some(w) = ex.wrapper_target.clone() {
                self.pending.wrappers.push((iid, scope.module_id, w));
            }
            self.model.items.push(finalize_item(scope, iid, ex));
        }
        for r in std::mem::take(&mut payload.refs) {
            let from_idx = r
                .from_item_idx
                .map(|i| base_item_id + i)
                .unwrap_or(usize::MAX);
            self.pending
                .refs
                .push((from_idx, r, scope.module_id, scope.file_id));
        }
        for imp in std::mem::take(&mut payload.imports) {
            self.pending.raw_imports.push((
                scope.file_id,
                scope.module_id,
                scope.rel_path.to_string(),
                imp,
            ));
        }
        for t in std::mem::take(&mut payload.tests) {
            let item_id = ItemId((base_item_id + t.item_idx) as u32);
            self.pending.tests.push((item_id, scope.file_id, t));
        }
    }

    fn finish(mut self) -> CodeModel {
        self.model.rebuild_indices();
        link_all(&mut self.model, self.pending);
        self.model
    }
}

fn retag_file_records(extracted: &mut ExtractedFile, file_id: FileId) {
    for c in &mut extracted.comments {
        c.file = file_id;
    }
    for s in &mut extracted.suppressions {
        s.file = file_id;
    }
    for b in &mut extracted.contracts {
        b.file = file_id;
    }
}

fn build_source_file(
    (file_id, module_id): (FileId, NodeId),
    row: ParsedRow,
    imports: &[ExtractedImport],
) -> SourceFile {
    let external_imports = imports
        .iter()
        .filter(|i| i.is_external)
        .map(|i| i.raw_path.clone())
        .collect();
    SourceFile {
        id: file_id,
        path: row.rel_path,
        language: row.language,
        module: module_id,
        total_lines: row.source.lines().count().max(1),
        code_lines: count_code_lines(&row.source, row.language),
        is_test_file: row.extracted.is_test_file,
        is_entry_file: row.extracted.is_entry_file,
        source: row.source,
        comments: row.extracted.comments,
        suppressions: row.extracted.suppressions,
        external_imports,
    }
}

struct RowScope<'a> {
    file_id: FileId,
    module_id: NodeId,
    rel_path: &'a str,
    language: Language,
    mod_qual: &'a str,
}

struct RowPayload {
    items: Vec<ExtractedItem>,
    refs: Vec<ExtractedRef>,
    imports: Vec<ExtractedImport>,
    tests: Vec<ExtractedTest>,
}

fn compute_item_metrics(ex: &ExtractedItem) -> ItemMetrics {
    ItemMetrics {
        lines: ex.end_line.saturating_sub(ex.start_line) + 1,
        cyclomatic: ex.cyclomatic,
        cognitive: ex.cognitive,
        max_nesting: ex.max_nesting,
        param_count: ex.params.len(),
        bool_param_count: ex.params.iter().filter(|p| p.is_bool).count(),
        ast_node_count: ex.ast_node_count,
    }
}

fn finalize_item(scope: &RowScope<'_>, id: ItemId, ex: ExtractedItem) -> Item {
    let sep = scope.language.separator();
    let qual_name = match &ex.owner_name {
        Some(owner) => format!("{}{sep}{owner}{sep}{}", scope.mod_qual, ex.name),
        None => format!("{}{sep}{}", scope.mod_qual, ex.name),
    };
    let metrics = compute_item_metrics(&ex);
    Item {
        id,
        file: scope.file_id,
        module: scope.module_id,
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
        metrics,
        params: ex.params,
        fields: ex.fields,
        body_sha256: ex.body_sha256,
        norm_tokens: ex.norm_tokens,
        statement_blocks: ex.statement_blocks,
        accessed_fields: ex.accessed_fields,
        guarded_params: ex.guarded_params,
    }
}

fn discover_all_packages(root: &Path) -> Vec<PackageRoot> {
    let mut packages = Vec::new();
    for lang in [
        Language::Rust,
        Language::TypeScript,
        Language::JavaScript,
        Language::Python,
        Language::Go,
    ] {
        if let Ok(pkgs) = adapter_for(lang).discover_packages(root) {
            packages.extend(pkgs);
        }
    }
    packages
}

fn parse_files_parallel(
    root: &Path,
    discovered: &[DiscoveredFile],
    packages: &[PackageRoot],
) -> Vec<ParsedRow> {
    discovered
        .par_iter()
        .enumerate()
        .filter_map(|(idx, df)| parse_single_file(root, idx, df, packages))
        .collect()
}

fn parse_single_file(
    root: &Path,
    idx: usize,
    df: &DiscoveredFile,
    packages: &[PackageRoot],
) -> Option<ParsedRow> {
    let source = std::fs::read_to_string(&df.abs_path).ok()?;
    if is_generated_source(&source) {
        return None;
    }
    let tree = crate::common::parse_source(df.language, &df.rel_path, &source)?;
    let pkg_idx = find_owning_package(&df.rel_path, df.language, packages);
    let adapter = adapter_for(df.language);
    let ctx = ParseContext {
        root,
        rel_path: &df.rel_path,
        source: &source,
        file_id: FileId(idx as u32),
        tree: &tree,
        package: pkg_idx.map(|i| &packages[i]),
    };
    let extracted = adapter.extract_file(&ctx).ok()?;
    Some(ParsedRow {
        rel_path: df.rel_path.clone(),
        language: df.language,
        source,
        extracted,
        pkg_idx,
    })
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
        if matches && best.map(|(_, b)| pkg.rel_dir.len() >= b).unwrap_or(true) {
            best = Some((idx, pkg.rel_dir.len()));
        }
    }
    best.map(|(i, _)| i)
}
