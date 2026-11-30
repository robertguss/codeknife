//! Intermediate AST extraction types and language adapter data contracts.

use std::path::Path;

use anyhow::Result;
use codeknife_core::model::{
    BoundaryToken, Item, ItemKind, Language, ModuleTree, NodeId, ParamInfo, RawComment, RefKind,
    SourceFile, StatementBlock, Suppression, Visibility,
};
use serde::{Deserialize, Serialize};
use tree_sitter::{Node, Tree};

use crate::complexity::ComplexityStats;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackageRoot {
    pub name: String,
    pub rel_dir: String,
    pub language: Language,
    pub is_library_root: bool,
    #[serde(default)]
    pub ts_base_url: Option<String>,
    #[serde(default)]
    pub ts_paths: Vec<(String, Vec<String>)>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExtractedItem {
    pub kind: ItemKind,
    pub name: String,
    pub owner_name: Option<String>,
    pub visibility: Visibility,
    pub trait_impl: bool,
    pub is_async: bool,
    pub is_test: bool,
    pub is_entrypoint: bool,
    #[serde(default)]
    pub is_mutating_method: bool,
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

impl ExtractedItem {
    /// Creates a baseline declaration record from a tree-sitter AST `node`.
    #[must_use]
    pub fn decl(kind: ItemKind, name: String, visibility: Visibility, node: Node<'_>) -> Self {
        Self {
            kind,
            name,
            owner_name: None,
            visibility,
            trait_impl: false,
            is_async: false,
            is_test: false,
            is_entrypoint: false,
            is_mutating_method: false,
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
        }
    }

    #[must_use]
    pub fn with_owner(mut self, owner: Option<&str>) -> Self {
        self.owner_name = owner.map(str::to_string);
        self
    }

    #[must_use]
    pub fn with_fields(mut self, fields: Vec<String>) -> Self {
        self.fields = fields;
        self
    }

    #[must_use]
    pub fn with_test(mut self, is_test: bool) -> Self {
        self.is_test = is_test;
        self
    }

    #[must_use]
    pub fn with_complexity(mut self, stats: ComplexityStats) -> Self {
        self.cyclomatic = stats.cyclomatic.max(1);
        self.cognitive = stats.cognitive;
        self.max_nesting = stats.max_nesting;
        self.ast_node_count = stats.ast_node_count;
        self
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExtractedImport {
    pub raw_path: String,
    pub line: usize,
    pub is_external: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExtractedRef {
    pub from_item_idx: Option<usize>,
    pub target_name: String,
    pub qualifier: Option<String>,
    pub kind: RefKind,
    pub line: usize,
    pub in_test: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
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

#[derive(Debug, Clone, Serialize, Deserialize)]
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
    ArithmeticFlip,
    DeleteGuard,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MutationSite {
    pub file: String,
    pub fn_symbol: String,
    pub line: usize,
    pub start_byte: usize,
    pub end_byte: usize,
    #[serde(default)]
    pub expr_span: Option<(usize, usize)>,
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
    pub file_id: codeknife_core::model::FileId,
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
