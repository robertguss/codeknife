//! Extracted symbol, comment, suppression, reference, contract, and test records.

use serde::{Deserialize, Serialize};

use crate::ids::{FileId, ItemId, Language, NodeId};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CommentStyle {
    Line,
    Block,
    Doc,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RawComment {
    pub file: FileId,
    pub start_line: usize,
    pub end_line: usize,
    pub start_byte: usize,
    pub end_byte: usize,
    pub text: String,
    pub style: CommentStyle,
    pub is_inline_trailing: bool,
    pub next_node_text: Option<String>,
    pub next_node_kind: Option<String>,
    pub enclosing_symbol: Option<String>,
    pub inside_function_body: bool,
    pub on_unsafe_block: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SuppressionKind {
    Safety,
    Style,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Suppression {
    pub file: FileId,
    pub line: usize,
    pub marker: String,
    pub full_line: String,
    pub kind: SuppressionKind,
    pub enclosing_symbol: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SourceFile {
    pub id: FileId,
    pub path: String,
    pub language: Language,
    pub module: NodeId,
    pub total_lines: usize,
    pub code_lines: usize,
    pub is_test_file: bool,
    pub is_entry_file: bool,
    pub source: String,
    pub comments: Vec<RawComment>,
    pub suppressions: Vec<Suppression>,
    pub external_imports: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ItemKind {
    Function,
    Method,
    Struct,
    Class,
    Enum,
    Trait,
    Interface,
    Field,
    Const,
    Route,
    Test,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Visibility {
    Private,
    Module,
    Public,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ItemMetrics {
    pub lines: usize,
    pub cyclomatic: usize,
    pub cognitive: usize,
    pub max_nesting: usize,
    pub param_count: usize,
    pub bool_param_count: usize,
    pub ast_node_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ParamInfo {
    pub name: String,
    pub ty: Option<String>,
    pub is_bool: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StatementBlock {
    pub start_line: usize,
    pub end_line: usize,
    pub line_count: usize,
    pub node_count: usize,
    pub norm_tokens: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Item {
    pub id: ItemId,
    pub file: FileId,
    pub module: NodeId,
    pub kind: ItemKind,
    pub name: String,
    pub qual_name: String,
    pub owner_name: Option<String>,
    pub owner_type: Option<ItemId>,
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
    pub metrics: ItemMetrics,
    pub params: Vec<ParamInfo>,
    pub fields: Vec<String>,
    pub body_sha256: String,
    pub norm_tokens: Vec<String>,
    pub statement_blocks: Vec<StatementBlock>,
    pub accessed_fields: Vec<String>,
    pub guarded_params: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RefKind {
    Call,
    FieldRead,
    FieldWrite,
    TypeRef,
    ImplTrait,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImportEdge {
    pub from_file: FileId,
    pub from_module: NodeId,
    pub to_module: NodeId,
    pub raw_path: String,
    pub line: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Reference {
    pub from_file: FileId,
    pub from_module: NodeId,
    pub from_item: Option<ItemId>,
    pub target_name: String,
    pub target_item: Option<ItemId>,
    pub target_module: Option<NodeId>,
    pub kind: RefKind,
    pub line: usize,
    pub in_test: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum WrapperKind {
    Forwarder { target: ItemId },
    FieldAccessor { field: ItemId, mutable: bool },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum BoundaryKind {
    SqlTable,
    HttpRoute,
    EnvVar,
    WireKey,
    FeatureFlag,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BoundaryToken {
    pub kind: BoundaryKind,
    pub token: String,
    pub file: FileId,
    pub line: usize,
    pub item: Option<ItemId>,
    pub extra: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TestUnit {
    pub id: ItemId,
    pub file: FileId,
    pub name: String,
    pub start_line: usize,
    pub end_line: usize,
    pub line_count: usize,
    pub total_assertions: usize,
    pub weak_assertions: usize,
    pub mock_setups: usize,
    pub mock_assertions: usize,
    pub control_flow_branches: usize,
    pub impl_coupled_assertions: usize,
    pub flake_smells: Vec<(usize, String)>,
}
