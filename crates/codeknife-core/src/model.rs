//! Arena-indexed polyglot code model populated once by `codeknife-lang` and queried by every blade.

use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct FileId(pub u32);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct NodeId(pub u32);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ItemId(pub u32);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ThingId(pub u32);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct TangleId(pub u32);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Language {
    Rust,
    TypeScript,
    JavaScript,
    Python,
    Go,
}

impl Language {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Language::Rust => "rust",
            Language::TypeScript => "typescript",
            Language::JavaScript => "javascript",
            Language::Python => "python",
            Language::Go => "go",
        }
    }

    #[must_use]
    pub fn parse(name: &str) -> Option<Self> {
        match name.to_ascii_lowercase().as_str() {
            "rust" | "rs" => Some(Language::Rust),
            "typescript" | "ts" | "tsx" => Some(Language::TypeScript),
            "javascript" | "js" | "jsx" | "mjs" | "cjs" => Some(Language::JavaScript),
            "python" | "py" => Some(Language::Python),
            "go" | "golang" => Some(Language::Go),
            _ => None,
        }
    }

    #[must_use]
    pub fn separator(self) -> &'static str {
        match self {
            Language::Rust => "::",
            Language::TypeScript | Language::JavaScript | Language::Go => "/",
            Language::Python => ".",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum NodeKind {
    Workspace,
    Package,
    Module,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TreeNode {
    pub id: NodeId,
    pub kind: NodeKind,
    pub name: String,
    pub qual_name: String,
    pub parent: Option<NodeId>,
    pub children: Vec<NodeId>,
    pub dir_path: String,
    pub language: Option<Language>,
    pub is_library_root: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ModuleTree {
    pub nodes: Vec<TreeNode>,
    pub by_qual: HashMap<String, NodeId>,
}

#[derive(Debug, Clone)]
pub struct NewNode {
    pub kind: NodeKind,
    pub name: String,
    pub qual_name: String,
    pub parent: NodeId,
    pub dir_path: String,
    pub language: Option<Language>,
    pub is_library_root: bool,
}

impl ModuleTree {
    #[must_use]
    pub fn new() -> Self {
        let root = TreeNode {
            id: NodeId(0),
            kind: NodeKind::Workspace,
            name: String::new(),
            qual_name: String::new(),
            parent: None,
            children: Vec::new(),
            dir_path: String::new(),
            language: None,
            is_library_root: false,
        };
        let mut by_qual = HashMap::new();
        by_qual.insert(String::new(), NodeId(0));
        Self {
            nodes: vec![root],
            by_qual,
        }
    }

    pub fn add_node(&mut self, spec: NewNode) -> NodeId {
        if let Some(&existing) = self.by_qual.get(&spec.qual_name) {
            return existing;
        }
        let id = NodeId(self.nodes.len() as u32);
        self.nodes.push(TreeNode {
            id,
            kind: spec.kind,
            name: spec.name,
            qual_name: spec.qual_name.clone(),
            parent: Some(spec.parent),
            children: Vec::new(),
            dir_path: spec.dir_path,
            language: spec.language,
            is_library_root: spec.is_library_root,
        });
        self.nodes[spec.parent.0 as usize].children.push(id);
        self.by_qual.insert(spec.qual_name, id);
        id
    }

    #[must_use]
    pub fn get(&self, id: NodeId) -> Option<&TreeNode> {
        self.nodes.get(id.0 as usize)
    }

    #[must_use]
    pub fn ancestors(&self, mut id: NodeId) -> Vec<NodeId> {
        let mut out = Vec::new();
        loop {
            out.push(id);
            match self.nodes[id.0 as usize].parent {
                Some(p) => id = p,
                None => break,
            }
        }
        out
    }
}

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

/// Unified polyglot codebase model.
#[derive(Debug, Clone, Default)]
pub struct CodeModel {
    pub root: PathBuf,
    pub tree: ModuleTree,
    pub files: Vec<SourceFile>,
    pub items: Vec<Item>,
    pub imports: Vec<ImportEdge>,
    pub references: Vec<Reference>,
    pub wrappers: HashMap<ItemId, WrapperKind>,
    pub contracts: Vec<BoundaryToken>,
    pub tests: Vec<TestUnit>,
    pub files_by_path: BTreeMap<String, FileId>,
    pub items_by_qual: HashMap<String, Vec<ItemId>>,
    pub items_by_name: HashMap<String, Vec<ItemId>>,
    pub dir_entries: BTreeMap<String, Vec<String>>,
}

impl CodeModel {
    #[must_use]
    pub fn file(&self, id: FileId) -> &SourceFile {
        &self.files[id.0 as usize]
    }

    #[must_use]
    pub fn item(&self, id: ItemId) -> &Item {
        &self.items[id.0 as usize]
    }

    /// Rebuilds lookup indices after all files and items are inserted.
    pub fn rebuild_indices(&mut self) {
        self.files_by_path.clear();
        self.items_by_qual.clear();
        self.items_by_name.clear();
        self.dir_entries.clear();

        for file in &self.files {
            self.files_by_path.insert(file.path.clone(), file.id);
            let mut cur = file.path.as_str();
            while let Some((parent, leaf)) = cur.rsplit_once('/') {
                let entry = self.dir_entries.entry(parent.to_string()).or_default();
                let child = if cur == file.path {
                    leaf.to_string()
                } else {
                    format!("{leaf}/")
                };
                if !entry.contains(&child) {
                    entry.push(child);
                }
                cur = parent;
            }
            if !file.path.contains('/') {
                let entry = self.dir_entries.entry(String::new()).or_default();
                if !entry.contains(&file.path) {
                    entry.push(file.path.clone());
                }
            }
        }

        for item in &self.items {
            self.items_by_qual
                .entry(item.qual_name.clone())
                .or_default()
                .push(item.id);
            self.items_by_name
                .entry(item.name.clone())
                .or_default()
                .push(item.id);
        }
    }
}
