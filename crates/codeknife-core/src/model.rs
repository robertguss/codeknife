//! Arena-indexed polyglot code model populated once by `codeknife-lang` and queried by every blade.

use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;

pub use crate::ids::{FileId, ItemId, Language, NodeId, TangleId, ThingId};
pub use crate::symbols::{
    BoundaryKind, BoundaryToken, CommentStyle, ImportEdge, Item, ItemKind, ItemMetrics, ParamInfo,
    RawComment, RefKind, Reference, SourceFile, StatementBlock, Suppression, SuppressionKind,
    TestUnit, Visibility, WrapperKind,
};
pub use crate::tree::{ModuleTree, NewNode, NodeKind, TreeNode};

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

    #[must_use]
    pub fn module_qual_name(&self, id: NodeId) -> String {
        self.tree
            .get(id)
            .filter(|n| !n.qual_name.is_empty())
            .map(|n| n.qual_name.clone())
            .unwrap_or_else(|| "root".to_string())
    }

    /// Rebuilds lookup indices after all files and items are inserted.
    pub fn rebuild_indices(&mut self) {
        self.files_by_path.clear();
        self.items_by_qual.clear();
        self.items_by_name.clear();
        self.dir_entries.clear();

        for idx in 0..self.files.len() {
            let path = self.files[idx].path.clone();
            let id = self.files[idx].id;
            self.files_by_path.insert(path.clone(), id);
            self.record_dir_ancestors(&path);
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

    fn record_dir_ancestors(&mut self, file_path: &str) {
        if !file_path.contains('/') {
            let entry = self.dir_entries.entry(String::new()).or_default();
            push_unique(entry, file_path);
            return;
        }
        let mut cur = file_path;
        while let Some((parent, leaf)) = cur.rsplit_once('/') {
            let entry = self.dir_entries.entry(parent.to_string()).or_default();
            let child = if cur == file_path {
                leaf.to_string()
            } else {
                format!("{leaf}/")
            };
            push_unique(entry, &child);
            cur = parent;
        }
    }
}

fn push_unique(vec: &mut Vec<String>, item: &str) {
    if !vec.iter().any(|existing| existing == item) {
        vec.push(item.to_string());
    }
}
