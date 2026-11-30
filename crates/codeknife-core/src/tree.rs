//! Hierarchical workspace/package/module tree for polyglot dependency tracking.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use crate::ids::{Language, NodeId};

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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModuleTree {
    pub nodes: Vec<TreeNode>,
    pub by_qual: HashMap<String, NodeId>,
}

impl Default for ModuleTree {
    fn default() -> Self {
        Self::new()
    }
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
    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    pub fn iter_modules(&self) -> impl Iterator<Item = &TreeNode> {
        self.nodes.iter().skip(1)
    }

    #[must_use]
    pub fn get(&self, id: NodeId) -> Option<&TreeNode> {
        self.nodes.get(id.0 as usize)
    }

    #[must_use]
    pub fn ancestors(&self, mut id: NodeId) -> Vec<NodeId> {
        let mut out = Vec::new();
        while let Some(node) = self.nodes.get(id.0 as usize) {
            if out.contains(&id) {
                break;
            }
            out.push(id);
            match node.parent {
                Some(p) => id = p,
                None => break,
            }
        }
        out
    }
}
