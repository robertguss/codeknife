//! Shared analysis options and changed-file filtering helpers for architecture checks.

use std::collections::BTreeSet;

use codeknife_core::config::ArchConfig;
use codeknife_core::model::{CodeModel, NodeId};

/// Input options controlling optional `arch.toml` rules and diff-scoped filtering.
#[derive(Debug, Clone, Default)]
pub struct ArchOptions<'a> {
    pub arch: Option<&'a ArchConfig>,
    pub changed_files: Option<&'a BTreeSet<String>>,
}

pub(crate) fn module_touches_changed(
    model: &CodeModel,
    node_id: NodeId,
    changed: Option<&BTreeSet<String>>,
) -> bool {
    let Some(filter) = changed else {
        return true;
    };
    model
        .files
        .iter()
        .any(|f| f.module == node_id && filter.contains(&f.path))
}
