//! Shared dependency declaration record used by manifest parsers.

use codeknife_core::model::Language;

#[derive(Debug, Clone)]
pub struct DeclaredDep {
    pub name: String,
    pub ecosystem: Language,
    pub manifest_path: String,
    pub line: usize,
    pub is_dev: bool,
}
