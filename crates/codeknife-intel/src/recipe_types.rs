//! Structured deterministic refactor recipes attached to work orders and dossiers.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloneDiffParam {
    pub suggested_name: String,
    pub kind: String,
    pub values: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloneRefactorRecipe {
    pub copies: Vec<String>,
    pub shared_structure_pct: u8,
    pub diverging_params: Vec<CloneDiffParam>,
    pub renamed_locals: Vec<String>,
    pub suggested_signature: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SplitPartition {
    pub suggested_name: String,
    pub methods: Vec<String>,
    pub fields: Vec<String>,
    pub inbound_callers: Vec<String>,
    pub outbound_deps: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CohesionSplitRecipe {
    pub scope: String,
    pub target: String,
    pub shared_fields: Vec<String>,
    pub partitions: Vec<SplitPartition>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RefactorRecipe {
    CloneExtract(CloneRefactorRecipe),
    CohesionSplit(CohesionSplitRecipe),
}

impl RefactorRecipe {
    /// Returns a compact single-line summary suitable for agent output and work-order steps.
    #[must_use]
    pub fn summary_line(&self) -> String {
        match self {
            Self::CloneExtract(c) => format_clone_summary(c),
            Self::CohesionSplit(s) => format_split_summary(s),
        }
    }
}

fn format_clone_summary(c: &CloneRefactorRecipe) -> String {
    let params = if c.diverging_params.is_empty() {
        "none (rename-only)".to_string()
    } else {
        c.diverging_params
            .iter()
            .map(|p| format!("{} [{}]", p.suggested_name, p.values.join(" | ")))
            .collect::<Vec<_>>()
            .join(", ")
    };
    format!(
        "clone_extract ({}% shared across {} copies) params=[{params}] -> {}",
        c.shared_structure_pct,
        c.copies.len(),
        c.suggested_signature
    )
}

fn format_split_summary(s: &CohesionSplitRecipe) -> String {
    let parts = s
        .partitions
        .iter()
        .map(|p| {
            format!(
                "{}({}m/{}f)",
                p.suggested_name,
                p.methods.len(),
                p.fields.len()
            )
        })
        .collect::<Vec<_>>()
        .join(" | ");
    let shared = if s.shared_fields.is_empty() {
        String::new()
    } else {
        format!(" shared=[{}]", s.shared_fields.join(", "))
    };
    format!(
        "cohesion_split {} `{}` into {} partitions: {parts}{shared}",
        s.scope,
        s.target,
        s.partitions.len()
    )
}
