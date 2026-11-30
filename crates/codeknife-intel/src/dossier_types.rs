//! Shared data structures for `codeknife dossier` reports.

use std::collections::BTreeMap;

use anyhow::{Context, Result};
use codeknife_core::config::ArchConfig;
use codeknife_core::finding::Finding;
use codeknife_core::graph::Graph;
use codeknife_core::ir::MetricsIr;
use codeknife_core::model::CodeModel;
use serde::{Deserialize, Serialize};

use crate::recipe_types::RefactorRecipe;
use crate::reuse::ReuseCandidate;
use crate::work_orders::WorkOrder;

pub struct DossierInput<'a> {
    pub model: &'a CodeModel,
    pub graph: &'a Graph,
    pub findings: &'a [Finding],
    pub metrics: &'a MetricsIr,
    pub churn_counts: &'a BTreeMap<String, usize>,
    pub arch: Option<&'a ArchConfig>,
    pub target: Option<&'a str>,
    pub top: usize,
    pub budget_chars: usize,
    pub autofix_candidates: usize,
    pub smart_test_commands: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceExcerpt {
    pub file: String,
    pub start_line: usize,
    pub end_line: usize,
    pub content: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DossierSummary {
    pub files_scanned: usize,
    pub total_findings: usize,
    pub errors: usize,
    pub warnings: usize,
    pub infos: usize,
    pub autofixable_findings: usize,
    pub judgment_findings: usize,
    pub work_order_count: usize,
    pub risk_level: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TargetDossier {
    pub query: String,
    pub resolved_kind: String,
    pub file: String,
    pub symbol: Option<String>,
    pub start_line: usize,
    pub end_line: usize,
    pub metrics_summary: String,
    pub blast_callers: usize,
    pub blast_files: usize,
    pub entrypoints: Vec<String>,
    pub covering_tests: Vec<String>,
    pub boundary_contracts: Vec<String>,
    pub churn_commits: usize,
    pub layer_rules: Vec<String>,
    pub reusable_peers: Vec<ReuseCandidate>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub recipes: Vec<RefactorRecipe>,
    pub excerpt: Option<SourceExcerpt>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Dossier {
    pub mode: String,
    pub summary: DossierSummary,
    pub target: Option<TargetDossier>,
    pub work_orders: Vec<WorkOrder>,
    pub excerpts: Vec<SourceExcerpt>,
    pub test_commands: Vec<String>,
    pub guardrails: Vec<String>,
}

impl Dossier {
    /// Serializes the dossier into pretty-printed JSON.
    pub fn to_json(&self) -> Result<String> {
        serde_json::to_string_pretty(self).context("serializing dossier JSON")
    }
}
