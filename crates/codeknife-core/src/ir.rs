//! Shared `.codeknife/metrics.json` intermediate representation (schema v1).

use std::path::Path;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

pub const IR_DIR: &str = ".codeknife";
pub const IR_FILE: &str = ".codeknife/metrics.json";
pub const SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MetricsIr {
    pub schema_version: u32,
    pub root: String,
    pub files: Vec<FileMetric>,
    pub functions: Vec<FunctionMetric>,
    pub modules: Vec<ModuleMetric>,
    pub edges: Vec<ModuleEdgeMetric>,
    #[serde(default)]
    pub clone_clusters: Vec<CloneClusterMetric>,
}

impl Default for MetricsIr {
    fn default() -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            root: String::new(),
            files: Vec::new(),
            functions: Vec::new(),
            modules: Vec::new(),
            edges: Vec::new(),
            clone_clusters: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileMetric {
    pub path: String,
    pub language: String,
    pub module: String,
    pub total_lines: usize,
    pub code_lines: usize,
    pub comment_count: usize,
    pub suppression_count: usize,
    pub churn_commits: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FunctionMetric {
    pub qual_name: String,
    pub file: String,
    pub module: String,
    pub start_line: usize,
    pub end_line: usize,
    pub lines: usize,
    pub cyclomatic: usize,
    pub cognitive: usize,
    pub coverage_pct: Option<f64>,
    pub crap: Option<f64>,
    pub mutants_killed: usize,
    pub mutants_survived: usize,
    pub mutants_uncovered: usize,
    pub body_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModuleMetric {
    pub qual_name: String,
    pub dir_path: String,
    pub shown_items: usize,
    pub total_items: usize,
    pub finding_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModuleEdgeMetric {
    pub from: String,
    pub to: String,
    pub count: usize,
    pub violated_rule: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CloneClusterMetric {
    pub signature: String,
    pub similarity: f64,
    pub locations: Vec<String>,
}

impl MetricsIr {
    pub fn write(&self, root: &Path) -> Result<()> {
        let dir = root.join(IR_DIR);
        std::fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
        let path = root.join(IR_FILE);
        let json = serde_json::to_string_pretty(self)?;
        std::fs::write(&path, json).with_context(|| format!("writing {}", path.display()))?;
        Ok(())
    }

    pub fn read(root: &Path) -> Result<Option<Self>> {
        let path = root.join(IR_FILE);
        if !path.exists() {
            return Ok(None);
        }
        let raw = std::fs::read_to_string(&path)
            .with_context(|| format!("reading {}", path.display()))?;
        let parsed: Self = serde_json::from_str(&raw).context("parsing .codeknife/metrics.json")?;
        Ok(Some(parsed))
    }
}
