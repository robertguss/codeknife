//! Shared data models and rule categorization for Root-Cause Work Orders.

use std::collections::BTreeMap;

use codeknife_core::finding::{Blade, Finding, Severity};
use codeknife_core::graph::Graph;
use codeknife_core::ir::MetricsIr;
use codeknife_core::model::CodeModel;
use serde::{Deserialize, Serialize};

use crate::recipe_types::RefactorRecipe;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkOrderCategory {
    Security,
    Architecture,
    Correctness,
    Complexity,
    Duplication,
    DeadCode,
    Testing,
    Hygiene,
    DocsDeps,
}

impl WorkOrderCategory {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Security => "security",
            Self::Architecture => "architecture",
            Self::Correctness => "correctness",
            Self::Complexity => "complexity",
            Self::Duplication => "duplication",
            Self::DeadCode => "dead_code",
            Self::Testing => "testing",
            Self::Hygiene => "hygiene",
            Self::DocsDeps => "docs_deps",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrderFindingRef {
    pub rule: String,
    pub severity: Severity,
    pub line: usize,
    pub message: String,
    pub fix_hint: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WorkOrder {
    pub id: String,
    pub rank: usize,
    pub category: WorkOrderCategory,
    pub title: String,
    pub file: String,
    pub start_line: usize,
    pub end_line: usize,
    pub symbol: Option<String>,
    pub severity: Severity,
    pub priority_score: f32,
    pub rules: Vec<String>,
    pub finding_count: usize,
    pub autofixable: bool,
    pub root_cause: String,
    pub suggested_steps: Vec<String>,
    pub blast_callers: usize,
    pub blast_files: usize,
    pub covering_tests: Vec<String>,
    pub boundary_contracts: Vec<String>,
    pub churn_commits: usize,
    pub max_crap: Option<f64>,
    pub findings: Vec<OrderFindingRef>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub recipes: Vec<RefactorRecipe>,
}

pub struct WorkOrderInput<'a> {
    pub model: &'a CodeModel,
    pub graph: &'a Graph,
    pub findings: &'a [Finding],
    pub metrics: &'a MetricsIr,
    pub churn_counts: &'a BTreeMap<String, usize>,
    pub top: usize,
}

/// Returns true if `rule` has a deterministic fixer built into `codeknife fix`.
#[must_use]
pub fn is_autofixable_rule(rule: &str) -> bool {
    matches!(
        rule,
        "CK_CMT_STRIP"
            | "CK_DEAD_SYMBOL"
            | "CK_DEAD_UNUSED_IMPORT"
            | "CK_DEAD_ONE_CALLER_WRAPPER"
            | "CK_SLOP_DEBUG_LEFTOVER"
            | "CK_GUARD_SUPPRESSION_EXPIRED"
            | "CK_SLOP_NO_TIMEOUT"
            | "CK_DOC_DEAD_PATH"
            | "CK_DEP_UNUSED"
    )
}

pub(crate) fn categorize_finding(f: &Finding) -> WorkOrderCategory {
    if matches!(
        f.rule.as_str(),
        "CK_ARCH_LONG_FN"
            | "CK_ARCH_COGNITIVE"
            | "CK_ARCH_DEEP_NESTING"
            | "CK_ARCH_TOO_MANY_PARAMS"
    ) {
        return WorkOrderCategory::Complexity;
    }
    match f.blade {
        Blade::Sec | Blade::Guard => WorkOrderCategory::Security,
        Blade::Arch => WorkOrderCategory::Architecture,
        Blade::Clones => WorkOrderCategory::Duplication,
        Blade::Dead => WorkOrderCategory::DeadCode,
        Blade::Tests | Blade::Mutate => WorkOrderCategory::Testing,
        Blade::Deps | Blade::Docs => WorkOrderCategory::DocsDeps,
        Blade::Slop | Blade::Comments => WorkOrderCategory::Hygiene,
        Blade::Blast | Blade::Churn | Blade::Map => WorkOrderCategory::Correctness,
    }
}
