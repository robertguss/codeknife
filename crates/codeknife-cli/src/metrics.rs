//! Metrics IR assembly, PR risk brief summarization, and `plan` work-order ranking.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;

use codeknife_arch::layers::edge_violation;
use codeknife_clones::ClonesResult;
use codeknife_core::finding::{Finding, PrRiskBrief, Severity};
use codeknife_core::git::ChangedFile;
use codeknife_core::ir::{FileMetric, MetricsIr, ModuleEdgeMetric, ModuleMetric, SCHEMA_VERSION};
use codeknife_core::model::{NodeId, Visibility};
use codeknife_tests::TestsResult;

use crate::context::AnalysisContext;

pub(crate) struct MetricsBuildInput<'a> {
    pub root: &'a Path,
    pub ctx: &'a AnalysisContext,
    pub findings: &'a [Finding],
    pub tests_res: &'a TestsResult,
    pub churn_counts: &'a BTreeMap<String, usize>,
    pub clones_res: &'a ClonesResult,
}

pub(crate) struct PrBriefInput<'a> {
    pub changed_files: &'a BTreeSet<String>,
    pub changed_map: Option<&'a BTreeMap<String, ChangedFile>>,
    pub findings: &'a [Finding],
    pub loosenings: &'a [String],
    pub tests_res: &'a TestsResult,
    pub churn_counts: &'a BTreeMap<String, usize>,
}

pub(crate) fn build_metrics_ir(input: &MetricsBuildInput<'_>) -> MetricsIr {
    MetricsIr {
        schema_version: SCHEMA_VERSION,
        root: input.root.display().to_string(),
        files: build_file_metrics(input.ctx, input.churn_counts),
        functions: input.tests_res.function_metrics.clone(),
        modules: build_module_metrics(input.ctx, input.findings),
        edges: build_module_edges(input.ctx),
        clone_clusters: input.clones_res.cluster_metrics.clone(),
    }
}

fn build_file_metrics(
    ctx: &AnalysisContext,
    churn_counts: &BTreeMap<String, usize>,
) -> Vec<FileMetric> {
    ctx.model
        .files
        .iter()
        .map(|f| FileMetric {
            path: f.path.clone(),
            language: f.language.as_str().to_string(),
            module: ctx.model.module_qual_name(f.module),
            total_lines: f.total_lines,
            code_lines: f.code_lines,
            comment_count: f.comments.len(),
            suppression_count: f.suppressions.len(),
            churn_commits: churn_counts.get(&f.path).copied().unwrap_or(0),
        })
        .collect()
}

fn build_module_metrics(ctx: &AnalysisContext, findings: &[Finding]) -> Vec<ModuleMetric> {
    let findings_by_mod = count_findings_by_module(ctx, findings);
    let mut items_by_mod: HashMap<NodeId, (usize, usize)> = HashMap::new();
    for item in &ctx.model.items {
        let entry = items_by_mod.entry(item.module).or_insert((0, 0));
        entry.1 += 1;
        if item.visibility == Visibility::Public {
            entry.0 += 1;
        }
    }
    ctx.model
        .tree
        .nodes
        .iter()
        .skip(1)
        .map(|n| {
            let q = ctx.model.module_qual_name(n.id);
            let (shown, total) = items_by_mod.get(&n.id).copied().unwrap_or((0, 0));
            ModuleMetric {
                qual_name: q.clone(),
                dir_path: n.dir_path.clone(),
                shown_items: shown,
                total_items: total,
                finding_count: findings_by_mod.get(&q).copied().unwrap_or(0),
            }
        })
        .collect()
}

fn count_findings_by_module(ctx: &AnalysisContext, findings: &[Finding]) -> HashMap<String, usize> {
    let file_to_mod: HashMap<&str, String> = ctx
        .model
        .files
        .iter()
        .map(|f| (f.path.as_str(), ctx.model.module_qual_name(f.module)))
        .collect();
    let mut counts: HashMap<String, usize> = HashMap::new();
    for f in findings {
        if let Some(m) = file_to_mod.get(f.location.file.as_str()) {
            *counts.entry(m.clone()).or_insert(0) += 1;
        }
    }
    counts
}

fn build_module_edges(ctx: &AnalysisContext) -> Vec<ModuleEdgeMetric> {
    let mut sample_file: HashMap<NodeId, &str> = HashMap::new();
    for sf in &ctx.model.files {
        sample_file.entry(sf.module).or_insert(sf.path.as_str());
    }
    let mut edge_acc: BTreeMap<(String, String), (usize, Option<String>)> = BTreeMap::new();
    for imp in &ctx.model.imports {
        let from_m = ctx.model.module_qual_name(imp.from_module);
        let to_m = ctx.model.module_qual_name(imp.to_module);
        if from_m == to_m {
            continue;
        }
        let from_file = ctx.model.file(imp.from_file).path.as_str();
        let to_file = sample_file.get(&imp.to_module).copied().unwrap_or("");
        let viol = ctx
            .arch
            .as_ref()
            .and_then(|a| edge_violation(from_file, to_file, false, a))
            .map(|(r, _)| r);
        let e = edge_acc.entry((from_m, to_m)).or_insert((0, None));
        e.0 += 1;
        if e.1.is_none() {
            e.1 = viol;
        }
    }
    edge_acc
        .into_iter()
        .map(|((from, to), (count, violated_rule))| ModuleEdgeMetric {
            from,
            to,
            count,
            violated_rule,
        })
        .collect()
}

pub(crate) fn build_pr_brief(input: &PrBriefInput<'_>) -> PrRiskBrief {
    let dirs: BTreeSet<&str> = input
        .changed_files
        .iter()
        .map(|p| p.rsplit_once('/').map(|(d, _)| d).unwrap_or("."))
        .collect();
    let diff_crap_max = compute_diff_crap_max(input);
    let errors = count_sev(input.findings, Severity::Error);
    let warnings = count_sev(input.findings, Severity::Warning);
    let review_risk =
        if errors > 0 || !input.loosenings.is_empty() || diff_crap_max.unwrap_or(0.0) >= 30.0 {
            "high"
        } else if warnings > 0 || input.changed_files.len() > 10 || dirs.len() > 4 {
            "medium"
        } else {
            "low"
        }
        .to_string();
    PrRiskBrief {
        changed_files: input.changed_files.len(),
        directories_touched: dirs.len(),
        diff_crap_max,
        new_suppressions: input
            .findings
            .iter()
            .filter(|f| f.rule.starts_with("CK_GUARD_"))
            .count(),
        new_dependencies: input
            .findings
            .iter()
            .filter(|f| f.rule == "CK_DEP_PHANTOM" || f.rule == "CK_DEP_SLOPSQUAT_RISK")
            .count(),
        review_risk,
        hotspots: rank_pr_hotspots(input),
    }
}

fn count_sev(findings: &[Finding], sev: Severity) -> usize {
    findings.iter().filter(|f| f.severity == sev).count()
}

fn compute_diff_crap_max(input: &PrBriefInput<'_>) -> Option<f64> {
    input
        .tests_res
        .function_metrics
        .iter()
        .filter(|fm| fn_in_diff(fm, input.changed_files, input.changed_map))
        .filter_map(|fm| fm.crap)
        .reduce(f64::max)
}

fn fn_in_diff(
    fm: &codeknife_core::ir::FunctionMetric,
    changed_files: &BTreeSet<String>,
    changed_map: Option<&BTreeMap<String, ChangedFile>>,
) -> bool {
    if !changed_files.contains(&fm.file) {
        return false;
    }
    let Some(cf) = changed_map.and_then(|m| m.get(&fm.file)) else {
        return true;
    };
    cf.added_or_modified_lines.is_empty()
        || cf
            .added_or_modified_lines
            .iter()
            .any(|&(s, e)| fm.start_line <= e && fm.end_line >= s)
}

fn rank_pr_hotspots(input: &PrBriefInput<'_>) -> Vec<String> {
    let mut ranked: Vec<(f64, String)> = input
        .changed_files
        .iter()
        .map(|p| {
            let churn = input.churn_counts.get(p).copied().unwrap_or(0) as f64;
            let file_f = input
                .findings
                .iter()
                .filter(|f| &f.location.file == p)
                .count() as f64;
            (churn * 2.0 + file_f * 5.0, p.clone())
        })
        .collect();
    ranked.sort_by(|a, b| {
        b.0.partial_cmp(&a.0)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.1.cmp(&b.1))
    });
    ranked.into_iter().take(5).map(|(_, p)| p).collect()
}

pub(crate) fn rank_plan_findings(
    findings: &[Finding],
    churn_counts: &BTreeMap<String, usize>,
    metrics: &MetricsIr,
    top: usize,
) -> Vec<Finding> {
    let crap_by_file = max_crap_by_file(metrics);
    let mut scored: Vec<(f32, Finding)> = findings
        .iter()
        .map(|f| score_plan_finding(f, churn_counts, &crap_by_file))
        .collect();
    scored.sort_by(|a, b| {
        b.0.partial_cmp(&a.0)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| b.1.severity.cmp(&a.1.severity))
            .then_with(|| a.1.location.file.cmp(&b.1.location.file))
            .then_with(|| a.1.location.start_line.cmp(&b.1.location.start_line))
    });
    dedup_top_findings(scored, top)
}

fn max_crap_by_file(metrics: &MetricsIr) -> HashMap<&str, f64> {
    let mut map: HashMap<&str, f64> = HashMap::new();
    for fm in &metrics.functions {
        if let Some(c) = fm.crap {
            let e = map.entry(fm.file.as_str()).or_insert(0.0);
            *e = e.max(c);
        }
    }
    map
}

fn score_plan_finding(
    f: &Finding,
    churn_counts: &BTreeMap<String, usize>,
    crap_by_file: &HashMap<&str, f64>,
) -> (f32, Finding) {
    let churn = churn_counts.get(&f.location.file).copied().unwrap_or(0) as f32;
    let mult = 1.0 + (churn.min(10.0) * 0.1);
    let crap = crap_by_file
        .get(f.location.file.as_str())
        .copied()
        .unwrap_or(0.0) as f32;
    let score = (f.impact_score * mult + crap.min(30.0) * 0.4).min(100.0);
    let mut updated = f.clone();
    updated.impact_score = score;
    (score, updated)
}

fn dedup_top_findings(scored: Vec<(f32, Finding)>, top: usize) -> Vec<Finding> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for (_, f) in scored {
        let key = (
            f.location.file.clone(),
            f.location.symbol.clone().unwrap_or_else(|| f.rule.clone()),
        );
        if seen.insert(key) {
            out.push(f);
            if out.len() >= top.max(1) {
                break;
            }
        }
    }
    out
}
