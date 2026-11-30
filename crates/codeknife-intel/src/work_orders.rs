//! Cross-blade finding clustering and prioritized Root-Cause Work Orders.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use codeknife_blast::{BlastCone, BlastOptions, analyze as analyze_blast};
use codeknife_core::finding::{Finding, Severity};
use codeknife_core::graph::Graph;
use codeknife_core::hash::xxh3_hex;
use codeknife_core::ir::MetricsIr;
use codeknife_core::model::CodeModel;

use crate::recipes::recipes_for_findings;
use crate::work_order_types::categorize_finding;
pub use crate::work_order_types::{
    OrderFindingRef, WorkOrder, WorkOrderCategory, WorkOrderInput, is_autofixable_rule,
};

/// Groups actionable findings into ranked root-cause work orders enriched with churn, CRAP, and blast radius.
#[must_use]
pub fn synthesize_work_orders(input: &WorkOrderInput<'_>) -> Vec<WorkOrder> {
    let crap_map = build_crap_lookup(input.metrics);
    let mut clusters: BTreeMap<String, Vec<&Finding>> = BTreeMap::new();
    for f in input
        .findings
        .iter()
        .filter(|f| f.severity != Severity::Info)
    {
        clusters.entry(cluster_key(f)).or_default().push(f);
    }

    let mut pairs: Vec<(WorkOrder, Vec<&Finding>)> = clusters
        .into_iter()
        .map(|(key, mut group)| {
            let order = build_order(&key, &mut group, input, &crap_map);
            (order, group)
        })
        .collect();
    sort_order_pairs(&mut pairs);
    pairs.truncate(input.top.max(1));

    pairs
        .into_iter()
        .enumerate()
        .map(|(idx, (mut order, group))| {
            order.rank = idx + 1;
            enrich_blast(input.model, input.graph, &mut order);
            order.recipes = recipes_for_findings(input.model, input.graph, &group);
            order.suggested_steps = build_steps(&order);
            order
        })
        .collect()
}

fn cluster_key(f: &Finding) -> String {
    if f.rule.starts_with("CK_CLONE_") {
        return format!("clone:{}:{}", f.location.file, f.id);
    }
    if matches!(f.rule.as_str(), "CK_ARCH_CYCLE" | "CK_ARCH_LAYER_VIOLATION") {
        return format!("arch:{}:{}", f.location.file, f.rule);
    }
    if let Some(ref sym) = f.location.symbol {
        return format!("sym:{}:{}", f.location.file, sym);
    }
    format!(
        "file:{}:{}",
        f.location.file,
        categorize_finding(f).as_str()
    )
}

fn build_crap_lookup(metrics: &MetricsIr) -> HashMap<(&str, &str), f64> {
    let mut map: HashMap<(&str, &str), f64> = HashMap::new();
    for fm in &metrics.functions {
        if let Some(crap) = fm.crap {
            map.insert((fm.file.as_str(), fm.qual_name.as_str()), crap);
            map.entry((fm.file.as_str(), "*"))
                .and_modify(|prev| *prev = prev.max(crap))
                .or_insert(crap);
        }
    }
    map
}

struct OrderMetrics {
    file: String,
    symbol: Option<String>,
    start_line: usize,
    end_line: usize,
    rules: Vec<String>,
    churn_commits: usize,
    max_crap: Option<f64>,
    priority_score: f32,
}

fn compute_order_metrics(
    group: &[&Finding],
    input: &WorkOrderInput<'_>,
    crap_map: &HashMap<(&str, &str), f64>,
) -> OrderMetrics {
    let primary = group[0];
    let category = categorize_finding(primary);
    let file = primary.location.file.clone();
    let symbol = group.iter().find_map(|f| f.location.symbol.clone());
    let (start_line, end_line) = group_line_span(group);
    let rules = collect_rules(group);
    let churn_commits = input.churn_counts.get(&file).copied().unwrap_or(0);
    let max_crap = lookup_crap(crap_map, &file, symbol.as_deref());
    let priority_score = compute_priority(category, group, churn_commits, max_crap);
    OrderMetrics {
        file,
        symbol,
        start_line,
        end_line,
        rules,
        churn_commits,
        max_crap,
        priority_score,
    }
}

fn build_order(
    key: &str,
    group: &mut [&Finding],
    input: &WorkOrderInput<'_>,
    crap_map: &HashMap<(&str, &str), f64>,
) -> WorkOrder {
    sort_finding_group(group);
    let primary = group[0];
    let category = categorize_finding(primary);
    let m = compute_order_metrics(group, input, crap_map);
    WorkOrder {
        id: format!("WO-{}", &xxh3_hex(key.as_bytes())[..8]),
        rank: 0,
        category,
        title: build_title(category, &m.file, m.symbol.as_deref(), primary),
        file: m.file,
        start_line: m.start_line,
        end_line: m.end_line,
        symbol: m.symbol,
        severity: primary.severity,
        priority_score: m.priority_score,
        autofixable: m.rules.iter().any(|r| is_autofixable_rule(r)),
        rules: m.rules,
        finding_count: group.len(),
        root_cause: build_root_cause(primary, group),
        suggested_steps: Vec::new(),
        blast_callers: 0,
        blast_files: 0,
        covering_tests: Vec::new(),
        boundary_contracts: Vec::new(),
        churn_commits: m.churn_commits,
        max_crap: m.max_crap,
        findings: collect_finding_refs(group),
        recipes: Vec::new(),
    }
}

fn sort_finding_group(group: &mut [&Finding]) {
    group.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| b.impact_score.total_cmp(&a.impact_score))
            .then_with(|| a.location.start_line.cmp(&b.location.start_line))
    });
}

fn group_line_span(group: &[&Finding]) -> (usize, usize) {
    let start = group
        .iter()
        .map(|f| f.location.start_line)
        .min()
        .unwrap_or(1);
    let end = group
        .iter()
        .map(|f| f.location.end_line)
        .max()
        .unwrap_or(start);
    (start, end.max(start))
}

fn collect_rules(group: &[&Finding]) -> Vec<String> {
    let mut set = BTreeSet::new();
    for f in group {
        set.insert(f.rule.clone());
    }
    set.into_iter().collect()
}

fn collect_finding_refs(group: &[&Finding]) -> Vec<OrderFindingRef> {
    group
        .iter()
        .take(8)
        .map(|f| OrderFindingRef {
            rule: f.rule.clone(),
            severity: f.severity,
            line: f.location.start_line,
            message: f.message.clone(),
            fix_hint: f.fix_hint.clone(),
        })
        .collect()
}

fn lookup_crap(
    crap_map: &HashMap<(&str, &str), f64>,
    file: &str,
    symbol: Option<&str>,
) -> Option<f64> {
    if let Some(sym) = symbol
        && let Some(&v) = crap_map.get(&(file, sym))
    {
        return Some(v);
    }
    crap_map.get(&(file, "*")).copied()
}

fn compute_priority(
    category: WorkOrderCategory,
    group: &[&Finding],
    churn: usize,
    max_crap: Option<f64>,
) -> f32 {
    let max_impact = group
        .iter()
        .map(|f| f.impact_score)
        .reduce(f32::max)
        .unwrap_or(0.0);
    let extra_sum: f32 = group.iter().skip(1).map(|f| f.impact_score).sum();
    let base = max_impact + (extra_sum * 0.25).min(30.0);
    let cat_boost = match category {
        WorkOrderCategory::Security => 18.0,
        WorkOrderCategory::Architecture | WorkOrderCategory::Correctness => 10.0,
        _ => 0.0,
    };
    let churn_mult = 1.0 + (churn.min(10) as f32 * 0.08);
    let crap_bonus = max_crap.unwrap_or(0.0).min(30.0) as f32 * 0.35;
    ((base + cat_boost) * churn_mult + crap_bonus).min(100.0)
}

fn build_title(
    category: WorkOrderCategory,
    file: &str,
    symbol: Option<&str>,
    primary: &Finding,
) -> String {
    let target = symbol.map_or(file, |s| s);
    format!("[{}] {} in `{}`", category.as_str(), primary.rule, target)
}

fn build_root_cause(primary: &Finding, group: &[&Finding]) -> String {
    if group.len() == 1 {
        return primary.message.clone();
    }
    format!(
        "{} (+{} related finding(s) in same scope)",
        primary.message,
        group.len() - 1
    )
}

fn sort_order_pairs(pairs: &mut [(WorkOrder, Vec<&Finding>)]) {
    pairs.sort_by(|(a, _), (b, _)| {
        b.priority_score
            .total_cmp(&a.priority_score)
            .then_with(|| b.severity.cmp(&a.severity))
            .then_with(|| a.file.cmp(&b.file))
            .then_with(|| a.start_line.cmp(&b.start_line))
            .then_with(|| a.id.cmp(&b.id))
    });
}

fn enrich_blast(model: &CodeModel, graph: &Graph, order: &mut WorkOrder) {
    let Some(ref sym) = order.symbol else {
        return;
    };
    let Ok(blast) = analyze_blast(
        model,
        graph,
        None,
        &BlastOptions {
            symbol: Some(sym.clone()),
        },
    ) else {
        return;
    };
    let cone = select_matching_cone(&blast.symbol_cones, sym, &order.file);
    if let Some(c) = cone {
        order.blast_callers = c.upstream_callers;
        order.blast_files = c.affected_files;
        order.covering_tests = c.tests.iter().take(6).cloned().collect();
        order.boundary_contracts = c.boundary_hits.iter().take(6).cloned().collect();
    }
}

fn select_matching_cone<'a>(
    cones: &'a BTreeMap<String, BlastCone>,
    sym: &str,
    file: &str,
) -> Option<&'a BlastCone> {
    cones
        .get(sym)
        .or_else(|| cones.values().find(|c| c.file == file))
        .or_else(|| cones.values().next())
}

fn build_steps(order: &WorkOrder) -> Vec<String> {
    let mut steps = Vec::new();
    if order.autofixable {
        steps.push(
            "Run `codeknife fix --write --verify` to apply deterministic safe fixes cleanly."
                .into(),
        );
    }
    if let Some(recipe) = order.recipes.first() {
        steps.push(format!("Recipe: {}", recipe.summary_line()));
    }
    if let Some(first) = order.findings.first()
        && !first.fix_hint.is_empty()
    {
        steps.push(first.fix_hint.clone());
    }
    if !order.covering_tests.is_empty() {
        steps.push(format!(
            "Verify affected behavior with `codeknife test` covering {} test(s).",
            order.covering_tests.len()
        ));
    } else if order.blast_callers > 0 {
        steps.push(format!(
            "Inspect {} upstream caller(s) via `codeknife blast --symbol {}` before refactoring.",
            order.blast_callers,
            order.symbol.as_deref().unwrap_or(&order.file)
        ));
    }
    steps.truncate(4);
    steps
}
