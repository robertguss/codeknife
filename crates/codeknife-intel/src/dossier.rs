//! Focused repo/target context dossiers budgeted for LLM decision-making.

use anyhow::Result;
use codeknife_core::finding::{Finding, Severity};
use codeknife_core::model::CodeModel;

use crate::dossier_target::{build_target_details, filter_target_findings, make_excerpt};
use crate::dossier_types::{Dossier, DossierInput, DossierSummary, SourceExcerpt};
use crate::recipes::recipes_for_target;
use crate::work_orders::{WorkOrder, WorkOrderInput, is_autofixable_rule, synthesize_work_orders};

/// Synthesizes a compact, token-budgeted dossier in either repo mode or targeted symbol/file mode.
pub fn build_dossier(input: &DossierInput<'_>) -> Result<Dossier> {
    let budget = input.budget_chars.max(400);
    if let Some(raw_target) = input.target {
        return build_target_dossier(input, raw_target, budget);
    }
    build_repo_dossier(input, budget)
}

fn build_repo_dossier(input: &DossierInput<'_>, budget: usize) -> Result<Dossier> {
    let orders = synthesize_work_orders(&WorkOrderInput {
        model: input.model,
        graph: input.graph,
        findings: input.findings,
        metrics: input.metrics,
        churn_counts: input.churn_counts,
        top: input.top,
    });
    let excerpts = collect_repo_excerpts(input.model, &orders, budget);
    let summary = summarize_findings(
        input.model.files.len(),
        input.findings,
        orders.len(),
        input.autofix_candidates,
    );
    Ok(Dossier {
        mode: "repo".into(),
        summary,
        target: None,
        work_orders: orders,
        excerpts,
        test_commands: input.smart_test_commands.clone(),
        guardrails: default_guardrails(),
    })
}

fn build_target_dossier(input: &DossierInput<'_>, query: &str, budget: usize) -> Result<Dossier> {
    let mut target = build_target_details(input, query, budget)?;
    let scoped: Vec<Finding> = filter_target_findings(input.findings, &target);
    target.recipes = recipes_for_target(
        input.model,
        input.graph,
        (&target.file, target.symbol.as_deref()),
        &scoped,
    );
    let autofixable = scoped
        .iter()
        .filter(|f| f.severity != Severity::Info && is_autofixable_rule(&f.rule))
        .count();
    let orders = synthesize_work_orders(&WorkOrderInput {
        model: input.model,
        graph: input.graph,
        findings: &scoped,
        metrics: input.metrics,
        churn_counts: input.churn_counts,
        top: input.top,
    });
    let summary = summarize_findings(input.model.files.len(), &scoped, orders.len(), autofixable);
    Ok(Dossier {
        mode: "target".into(),
        summary,
        target: Some(target),
        work_orders: orders,
        excerpts: Vec::new(),
        test_commands: input.smart_test_commands.clone(),
        guardrails: default_guardrails(),
    })
}

fn collect_repo_excerpts(
    model: &CodeModel,
    orders: &[WorkOrder],
    budget: usize,
) -> Vec<SourceExcerpt> {
    let mut out = Vec::new();
    let mut used = 0usize;
    for order in orders.iter().take(4) {
        if used >= budget {
            break;
        }
        let Some(&fid) = model.files_by_path.get(&order.file) else {
            continue;
        };
        let sf = model.file(fid);
        let from = order.start_line.saturating_sub(3).max(1);
        let to = (order.end_line + 3).min(sf.total_lines.max(1));
        let ex = make_excerpt(&sf.path, &sf.source, (from, to), budget - used);
        used += ex.content.len();
        out.push(ex);
    }
    out
}

fn summarize_findings(
    files_scanned: usize,
    findings: &[Finding],
    work_order_count: usize,
    autofix_candidates: usize,
) -> DossierSummary {
    let errors = count_severity(findings, Severity::Error);
    let warnings = count_severity(findings, Severity::Warning);
    let infos = count_severity(findings, Severity::Info);
    let actionable = errors + warnings;
    let judgment = actionable.saturating_sub(autofix_candidates);
    let risk_level = if errors > 0 {
        "high"
    } else if warnings > 0 {
        "medium"
    } else {
        "low"
    };
    DossierSummary {
        files_scanned,
        total_findings: findings.len(),
        errors,
        warnings,
        infos,
        autofixable_findings: autofix_candidates,
        judgment_findings: judgment,
        work_order_count,
        risk_level: risk_level.into(),
    }
}

fn count_severity(findings: &[Finding], sev: Severity) -> usize {
    findings.iter().filter(|f| f.severity == sev).count()
}

fn default_guardrails() -> Vec<String> {
    vec![
        "Run `codeknife fix --write --verify` before hand-editing autofixable hygiene or dead code.".into(),
        "No suppression attributes (#[allow], @ts-ignore) or .unwrap()/panic macros in production code.".into(),
        "Do not weaken codeknife.toml or edit codeknife.baseline by hand; re-verify via `codeknife verify`.".into(),
    ]
}
