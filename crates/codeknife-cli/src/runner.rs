//! Parallel static suite orchestration across blade groups, guardrails, and metrics IR.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use anyhow::Result;
use codeknife_blast::{BlastOptions, analyze as analyze_blast};
use codeknife_core::finding::{Finding, PrRiskBrief};
use codeknife_core::guard::{GuardScope, evaluate_guard};
use codeknife_core::ir::MetricsIr;

use crate::cli::Cli;
use crate::context::{AnalysisContext, sort_findings};
use crate::groups::{GroupAOutput, GroupBOutput, run_group_a, run_group_b};
use crate::metrics::{MetricsBuildInput, PrBriefInput, build_metrics_ir, build_pr_brief};

pub(crate) struct StaticSuiteResult {
    pub findings: Vec<Finding>,
    pub notes: Vec<String>,
    pub loosenings: Vec<String>,
    pub metrics: MetricsIr,
    pub churn_counts: BTreeMap<String, usize>,
    pub pr_brief: Option<PrRiskBrief>,
}

pub(crate) struct SuiteRequest<'a> {
    pub cli: &'a Cli,
    pub root: &'a Path,
    pub coverage_override: Option<&'a Path>,
    pub known_cli_flags: &'a BTreeSet<String>,
    pub use_changed_scope: bool,
}

pub(crate) fn run_static_suite(
    ctx: &AnalysisContext,
    req: &SuiteRequest<'_>,
) -> Result<StaticSuiteResult> {
    let changed = req
        .use_changed_scope
        .then_some(ctx.changed.as_ref())
        .flatten();
    let cov_path = req
        .coverage_override
        .map(Path::to_path_buf)
        .or_else(|| ctx.cfg.coverage.paths.first().map(PathBuf::from));
    let ((group_a, group_b), guard_res) = rayon::join(
        || {
            rayon::join(
                || run_group_a(ctx, changed),
                || run_group_b(ctx, changed, cov_path.as_deref(), req.known_cli_flags),
            )
        },
        || {
            let scope = GuardScope {
                base_rev: req.cli.since.as_deref(),
                changed_files: changed,
            };
            evaluate_guard(req.root, &ctx.model, &ctx.cfg, &scope)
        },
    );
    assemble_suite(ctx, req, group_a?, (group_b?, guard_res?))
}

type GuardOutput = (Vec<String>, Vec<Finding>);

fn assemble_suite(
    ctx: &AnalysisContext,
    req: &SuiteRequest<'_>,
    group_a: GroupAOutput,
    (group_b, (loosenings, guard_findings)): (GroupBOutput, GuardOutput),
) -> Result<StaticSuiteResult> {
    let clones_res = group_a.clones_res.clone();
    let churn_counts = group_b.churn_res.commit_counts.clone();
    let tests_res = group_b.tests_res.clone();
    let (findings, notes) = collect_outputs(ctx, req, (group_a, group_b, guard_findings))?;
    let metrics = build_metrics_ir(&MetricsBuildInput {
        root: req.root,
        ctx,
        findings: &findings,
        tests_res: &tests_res,
        churn_counts: &churn_counts,
        clones_res: &clones_res,
    });
    if !req.cli.no_cache {
        metrics.write(req.root)?;
    }
    let pr_brief = optional_pr_brief(
        ctx,
        req,
        &findings,
        (&loosenings, &tests_res, &churn_counts),
    );
    Ok(StaticSuiteResult {
        findings,
        notes,
        loosenings,
        metrics,
        churn_counts,
        pr_brief,
    })
}

fn optional_pr_brief(
    ctx: &AnalysisContext,
    req: &SuiteRequest<'_>,
    findings: &[Finding],
    (loosenings, tests_res, churn_counts): (
        &[String],
        &codeknife_tests::TestsResult,
        &BTreeMap<String, usize>,
    ),
) -> Option<PrRiskBrief> {
    if !req.use_changed_scope {
        return None;
    }
    ctx.changed.as_ref().map(|cf| {
        build_pr_brief(&PrBriefInput {
            changed_files: cf,
            changed_map: ctx.changed_map.as_ref(),
            findings,
            loosenings,
            tests_res,
            churn_counts,
        })
    })
}

fn collect_outputs(
    ctx: &AnalysisContext,
    req: &SuiteRequest<'_>,
    (mut group_a, group_b, guard_findings): (GroupAOutput, GroupBOutput, Vec<Finding>),
) -> Result<(Vec<Finding>, Vec<String>)> {
    let mut findings = group_a.findings;
    findings.extend(group_b.findings);
    findings.extend(guard_findings);
    let mut notes = std::mem::take(&mut group_a.notes);
    notes.extend(group_b.notes);
    notes.extend(group_b.churn_res.notes);
    let changed = req
        .use_changed_scope
        .then_some(ctx.changed.as_ref())
        .flatten();
    if req.use_changed_scope && ctx.changed.as_ref().is_some_and(|s| !s.is_empty()) {
        let blast_res = analyze_blast(&ctx.model, &ctx.graph, changed, &BlastOptions::default())?;
        findings.extend(blast_res.findings);
        notes.extend(blast_res.notes);
    }
    sort_findings(&mut findings);
    Ok((findings, notes))
}
