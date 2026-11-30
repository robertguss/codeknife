//! Parallel execution groups for Tier 0+1 static analysis blades.

use std::collections::BTreeSet;
use std::path::Path;

use anyhow::Result;
use codeknife_arch::{ArchOptions, analyze as analyze_arch};
use codeknife_churn::{ChurnOptions, ChurnResult, analyze as analyze_churn};
use codeknife_clones::{ClonesResult, analyze as analyze_clones};
use codeknife_comments::{CommentsOptions, CommentsResult, analyze as analyze_comments};
use codeknife_core::finding::Finding;
use codeknife_dead::{DeadOptions, DeadResult, analyze as analyze_dead};
use codeknife_deps::{DepsOptions, DepsResult, analyze as analyze_deps};
use codeknife_docs::{DocsOptions, analyze as analyze_docs};
use codeknife_sec::analyze as analyze_sec;
use codeknife_slop::analyze as analyze_slop;
use codeknife_tests::{TestsOptions, TestsResult, analyze as analyze_tests};

use crate::context::AnalysisContext;

pub(crate) struct GroupAOutput {
    pub findings: Vec<Finding>,
    pub notes: Vec<String>,
    pub clones_res: ClonesResult,
}

pub(crate) struct GroupBOutput {
    pub findings: Vec<Finding>,
    pub notes: Vec<String>,
    pub tests_res: TestsResult,
    pub churn_res: ChurnResult,
}

pub(crate) fn run_group_a(
    ctx: &AnalysisContext,
    changed: Option<&BTreeSet<String>>,
) -> Result<GroupAOutput> {
    let ((comments_r, arch_r), (clones_r, (dead_r, slop_r))) = rayon::join(
        || rayon::join(|| opt_comments(ctx, changed), || opt_arch(ctx, changed)),
        || {
            rayon::join(
                || opt_clones(ctx, changed),
                || run_dead_and_slop(ctx, changed),
            )
        },
    );
    merge_group_a(comments_r, arch_r, clones_r, (dead_r, slop_r))
}

fn run_dead_and_slop(
    ctx: &AnalysisContext,
    changed: Option<&BTreeSet<String>>,
) -> (Option<Result<DeadResult>>, Option<Result<Vec<Finding>>>) {
    rayon::join(|| opt_dead(ctx, changed), || opt_slop(ctx, changed))
}

fn merge_group_a(
    comments_r: Option<Result<CommentsResult>>,
    arch_r: Option<Result<Vec<Finding>>>,
    clones_r: Option<Result<ClonesResult>>,
    (dead_r, slop_r): (Option<Result<DeadResult>>, Option<Result<Vec<Finding>>>),
) -> Result<GroupAOutput> {
    let mut findings = Vec::new();
    let mut notes = Vec::new();
    let mut clones_res = ClonesResult::default();
    if let Some(res) = comments_r {
        let r = res?;
        findings.extend(r.findings);
        notes.extend(r.notes);
    }
    if let Some(res) = arch_r {
        findings.extend(res?);
    }
    if let Some(res) = clones_r {
        let r = res?;
        findings.extend(r.findings.clone());
        clones_res = r;
    }
    if let Some(res) = dead_r {
        let r = res?;
        findings.extend(r.findings);
        notes.extend(r.notes);
    }
    if let Some(res) = slop_r {
        findings.extend(res?);
    }
    Ok(GroupAOutput {
        findings,
        notes,
        clones_res,
    })
}

pub(crate) fn run_group_b(
    ctx: &AnalysisContext,
    changed: Option<&BTreeSet<String>>,
    cov_path: Option<&Path>,
    known_cli_flags: &BTreeSet<String>,
) -> Result<GroupBOutput> {
    let ((sec_r, tests_r), (churn_r, (deps_r, docs_r))) = rayon::join(
        || {
            rayon::join(
                || opt_sec(ctx, changed),
                || run_tests(ctx, changed, cov_path),
            )
        },
        || {
            rayon::join(
                || opt_churn(ctx, changed),
                || run_deps_and_docs(ctx, changed, known_cli_flags),
            )
        },
    );
    merge_group_b(ctx, sec_r, tests_r, (churn_r, deps_r, docs_r))
}

fn run_deps_and_docs(
    ctx: &AnalysisContext,
    changed: Option<&BTreeSet<String>>,
    known_cli_flags: &BTreeSet<String>,
) -> (Option<Result<DepsResult>>, Option<Result<Vec<Finding>>>) {
    rayon::join(
        || opt_deps(ctx, changed),
        || opt_docs(ctx, changed, known_cli_flags),
    )
}

type TailGroupB = (
    Option<Result<ChurnResult>>,
    Option<Result<DepsResult>>,
    Option<Result<Vec<Finding>>>,
);

fn merge_group_b(
    ctx: &AnalysisContext,
    sec_r: Option<Result<Vec<Finding>>>,
    tests_r: Result<TestsResult>,
    (churn_r, deps_r, docs_r): TailGroupB,
) -> Result<GroupBOutput> {
    let mut findings = Vec::new();
    let mut notes = Vec::new();
    if let Some(res) = sec_r {
        findings.extend(res?);
    }
    let tests_res = tests_r?;
    if ctx.cfg.blades.tests {
        findings.extend(tests_res.findings.clone());
        notes.extend(tests_res.notes.clone());
    }
    let churn_res = match churn_r {
        Some(res) => {
            let r = res?;
            findings.extend(r.findings.clone());
            r
        }
        None => ChurnResult::default(),
    };
    if let Some(res) = deps_r {
        let r = res?;
        findings.extend(r.findings);
        notes.extend(r.notes);
    }
    if let Some(res) = docs_r {
        findings.extend(res?);
    }
    Ok(GroupBOutput {
        findings,
        notes,
        tests_res,
        churn_res,
    })
}

fn opt_comments(
    ctx: &AnalysisContext,
    changed: Option<&BTreeSet<String>>,
) -> Option<Result<CommentsResult>> {
    ctx.cfg
        .blades
        .comments
        .then(|| analyze_comments(&ctx.model, &ctx.cfg, changed, CommentsOptions::default()))
}

fn opt_arch(
    ctx: &AnalysisContext,
    changed: Option<&BTreeSet<String>>,
) -> Option<Result<Vec<Finding>>> {
    ctx.cfg.blades.arch.then(|| {
        let opts = ArchOptions {
            arch: ctx.arch.as_ref(),
            changed_files: changed,
        };
        analyze_arch(&ctx.model, &ctx.graph, &ctx.cfg, &opts)
    })
}

fn opt_clones(
    ctx: &AnalysisContext,
    changed: Option<&BTreeSet<String>>,
) -> Option<Result<ClonesResult>> {
    ctx.cfg
        .blades
        .clones
        .then(|| analyze_clones(&ctx.model, &ctx.cfg, changed, None))
}

fn opt_dead(
    ctx: &AnalysisContext,
    changed: Option<&BTreeSet<String>>,
) -> Option<Result<DeadResult>> {
    ctx.cfg
        .blades
        .dead
        .then(|| analyze_dead(&ctx.model, &ctx.graph, changed, DeadOptions::default()))
}

fn opt_slop(
    ctx: &AnalysisContext,
    changed: Option<&BTreeSet<String>>,
) -> Option<Result<Vec<Finding>>> {
    ctx.cfg
        .blades
        .slop
        .then(|| analyze_slop(&ctx.model, &ctx.graph, &ctx.cfg, changed))
}

fn opt_sec(
    ctx: &AnalysisContext,
    changed: Option<&BTreeSet<String>>,
) -> Option<Result<Vec<Finding>>> {
    ctx.cfg.blades.sec.then(|| analyze_sec(&ctx.model, changed))
}

fn run_tests(
    ctx: &AnalysisContext,
    changed: Option<&BTreeSet<String>>,
    cov_path: Option<&Path>,
) -> Result<TestsResult> {
    let opts = TestsOptions {
        coverage_path: cov_path.map(Path::to_path_buf),
    };
    analyze_tests(&ctx.model, &ctx.cfg, changed, &opts)
}

fn opt_churn(
    ctx: &AnalysisContext,
    changed: Option<&BTreeSet<String>>,
) -> Option<Result<ChurnResult>> {
    ctx.cfg.blades.churn.then(|| {
        let opts = ChurnOptions {
            days: ctx.cfg.churn.days,
        };
        analyze_churn(&ctx.model, &ctx.cfg, changed, &opts)
    })
}

fn opt_deps(
    ctx: &AnalysisContext,
    changed: Option<&BTreeSet<String>>,
) -> Option<Result<DepsResult>> {
    ctx.cfg
        .blades
        .deps
        .then(|| analyze_deps(&ctx.model, changed, &DepsOptions::default()))
}

fn opt_docs(
    ctx: &AnalysisContext,
    changed: Option<&BTreeSet<String>>,
    known_cli_flags: &BTreeSet<String>,
) -> Option<Result<Vec<Finding>>> {
    ctx.cfg.blades.docs.then(|| {
        let opts = DocsOptions {
            known_cli_flags: known_cli_flags.clone(),
        };
        analyze_docs(&ctx.model, changed, &opts)
    })
}
