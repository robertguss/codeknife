//! Parallel static suite runner, `.codeknife/metrics.json` assembler, PR brief, and work-order ranker.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;

use anyhow::Result;
use codeknife_arch::{analyze as analyze_arch, layers::edge_violation};
use codeknife_blast::{BlastOptions, analyze as analyze_blast};
use codeknife_churn::{ChurnOptions, analyze as analyze_churn};
use codeknife_clones::{ClonesResult, analyze as analyze_clones};
use codeknife_comments::{CommentsOptions, analyze as analyze_comments};
use codeknife_core::config::{ArchConfig, Config};
use codeknife_core::finding::{Finding, PrRiskBrief, Severity};
use codeknife_core::git::{ChangedFile, GitContext};
use codeknife_core::graph::Graph;
use codeknife_core::guard::evaluate_guard;
use codeknife_core::ir::{FileMetric, MetricsIr, ModuleEdgeMetric, ModuleMetric, SCHEMA_VERSION};
use codeknife_core::model::{CodeModel, NodeId};
use codeknife_dead::{DeadOptions, analyze as analyze_dead};
use codeknife_deps::{DepsOptions, analyze as analyze_deps};
use codeknife_docs::{DocsOptions, analyze as analyze_docs};
use codeknife_lang::build_code_model;
use codeknife_sec::analyze as analyze_sec;
use codeknife_slop::analyze as analyze_slop;
use codeknife_tests::{TestsOptions, TestsResult, analyze as analyze_tests};

use crate::cli::Cli;

pub struct AnalysisContext {
    pub cfg: Config,
    pub arch: Option<ArchConfig>,
    pub model: CodeModel,
    pub graph: Graph,
    pub changed: Option<BTreeSet<String>>,
    pub changed_map: Option<BTreeMap<String, ChangedFile>>,
}

pub struct StaticSuiteResult {
    pub findings: Vec<Finding>,
    pub notes: Vec<String>,
    pub loosenings: Vec<String>,
    pub metrics: MetricsIr,
    pub churn_counts: BTreeMap<String, usize>,
    pub pr_brief: Option<PrRiskBrief>,
}

/// Loads config, optional `arch.toml`, polyglot AST model, symbol/module graph, and git `--changed` scope.
pub fn load_context(cli: &Cli, root: &Path) -> Result<AnalysisContext> {
    let cfg = Config::load(root, cli.strict)?;
    let arch = ArchConfig::load(root)?;
    let model = build_code_model(root, &cfg)?;
    let graph = Graph::build(&model);
    let (changed, changed_map) = if cli.changed {
        let mut set = BTreeSet::new();
        let map = if let Some(git) = GitContext::discover(root)? {
            let cf = git.changed_files(cli.since.as_deref())?;
            for k in cf.keys() {
                set.insert(k.clone());
            }
            cf
        } else {
            BTreeMap::new()
        };
        (Some(set), Some(map))
    } else {
        (None, None)
    };
    Ok(AnalysisContext {
        cfg,
        arch,
        model,
        graph,
        changed,
        changed_map,
    })
}

/// Runs all enabled Tier 0+1 static blades in parallel, evaluates guardrails, and persists IR when permitted.
pub fn run_static_suite(
    ctx: &AnalysisContext,
    cli: &Cli,
    root: &Path,
    coverage_override: Option<&Path>,
    known_cli_flags: &BTreeSet<String>,
    use_changed_scope: bool,
) -> Result<StaticSuiteResult> {
    let changed = if use_changed_scope {
        ctx.changed.as_ref()
    } else {
        None
    };

    let cov_path = coverage_override
        .map(Path::to_path_buf)
        .or_else(|| ctx.cfg.coverage.paths.first().map(std::path::PathBuf::from));

    let ((group_a, group_b), guard_res) = rayon::join(
        || {
            rayon::join(
                || run_group_a(ctx, changed),
                || run_group_b(ctx, changed, cov_path.as_deref(), known_cli_flags),
            )
        },
        || evaluate_guard(root, &ctx.model, &ctx.cfg, cli.since.as_deref(), changed),
    );

    let (mut findings, notes_a, clones_res) = group_a?;
    let (findings_b, notes_b, tests_res, churn_res) = group_b?;
    findings.extend(findings_b);

    let (loosenings, guard_findings) = guard_res?;
    findings.extend(guard_findings);

    let mut notes = notes_a;
    notes.extend(notes_b);
    notes.extend(churn_res.notes);

    if use_changed_scope && ctx.changed.as_ref().is_some_and(|s| !s.is_empty()) {
        let blast_res = analyze_blast(&ctx.model, &ctx.graph, changed, &BlastOptions::default())?;
        findings.extend(blast_res.findings);
        notes.extend(blast_res.notes);
    }

    sort_findings(&mut findings);

    let metrics = build_metrics_ir(
        root,
        ctx,
        &findings,
        &tests_res,
        &churn_res.commit_counts,
        &clones_res,
    );

    if !cli.no_cache {
        metrics.write(root)?;
    }

    let pr_brief = if use_changed_scope {
        ctx.changed.as_ref().map(|cf| {
            build_pr_brief(
                cf,
                ctx.changed_map.as_ref(),
                &findings,
                &loosenings,
                &tests_res,
                &churn_res.commit_counts,
            )
        })
    } else {
        None
    };

    Ok(StaticSuiteResult {
        findings,
        notes,
        loosenings,
        metrics,
        churn_counts: churn_res.commit_counts,
        pr_brief,
    })
}

type GroupAResult = Result<(Vec<Finding>, Vec<String>, ClonesResult)>;
type GroupBResult = Result<(
    Vec<Finding>,
    Vec<String>,
    TestsResult,
    codeknife_churn::ChurnResult,
)>;

fn run_group_a(ctx: &AnalysisContext, changed: Option<&BTreeSet<String>>) -> GroupAResult {
    let mut findings = Vec::new();
    let mut notes = Vec::new();
    let mut clones_res = ClonesResult::default();

    let ((comments_r, arch_r), (clones_r, (dead_r, slop_r))) = rayon::join(
        || {
            rayon::join(
                || {
                    if ctx.cfg.blades.comments {
                        Some(analyze_comments(
                            &ctx.model,
                            &ctx.cfg,
                            changed,
                            CommentsOptions::default(),
                        ))
                    } else {
                        None
                    }
                },
                || {
                    if ctx.cfg.blades.arch {
                        Some(analyze_arch(
                            &ctx.model,
                            &ctx.graph,
                            &ctx.cfg,
                            ctx.arch.as_ref(),
                            changed,
                        ))
                    } else {
                        None
                    }
                },
            )
        },
        || {
            rayon::join(
                || {
                    if ctx.cfg.blades.clones {
                        Some(analyze_clones(&ctx.model, &ctx.cfg, changed, None))
                    } else {
                        None
                    }
                },
                || {
                    rayon::join(
                        || {
                            if ctx.cfg.blades.dead {
                                Some(analyze_dead(
                                    &ctx.model,
                                    &ctx.graph,
                                    changed,
                                    DeadOptions::default(),
                                ))
                            } else {
                                None
                            }
                        },
                        || {
                            if ctx.cfg.blades.slop {
                                Some(analyze_slop(&ctx.model, &ctx.graph, &ctx.cfg, changed))
                            } else {
                                None
                            }
                        },
                    )
                },
            )
        },
    );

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

    Ok((findings, notes, clones_res))
}

fn run_group_b(
    ctx: &AnalysisContext,
    changed: Option<&BTreeSet<String>>,
    cov_path: Option<&Path>,
    known_cli_flags: &BTreeSet<String>,
) -> GroupBResult {
    let mut findings = Vec::new();
    let mut notes = Vec::new();

    let ((sec_r, tests_r), (churn_r, (deps_r, docs_r))) = rayon::join(
        || {
            rayon::join(
                || {
                    if ctx.cfg.blades.sec {
                        Some(analyze_sec(&ctx.model, changed))
                    } else {
                        None
                    }
                },
                || {
                    analyze_tests(
                        &ctx.model,
                        &ctx.cfg,
                        changed,
                        &TestsOptions {
                            coverage_path: cov_path.map(Path::to_path_buf),
                        },
                    )
                },
            )
        },
        || {
            rayon::join(
                || {
                    if ctx.cfg.blades.churn {
                        Some(analyze_churn(
                            &ctx.model,
                            &ctx.cfg,
                            changed,
                            &ChurnOptions {
                                days: ctx.cfg.churn.days,
                            },
                        ))
                    } else {
                        None
                    }
                },
                || {
                    rayon::join(
                        || {
                            if ctx.cfg.blades.deps {
                                Some(analyze_deps(&ctx.model, changed, &DepsOptions::default()))
                            } else {
                                None
                            }
                        },
                        || {
                            if ctx.cfg.blades.docs {
                                Some(analyze_docs(
                                    &ctx.model,
                                    changed,
                                    &DocsOptions {
                                        known_cli_flags: known_cli_flags.clone(),
                                    },
                                ))
                            } else {
                                None
                            }
                        },
                    )
                },
            )
        },
    );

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
        None => codeknife_churn::ChurnResult::default(),
    };
    if let Some(res) = deps_r {
        let r = res?;
        findings.extend(r.findings);
        notes.extend(r.notes);
    }
    if let Some(res) = docs_r {
        findings.extend(res?);
    }

    Ok((findings, notes, tests_res, churn_res))
}

pub fn sort_findings(findings: &mut [Finding]) {
    findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| {
                b.impact_score
                    .partial_cmp(&a.impact_score)
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
            .then_with(|| a.location.file.cmp(&b.location.file))
            .then_with(|| a.location.start_line.cmp(&b.location.start_line))
            .then_with(|| a.rule.cmp(&b.rule))
    });
}

/// Builds the shared `.codeknife/metrics.json` payload across files, functions, modules, edges, and clone clusters.
#[must_use]
pub fn build_metrics_ir(
    root: &Path,
    ctx: &AnalysisContext,
    findings: &[Finding],
    tests_res: &TestsResult,
    churn_counts: &BTreeMap<String, usize>,
    clones_res: &ClonesResult,
) -> MetricsIr {
    let mut findings_by_mod: HashMap<String, usize> = HashMap::new();
    let file_to_mod: HashMap<&str, String> = ctx
        .model
        .files
        .iter()
        .map(|f| (f.path.as_str(), mod_qual(&ctx.model, f.module)))
        .collect();
    for f in findings {
        if let Some(m) = file_to_mod.get(f.location.file.as_str()) {
            *findings_by_mod.entry(m.clone()).or_insert(0) += 1;
        }
    }

    let files = ctx
        .model
        .files
        .iter()
        .map(|f| FileMetric {
            path: f.path.clone(),
            language: f.language.as_str().to_string(),
            module: mod_qual(&ctx.model, f.module),
            total_lines: f.total_lines,
            code_lines: f.code_lines,
            comment_count: f.comments.len(),
            suppression_count: f.suppressions.len(),
            churn_commits: churn_counts.get(&f.path).copied().unwrap_or(0),
        })
        .collect();

    let mut items_by_mod: HashMap<NodeId, (usize, usize)> = HashMap::new();
    for item in &ctx.model.items {
        let entry = items_by_mod.entry(item.module).or_insert((0, 0));
        entry.1 += 1;
        if item.visibility == codeknife_core::model::Visibility::Public {
            entry.0 += 1;
        }
    }
    let modules = ctx
        .model
        .tree
        .nodes
        .iter()
        .skip(1)
        .map(|n| {
            let q = mod_qual(&ctx.model, n.id);
            let (shown, total) = items_by_mod.get(&n.id).copied().unwrap_or((0, 0));
            ModuleMetric {
                qual_name: q.clone(),
                dir_path: n.dir_path.clone(),
                shown_items: shown,
                total_items: total,
                finding_count: findings_by_mod.get(&q).copied().unwrap_or(0),
            }
        })
        .collect();

    let mut sample_file: HashMap<NodeId, &str> = HashMap::new();
    for sf in &ctx.model.files {
        sample_file.entry(sf.module).or_insert(sf.path.as_str());
    }
    let mut edge_acc: BTreeMap<(String, String), (usize, Option<String>)> = BTreeMap::new();
    for imp in &ctx.model.imports {
        let from_m = mod_qual(&ctx.model, imp.from_module);
        let to_m = mod_qual(&ctx.model, imp.to_module);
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
    let edges = edge_acc
        .into_iter()
        .map(|((from, to), (count, violated_rule))| ModuleEdgeMetric {
            from,
            to,
            count,
            violated_rule,
        })
        .collect();

    MetricsIr {
        schema_version: SCHEMA_VERSION,
        root: root.display().to_string(),
        files,
        functions: tests_res.function_metrics.clone(),
        modules,
        edges,
        clone_clusters: clones_res.cluster_metrics.clone(),
    }
}

fn mod_qual(model: &CodeModel, nid: NodeId) -> String {
    model
        .tree
        .get(nid)
        .map(|n| {
            if n.qual_name.is_empty() {
                "root".into()
            } else {
                n.qual_name.clone()
            }
        })
        .unwrap_or_else(|| "root".into())
}

fn build_pr_brief(
    changed_files: &BTreeSet<String>,
    changed_map: Option<&BTreeMap<String, ChangedFile>>,
    findings: &[Finding],
    loosenings: &[String],
    tests_res: &TestsResult,
    churn_counts: &BTreeMap<String, usize>,
) -> PrRiskBrief {
    let dirs: BTreeSet<&str> = changed_files
        .iter()
        .map(|p| p.rsplit_once('/').map(|(d, _)| d).unwrap_or("."))
        .collect();

    let diff_crap_max = tests_res
        .function_metrics
        .iter()
        .filter(|fm| {
            if !changed_files.contains(&fm.file) {
                return false;
            }
            if let Some(cf) = changed_map.and_then(|m| m.get(&fm.file))
                && !cf.added_or_modified_lines.is_empty()
            {
                return cf
                    .added_or_modified_lines
                    .iter()
                    .any(|&(s, e)| fm.start_line <= e && fm.end_line >= s);
            }
            true
        })
        .filter_map(|fm| fm.crap)
        .reduce(f64::max);

    let new_suppressions = findings
        .iter()
        .filter(|f| f.rule.starts_with("CK_GUARD_"))
        .count();
    let new_dependencies = findings
        .iter()
        .filter(|f| f.rule == "CK_DEP_PHANTOM" || f.rule == "CK_DEP_SLOPSQUAT_RISK")
        .count();
    let errors = findings
        .iter()
        .filter(|f| f.severity == Severity::Error)
        .count();
    let warnings = findings
        .iter()
        .filter(|f| f.severity == Severity::Warning)
        .count();

    let review_risk =
        if errors > 0 || !loosenings.is_empty() || diff_crap_max.unwrap_or(0.0) >= 30.0 {
            "high"
        } else if warnings > 0 || changed_files.len() > 10 || dirs.len() > 4 {
            "medium"
        } else {
            "low"
        }
        .to_string();

    let mut ranked: Vec<(f64, String)> = changed_files
        .iter()
        .map(|p| {
            let churn = churn_counts.get(p).copied().unwrap_or(0) as f64;
            let file_f = findings.iter().filter(|f| &f.location.file == p).count() as f64;
            (churn * 2.0 + file_f * 5.0, p.clone())
        })
        .collect();
    ranked.sort_by(|a, b| {
        b.0.partial_cmp(&a.0)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.1.cmp(&b.1))
    });

    PrRiskBrief {
        changed_files: changed_files.len(),
        directories_touched: dirs.len(),
        diff_crap_max,
        new_suppressions,
        new_dependencies,
        review_risk,
        hotspots: ranked.into_iter().take(5).map(|(_, p)| p).collect(),
    }
}

/// Ranks findings by `impact_score × churn_multiplier + CRAP boost` and deduplicates overlapping symbols.
#[must_use]
pub fn rank_plan_findings(
    findings: &[Finding],
    churn_counts: &BTreeMap<String, usize>,
    metrics: &MetricsIr,
    top: usize,
) -> Vec<Finding> {
    let mut crap_by_file: HashMap<&str, f64> = HashMap::new();
    for fm in &metrics.functions {
        if let Some(c) = fm.crap {
            let e = crap_by_file.entry(fm.file.as_str()).or_insert(0.0);
            if c > *e {
                *e = c;
            }
        }
    }

    let mut scored: Vec<(f32, Finding)> = findings
        .iter()
        .map(|f| {
            let churn = churn_counts.get(&f.location.file).copied().unwrap_or(0) as f32;
            let mult = 1.0 + (churn.min(10.0) * 0.1);
            let crap_boost = (crap_by_file
                .get(f.location.file.as_str())
                .copied()
                .unwrap_or(0.0) as f32)
                .min(30.0)
                * 0.4;
            let score = (f.impact_score * mult + crap_boost).min(100.0);
            let mut updated = f.clone();
            updated.impact_score = score;
            (score, updated)
        })
        .collect();

    scored.sort_by(|a, b| {
        b.0.partial_cmp(&a.0)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| b.1.severity.cmp(&a.1.severity))
            .then_with(|| a.1.location.file.cmp(&b.1.location.file))
            .then_with(|| a.1.location.start_line.cmp(&b.1.location.start_line))
    });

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
