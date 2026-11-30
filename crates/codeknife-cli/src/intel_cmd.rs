//! CLI handlers, execution helpers, and formatters for `dossier`, `reuse`, and `plan --grouped`.

use std::collections::{BTreeSet, HashSet};
use std::path::Path;

use anyhow::{Result, bail};
use codeknife_core::baseline::{BASELINE_FILE, Baseline};
use codeknife_core::finding::{Finding, Severity};
use codeknife_core::git::GitContext;
use codeknife_core::ids::Language;
use codeknife_fix::smart_test::plan_smart_tests;
use codeknife_format::ResolvedFormat;
use codeknife_intel::{
    Dossier, DossierInput, ReuseQuery, ReuseReport, WorkOrder, build_dossier,
    find_reusable_symbols, is_autofixable_rule,
};

use crate::cli::Command;
use crate::context::{AnalysisContext, RunScope, load_context_scoped};
use crate::report::CliEnv;
use crate::runner::{SuiteRequest, run_static_suite};

pub(crate) struct DossierOpts<'a> {
    pub target: Option<&'a str>,
    pub top: usize,
    pub budget: usize,
    pub coverage: Option<&'a Path>,
}

pub(crate) fn cmd_dossier(env: &CliEnv<'_>) -> Result<u8> {
    let Command::Dossier {
        target,
        top,
        budget,
        coverage,
    } = &env.cli.command
    else {
        bail!("expected dossier command");
    };
    let opts = DossierOpts {
        target: target.as_deref(),
        top: *top,
        budget: *budget,
        coverage: coverage.as_deref(),
    };
    let dossier = generate_dossier(env.root, &env.scope, env.flags, &opts)?;
    print!("{}", render_dossier(&dossier, env.format)?);
    Ok(0)
}

pub(crate) fn generate_dossier(
    root: &Path,
    scope: &RunScope,
    flags: &BTreeSet<String>,
    opts: &DossierOpts<'_>,
) -> Result<Dossier> {
    let ctx = load_context_scoped(scope, root)?;
    let suite = run_static_suite(
        &ctx,
        &SuiteRequest {
            scope,
            root,
            coverage_override: opts.coverage,
            known_cli_flags: flags,
            use_changed_scope: scope.changed,
        },
    )?;
    let (active, _baselined) = filter_active(root, suite.findings)?;
    let autofixable = active
        .iter()
        .filter(|f| f.severity != Severity::Info && is_autofixable_rule(&f.rule))
        .count();
    let test_cmds = collect_smart_cmds(root, scope, &ctx);
    build_dossier(&DossierInput {
        model: &ctx.model,
        graph: &ctx.graph,
        findings: &active,
        metrics: &suite.metrics,
        churn_counts: &suite.churn_counts,
        arch: ctx.arch.as_ref(),
        target: opts.target,
        top: opts.top,
        budget_chars: opts.budget,
        autofix_candidates: autofixable,
        smart_test_commands: test_cmds,
    })
}

fn filter_active(root: &Path, findings: Vec<Finding>) -> Result<(Vec<Finding>, usize)> {
    match Baseline::load(root)? {
        Some(b) => Ok(b.filter_regressions(&findings)),
        None => Ok((findings, 0)),
    }
}

fn collect_smart_cmds(root: &Path, scope: &RunScope, ctx: &AnalysisContext) -> Vec<String> {
    let changed = if let Some(ref set) = ctx.changed {
        set.clone()
    } else if let Ok(Some(git)) = GitContext::discover(root) {
        git.changed_files(scope.since.as_deref())
            .map(|m| m.into_keys().collect())
            .unwrap_or_default()
    } else {
        BTreeSet::new()
    };
    if changed.is_empty() {
        return Vec::new();
    }
    plan_smart_tests(&ctx.model, &ctx.graph, &changed).commands
}

pub(crate) fn cmd_reuse(env: &CliEnv<'_>) -> Result<u8> {
    let Command::Reuse {
        query,
        lang,
        snippet,
        top,
    } = &env.cli.command
    else {
        bail!("expected reuse command");
    };
    let report = generate_reuse(
        env.root,
        &env.scope,
        &ReuseQuery {
            query,
            lang: lang.as_deref().map(parse_lang).transpose()?,
            snippet: snippet.as_deref(),
            exclude_file: None,
            top: *top,
        },
    )?;
    print!("{}", render_reuse(&report, env.format)?);
    Ok(0)
}

pub(crate) fn generate_reuse(
    root: &Path,
    scope: &RunScope,
    req: &ReuseQuery<'_>,
) -> Result<ReuseReport> {
    let ctx = load_context_scoped(scope, root)?;
    Ok(find_reusable_symbols(&ctx.model, &ctx.graph, req))
}

pub(crate) fn parse_lang(raw: &str) -> Result<Language> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "rust" | "rs" => Ok(Language::Rust),
        "ts" | "typescript" => Ok(Language::TypeScript),
        "js" | "javascript" => Ok(Language::JavaScript),
        "py" | "python" => Ok(Language::Python),
        "go" | "golang" => Ok(Language::Go),
        other => bail!("unsupported language `{other}` (use rust, ts, js, python, go)"),
    }
}

pub(crate) fn render_dossier(dossier: &Dossier, fmt: ResolvedFormat) -> Result<String> {
    if matches!(fmt, ResolvedFormat::Json | ResolvedFormat::Sarif) {
        return Ok(format!("{}\n", dossier.to_json()?));
    }
    let s = &dossier.summary;
    let mut lines = vec![format!(
        "CODEKNIFE dossier mode={} risk={} files={} errors={} warnings={} autofixable={} judgment={} orders={}",
        dossier.mode,
        s.risk_level,
        s.files_scanned,
        s.errors,
        s.warnings,
        s.autofixable_findings,
        s.judgment_findings,
        s.work_order_count
    )];
    append_target_section(dossier, &mut lines);
    append_work_order_lines(&dossier.work_orders, &mut lines);
    append_excerpt_lines(&dossier.excerpts, &mut lines);
    append_footer_lines(&dossier.test_commands, &dossier.guardrails, &mut lines);
    Ok(format!("{}\n", lines.join("\n")))
}

fn append_target_section(dossier: &Dossier, lines: &mut Vec<String>) {
    let Some(ref t) = dossier.target else {
        return;
    };
    lines.push(format!(
        "TARGET {} `{}` ({}:{}-{}) {}",
        t.resolved_kind,
        t.symbol.as_deref().unwrap_or(&t.file),
        t.file,
        t.start_line,
        t.end_line,
        t.metrics_summary
    ));
    lines.push(format!(
        "  blast: callers={} files={} churn={} entrypoints=[{}] contracts=[{}]",
        t.blast_callers,
        t.blast_files,
        t.churn_commits,
        t.entrypoints.join(", "),
        t.boundary_contracts.join(", ")
    ));
    append_target_extras(t, lines);
}

fn append_target_extras(t: &codeknife_intel::TargetDossier, lines: &mut Vec<String>) {
    if !t.reusable_peers.is_empty() {
        lines.push("  REUSABLE PEERS:".into());
        for c in &t.reusable_peers {
            lines.push(format!(
                "    - {} ({}:{}, score={:.1}) -> {}",
                c.symbol, c.file, c.start_line, c.score, c.reuse_hint
            ));
        }
    }
    if !t.recipes.is_empty() {
        lines.push("  REFACTOR RECIPES:".into());
        for r in &t.recipes {
            lines.push(format!("    - {}", r.summary_line()));
        }
    }
    if let Some(ref ex) = t.excerpt {
        lines.push(format!(
            "  EXCERPT {}:{}-{}",
            ex.file, ex.start_line, ex.end_line
        ));
        lines.push(ex.content.trim_end().to_string());
    }
}

pub(crate) fn render_work_orders(orders: &[WorkOrder], fmt: ResolvedFormat) -> Result<String> {
    if matches!(fmt, ResolvedFormat::Json | ResolvedFormat::Sarif) {
        return Ok(format!("{}\n", serde_json::to_string_pretty(orders)?));
    }
    let mut lines = vec![format!("CODEKNIFE work_orders count={}", orders.len())];
    append_work_order_lines(orders, &mut lines);
    Ok(format!("{}\n", lines.join("\n")))
}

fn append_work_order_lines(orders: &[WorkOrder], lines: &mut Vec<String>) {
    if orders.is_empty() {
        lines.push(format!(
            "  (no active actionable findings outside {BASELINE_FILE})"
        ));
        return;
    }
    for o in orders {
        lines.push(format!(
            "[WO #{}] score={:.1} sev={} auto={} blast={}/{} | {} | {}:{}-{}",
            o.rank,
            o.priority_score,
            o.severity.as_str(),
            o.autofixable,
            o.blast_callers,
            o.blast_files,
            o.title,
            o.file,
            o.start_line,
            o.end_line
        ));
        lines.push(format!("  cause: {}", o.root_cause));
        for recipe in &o.recipes {
            lines.push(format!("  recipe: {}", recipe.summary_line()));
        }
        for step in &o.suggested_steps {
            lines.push(format!("  step: {step}"));
        }
    }
}

fn append_excerpt_lines(excerpts: &[codeknife_intel::SourceExcerpt], lines: &mut Vec<String>) {
    let mut seen = HashSet::new();
    for ex in excerpts {
        if seen.insert((&ex.file, ex.start_line)) {
            lines.push(format!(
                "EXCERPT {}:{}-{}",
                ex.file, ex.start_line, ex.end_line
            ));
            lines.push(ex.content.trim_end().to_string());
        }
    }
}

fn append_footer_lines(tests: &[String], guardrails: &[String], lines: &mut Vec<String>) {
    if !tests.is_empty() {
        lines.push(format!("TESTS: {}", tests.join(" ; ")));
    }
    for g in guardrails {
        lines.push(format!("GUARDRAIL: {g}"));
    }
}

pub(crate) fn render_reuse(report: &ReuseReport, fmt: ResolvedFormat) -> Result<String> {
    if matches!(fmt, ResolvedFormat::Json | ResolvedFormat::Sarif) {
        return Ok(format!("{}\n", serde_json::to_string_pretty(report)?));
    }
    let mut lines = vec![format!(
        "CODEKNIFE reuse query={:?} scanned={} matches={}",
        report.query,
        report.scanned_items,
        report.candidates.len()
    )];
    for (idx, c) in report.candidates.iter().enumerate() {
        lines.push(format!(
            "[{}] score={:.1} {} `{}` ({}:{}, vis={}, callers={})",
            idx + 1,
            c.score,
            c.kind,
            c.symbol,
            c.file,
            c.start_line,
            c.visibility,
            c.inbound_callers
        ));
        if !c.signature.is_empty() {
            lines.push(format!("  sig: {}", c.signature));
        }
        lines.push(format!("  use: {}", c.reuse_hint));
    }
    Ok(format!("{}\n", lines.join("\n")))
}
