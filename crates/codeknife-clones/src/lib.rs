//! Blade 3: Normalized AST MinHash/LSH Clone Detector, DTO Shape Overlap & Reinvented Helper Check.

mod ast_clones;
mod dto;

use std::collections::{BTreeMap, BTreeSet};

use anyhow::Result;
use codeknife_core::config::Config;
use codeknife_core::finding::{Blade, Finding, RelatedSpan, Severity, Span};
use codeknife_core::ir::CloneClusterMetric;
use codeknife_core::model::CodeModel;

use self::ast_clones::{Fragment, collect_fragments, find_ast_clones, jaccard};
use self::dto::find_dto_shape_clones;

#[derive(Debug, Clone, Default)]
pub struct ClonesResult {
    pub findings: Vec<Finding>,
    pub cluster_metrics: Vec<CloneClusterMetric>,
}

/// Runs structural AST clone detection, DTO shape overlap, and `--changed` reinvented helper checks.
pub fn analyze(
    model: &CodeModel,
    cfg: &Config,
    changed_files: Option<&BTreeSet<String>>,
    threshold_override: Option<f64>,
) -> Result<ClonesResult> {
    let threshold = threshold_override.unwrap_or(cfg.thresholds.clone_similarity);
    let fragments = collect_fragments(model, cfg);
    let mut res = ClonesResult::default();

    find_ast_clones(&fragments, cfg, (threshold, changed_files), &mut res);
    find_dto_shape_clones(
        model,
        cfg.thresholds.dto_field_overlap,
        changed_files,
        &mut res.findings,
    );
    if let Some(changed) = changed_files {
        find_reinvented_helpers(&fragments, changed, &mut res.findings);
    }

    Ok(res)
}

fn find_reinvented_helpers(frags: &[Fragment], changed: &BTreeSet<String>, out: &mut Vec<Finding>) {
    let changed_fns: Vec<&Fragment> = frags
        .iter()
        .filter(|f| f.is_whole_fn && changed.contains(&f.file))
        .collect();
    let existing_fns: Vec<&Fragment> = frags
        .iter()
        .filter(|f| f.is_whole_fn && !changed.contains(&f.file))
        .collect();
    let mut seen = BTreeMap::new();
    for cf in changed_fns {
        if let Some((sim, existing)) = best_existing_match(cf, &existing_fns) {
            seen.insert(cf.symbol.clone(), (cf, existing, sim));
        }
    }
    for (_, (cf, existing, sim)) in seen {
        out.push(reinvented_helper_finding(cf, existing, sim));
    }
}

fn reinvented_helper_finding(cf: &Fragment, existing: &Fragment, sim: f64) -> Finding {
    let pct = sim * 100.0;
    let span = Span::lines(&cf.file, cf.start_line, cf.end_line).with_symbol(cf.symbol.clone());
    Finding::new(
        "CK_CLONE_REINVENTED_HELPER",
        Blade::Clones,
        Severity::Warning,
        span,
    )
    .with_advice(
        format!(
            "new function `{}` is {pct:.0}% structurally similar to existing helper `{}`",
            cf.symbol, existing.symbol
        ),
        format!(
            "Reuse existing helper `{}` at {}:{} instead of reinventing duplicate logic.",
            existing.symbol, existing.file, existing.start_line
        ),
    )
    .with_impact(65.0)
    .with_metric(pct)
    .with_evidence(vec![RelatedSpan {
        file: existing.file.clone(),
        line: existing.start_line,
        label: format!(
            "existing {} ({} lines)",
            existing.symbol, existing.line_count
        ),
    }])
}

fn best_existing_match<'a>(
    cf: &Fragment,
    existing_fns: &[&'a Fragment],
) -> Option<(f64, &'a Fragment)> {
    let mut best: Option<(f64, &'a Fragment)> = None;
    for &ef in existing_fns {
        let sim = jaccard(&cf.shingles, &ef.shingles);
        if sim >= 0.78 && best.is_none_or(|(bs, _)| sim > bs) {
            best = Some((sim, ef));
        }
    }
    best
}

#[cfg(test)]
mod tests {
    use super::*;
    use codeknife_lang::build_code_model;
    use tempfile::TempDir;

    #[test]
    fn detects_ast_clone_and_dto_overlap_across_files() {
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(
            root.join("src/a.ts"),
            r#"
export interface UserPayload { id: string; email: string; name: string; role: string; }
export function processOrderA(items: number[], rate: number): number {
    let total = 0;
    for (const item of items) {
        if (item > 0) {
            const taxed = item * rate;
            const rounded = Math.round(taxed);
            if (rounded > 10) {
                total += rounded;
            } else {
                total += item;
            }
        }
    }
    return total;
}
"#,
        )
        .unwrap();
        std::fs::write(
            root.join("src/b.ts"),
            r#"
export interface UserDto { id: string; email: string; name: string; role: string; }
export function processInvoiceB(rows: number[], mult: number): number {
    let acc = 0;
    for (const row of rows) {
        if (row > 0) {
            const scaled = row * mult;
            const rounded = Math.round(scaled);
            if (rounded > 10) {
                acc += rounded;
            } else {
                acc += row;
            }
        }
    }
    return acc;
}
"#,
        )
        .unwrap();

        let cfg = Config::default();
        let model = build_code_model(root, &cfg).unwrap();
        let res = analyze(&model, &cfg, None, None).unwrap();
        assert!(res.findings.iter().any(|f| f.rule == "CK_CLONE_BLOCK"));
        assert!(res.findings.iter().any(|f| f.rule == "CK_CLONE_DTO_SHAPE"));

        let mut changed = BTreeSet::new();
        changed.insert("src/b.ts".into());
        let diff_res = analyze(&model, &cfg, Some(&changed), None).unwrap();
        assert!(
            diff_res
                .findings
                .iter()
                .any(|f| f.rule == "CK_CLONE_REINVENTED_HELPER")
        );
    }
    #[test]
    fn skips_tutorial_fixture_dto_shapes_but_detects_source_dtos() {
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("docs_src")).unwrap();
        std::fs::create_dir_all(root.join("src")).unwrap();
        let body = "class UserShape:\n    id: str\n    email: str\n    name: str\n    role: str\n";
        std::fs::write(root.join("docs_src/tutorial001.py"), body).unwrap();
        std::fs::write(
            root.join("docs_src/tutorial002.py"),
            body.replace("UserShape", "UserShape2"),
        )
        .unwrap();
        std::fs::write(
            root.join("src/a.py"),
            body.replace("UserShape", "UserPayload"),
        )
        .unwrap();
        std::fs::write(root.join("src/b.py"), body.replace("UserShape", "UserDto")).unwrap();

        let cfg = Config::default();
        let model = build_code_model(root, &cfg).unwrap();
        let res = analyze(&model, &cfg, None, None).unwrap();
        let dto: Vec<_> = res
            .findings
            .iter()
            .filter(|f| f.rule == "CK_CLONE_DTO_SHAPE")
            .collect();
        assert_eq!(dto.len(), 1, "unexpected DTO findings: {:?}", res.findings);
        assert!(dto[0].location.file.starts_with("src/"));
    }
}
