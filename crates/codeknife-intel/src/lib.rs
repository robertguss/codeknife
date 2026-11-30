//! Cross-blade root-cause synthesis, focused agent dossiers, and pre-write reuse oracle.

pub mod dossier;
mod dossier_target;
pub mod dossier_types;
pub mod recipe_types;
mod recipes;
mod recipes_clone;
mod recipes_clone_ast;
mod recipes_lcom;
pub mod reuse;
mod reuse_text;
pub mod score;
mod work_order_types;
pub mod work_orders;

pub use dossier::build_dossier;
pub use dossier_types::{Dossier, DossierInput, DossierSummary, SourceExcerpt, TargetDossier};
pub use recipe_types::{
    CloneDiffParam, CloneRefactorRecipe, CohesionSplitRecipe, RefactorRecipe, SplitPartition,
};
pub use reuse::{ReuseCandidate, ReuseQuery, ReuseReport, find_reusable_symbols};
pub use score::{
    HISTORY_FILE, HistoryEntry, PillarScore, ScoreReport, append_history, attach_history,
    compute_score, read_history, render_sparkline, to_history_entry,
};
pub use work_orders::{
    OrderFindingRef, WorkOrder, WorkOrderCategory, WorkOrderInput, is_autofixable_rule,
    synthesize_work_orders,
};

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use codeknife_core::config::Config;
    use codeknife_core::finding::{Blade, Finding, Severity, Span};
    use codeknife_core::graph::Graph;
    use codeknife_core::ids::Language;
    use codeknife_core::ir::{FunctionMetric, MetricsIr};
    use codeknife_lang::build_code_model;
    use tempfile::TempDir;

    use super::*;

    #[test]
    fn synthesizes_multi_blade_findings_into_single_root_cause_work_order() {
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(
            root.join("src/auth.py"),
            "def verify_token(tok):\n    return tok == 'ok'\n\ndef handle_login(tok):\n    return verify_token(tok)\n",
        )
        .unwrap();
        let model = build_code_model(root, &Config::default()).unwrap();
        let graph = Graph::build(&model);

        let f1 = Finding::new(
            "CK_ARCH_LONG_FN",
            Blade::Arch,
            Severity::Warning,
            Span::lines("src/auth.py", 1, 2).with_symbol("verify_token"),
        )
        .with_advice(
            "Function verify_token is too long",
            "Split validate and parse.",
        )
        .with_impact(55.0);
        let f2 = Finding::new(
            "CK_SEC_WEAK_AUTH",
            Blade::Sec,
            Severity::Error,
            Span::lines("src/auth.py", 1, 2).with_symbol("verify_token"),
        )
        .with_advice(
            "Constant-time comparison missing",
            "Use hmac.compare_digest.",
        )
        .with_impact(85.0);
        let f3 = Finding::new(
            "CK_DEAD_SYMBOL",
            Blade::Dead,
            Severity::Warning,
            Span::lines("src/auth.py", 4, 5).with_symbol("handle_login"),
        )
        .with_advice("Unused function handle_login", "Remove dead function.")
        .with_impact(40.0);

        let mut churn = BTreeMap::new();
        churn.insert("src/auth.py".to_string(), 6);
        let metrics = MetricsIr {
            functions: vec![FunctionMetric {
                qual_name: "verify_token".into(),
                file: "src/auth.py".into(),
                module: "src".into(),
                start_line: 1,
                end_line: 2,
                lines: 2,
                cyclomatic: 3,
                cognitive: 2,
                coverage_pct: Some(20.0),
                crap: Some(22.0),
                mutants_killed: 0,
                mutants_survived: 0,
                mutants_uncovered: 0,
                body_sha256: "abc".into(),
            }],
            ..Default::default()
        };

        let orders = synthesize_work_orders(&WorkOrderInput {
            model: &model,
            graph: &graph,
            findings: &[f1, f2, f3],
            metrics: &metrics,
            churn_counts: &churn,
            top: 5,
        });
        assert_eq!(orders.len(), 2);
        assert_eq!(orders[0].category, WorkOrderCategory::Security);
        assert_eq!(orders[0].finding_count, 2);
        assert_eq!(orders[0].blast_callers, 1);
        assert!(!orders[0].autofixable);
        assert!(orders[1].autofixable);
    }

    #[test]
    fn reuse_oracle_ranks_existing_helpers_by_intent_and_snippet() {
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(
            root.join("src/coverage.ts"),
            "/** Parses LCOV and Cobertura coverage reports into function percentages. */\n\
             export function parseCoverageReport(rawText: string): number {\n\
                 return rawText.length;\n\
             }\n\
             export function addNumbers(a: number, b: number): number {\n\
                 return a + b;\n\
             }\n",
        )
        .unwrap();

        let model = build_code_model(root, &Config::default()).unwrap();
        let graph = Graph::build(&model);
        let rep = find_reusable_symbols(
            &model,
            &graph,
            &ReuseQuery {
                query: "decode lcov coverage percentages",
                lang: Some(Language::TypeScript),
                snippet: Some("function loadLcov(rawText: string) { return rawText.length; }"),
                exclude_file: None,
                top: 3,
            },
        );
        assert!(!rep.candidates.is_empty());
        assert_eq!(rep.candidates[0].name, "parseCoverageReport");
        assert!(
            rep.candidates[0]
                .reuse_hint
                .contains("import { parseCoverageReport }")
        );
    }

    #[test]
    fn reuse_oracle_distinguishes_full_query_coverage_and_formats_rust_use() {
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(
            root.join("Cargo.toml"),
            "[package]\nname=\"demo-core\"\nversion=\"0.1.0\"\nedition=\"2024\"\n",
        )
        .unwrap();
        std::fs::write(
            root.join("src/coverage.rs"),
            "pub fn parse_coverage_report(raw: &str) -> usize { raw.len() }\n\
             pub fn parse_config_only(raw: &str) -> usize { raw.len() }\n",
        )
        .unwrap();

        let model = build_code_model(root, &Config::default()).unwrap();
        let graph = Graph::build(&model);
        let rep = find_reusable_symbols(
            &model,
            &graph,
            &ReuseQuery {
                query: "parse coverage report",
                lang: Some(Language::Rust),
                snippet: None,
                exclude_file: None,
                top: 4,
            },
        );
        assert!(rep.candidates.len() >= 2);
        assert_eq!(rep.candidates[0].name, "parse_coverage_report");
        assert!(rep.candidates[0].score < 100.0);
        assert!(rep.candidates[0].score > rep.candidates[1].score);
        assert!(rep.candidates[0].reuse_hint.starts_with("use demo_core::"));
        assert!(!rep.candidates[0].reuse_hint.contains("..."));
    }

    #[test]
    fn scorecard_grades_penalizes_errors_and_tracks_jsonl_history() {
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        let metrics = MetricsIr::default();

        let clean = compute_score(&[], &[], &metrics);
        assert_eq!(clean.overall, 100.0);
        assert_eq!(clean.grade, "A+");

        let sec_err = Finding::new(
            "CK_SEC_SQLI",
            Blade::Sec,
            Severity::Error,
            Span::lines("src/app.py", 1, 1),
        );
        let mut degraded = compute_score(&[sec_err], &[], &metrics);
        assert!(degraded.overall < 90.0);
        assert_ne!(degraded.grade, "A+");

        let e1 = to_history_entry(&degraded, Some("abc1234".into()));
        append_history(root, &e1).unwrap();
        let hist = read_history(root, 10).unwrap();
        assert_eq!(hist.len(), 1);

        let mut improved = compute_score(&[], &[], &metrics);
        attach_history(&mut improved, hist);
        assert!(improved.delta.unwrap() > 0.0);
        assert_eq!(improved.sparkline.chars().count(), 2);
        degraded.recorded = true;
        assert_eq!(render_sparkline(&[0.0, 50.0, 100.0]), "▁▅█");
    }

    #[test]
    fn dossier_builds_repo_mode_and_focused_target_mode_with_budget() {
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(
            root.join("src/engine.py"),
            "def validate_order(total):\n    return total > 0\n\ndef submit_order(total):\n    return validate_order(total)\n",
        )
        .unwrap();
        std::fs::write(
            root.join("src/peer.py"),
            "def check_order_limits(amount):\n    return amount > 0\n",
        )
        .unwrap();

        let model = build_code_model(root, &Config::default()).unwrap();
        let graph = Graph::build(&model);
        let findings = vec![
            Finding::new(
                "CK_SLOP_BROAD_EXCEPT",
                Blade::Slop,
                Severity::Warning,
                Span::lines("src/engine.py", 1, 2).with_symbol("validate_order"),
            )
            .with_advice("Broad exception caught", "Catch ValueError."),
        ];

        let repo_dossier = build_dossier(&DossierInput {
            model: &model,
            graph: &graph,
            findings: &findings,
            metrics: &MetricsIr::default(),
            churn_counts: &BTreeMap::new(),
            arch: None,
            target: None,
            top: 4,
            budget_chars: 1200,
            autofix_candidates: 0,
            smart_test_commands: vec!["pytest -q".into()],
        })
        .unwrap();
        assert_eq!(repo_dossier.mode, "repo");
        assert_eq!(repo_dossier.work_orders.len(), 1);
        assert!(!repo_dossier.excerpts.is_empty());
        assert!(repo_dossier.to_json().unwrap().contains("\"work_orders\""));

        let target_dossier = build_dossier(&DossierInput {
            model: &model,
            graph: &graph,
            findings: &findings,
            metrics: &MetricsIr::default(),
            churn_counts: &BTreeMap::new(),
            arch: None,
            target: Some("validate_order"),
            top: 4,
            budget_chars: 500,
            autofix_candidates: 0,
            smart_test_commands: Vec::new(),
        })
        .unwrap();
        assert_eq!(target_dossier.mode, "target");
        let td = target_dossier.target.expect("target dossier present");
        assert_eq!(td.blast_callers, 1);
        assert!(
            td.excerpt
                .expect("excerpt present")
                .content
                .contains("validate_order")
        );
    }
    #[test]
    fn health_score_normalizes_error_penalty_by_repo_size() {
        use codeknife_core::ir::FileMetric;

        let mk_metrics = |code_lines: usize| MetricsIr {
            files: vec![FileMetric {
                path: "src/lib.rs".into(),
                language: "rust".into(),
                module: "src".into(),
                total_lines: code_lines,
                code_lines,
                comment_count: 0,
                suppression_count: 0,
                churn_commits: 0,
            }],
            ..Default::default()
        };
        let weighted_sum = |report: &ScoreReport| {
            report
                .pillars
                .iter()
                .map(|p| p.score * p.weight)
                .sum::<f32>()
        };
        let blades = [
            Blade::Arch,
            Blade::Sec,
            Blade::Slop,
            Blade::Dead,
            Blade::Tests,
            Blade::Docs,
        ];
        let findings: Vec<_> = (0..10)
            .map(|idx| {
                Finding::new(
                    "CK_TEST_ERROR",
                    blades[idx % blades.len()],
                    Severity::Error,
                    Span::lines("src/lib.rs", idx + 1, idx + 1),
                )
            })
            .collect();
        let warnings: Vec<_> = blades
            .iter()
            .enumerate()
            .map(|(idx, blade)| {
                Finding::new(
                    "CK_TEST_WARNING",
                    *blade,
                    Severity::Warning,
                    Span::lines("src/lib.rs", idx + 1, idx + 1),
                )
            })
            .collect();
        let no_errors = compute_score(&warnings, &[], &mk_metrics(50_000));
        let large = compute_score(&findings, &[], &mk_metrics(50_000));
        let tiny = compute_score(&findings, &[], &mk_metrics(1_000));
        assert!((no_errors.overall - weighted_sum(&no_errors)).abs() <= 0.05);
        let large_expected = weighted_sum(&large).min(89.9);
        let tiny_expected = weighted_sum(&tiny).min(89.9);
        assert!((large.overall - large_expected).abs() <= 0.05);
        assert!((tiny.overall - tiny_expected).abs() <= 0.05);
        assert!(
            large.overall > 60.0,
            "large repo collapsed: {}",
            large.overall
        );
        assert!(
            tiny.overall + 20.0 < large_expected,
            "tiny repo not significantly lower: tiny={} large_expected={large_expected}",
            tiny.overall
        );
    }
}
