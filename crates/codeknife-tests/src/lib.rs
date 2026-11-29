//! Blade 7: Test Theater (`scrap`) + CRAP & Diff-CRAP over coverage reports (`crapper`).

use std::collections::BTreeSet;
use std::path::PathBuf;

use anyhow::Result;
use codeknife_core::config::{Config, Strictness};
use codeknife_core::coverage::CoverageReport;
use codeknife_core::finding::{Blade, Finding, Severity, Span};
use codeknife_core::ir::FunctionMetric;
use codeknife_core::model::{CodeModel, ItemKind, Language};

#[derive(Debug, Clone, Default)]
pub struct TestsOptions {
    pub coverage_path: Option<PathBuf>,
}

#[derive(Debug, Clone, Default)]
pub struct TestsResult {
    pub findings: Vec<Finding>,
    pub function_metrics: Vec<FunctionMetric>,
    pub max_crap: Option<f64>,
    pub notes: Vec<String>,
}

/// Evaluates Test Theater rules (`scrap`) and CRAP / Diff-CRAP across `model`.
pub fn analyze(
    model: &CodeModel,
    cfg: &Config,
    changed_files: Option<&BTreeSet<String>>,
    opts: &TestsOptions,
) -> Result<TestsResult> {
    let mut res = TestsResult::default();

    // 1. Test Theater (`scrap`) checks over extracted test units
    evaluate_test_theater(model, cfg, changed_files, &mut res.findings);

    // 2. Coverage + CRAP / Diff-CRAP
    let cov_report = match &opts.coverage_path {
        Some(p) => Some(CoverageReport::load_file(p, &model.root)?),
        None => CoverageReport::discover(&model.root, &cfg.coverage.paths)?,
    };

    if let Some(ref cov) = cov_report {
        res.notes.push(format!(
            "loaded coverage report ({}, {} files)",
            cov.format_name,
            cov.files.len()
        ));
    } else {
        res.notes.push(suggest_coverage_hint(model));
    }

    let mut max_crap = 0.0f64;
    let mut saw_crap = false;

    for item in &model.items {
        if item.is_test || !matches!(item.kind, ItemKind::Function | ItemKind::Method) {
            continue;
        }
        let file = model.file(item.file);
        if file.is_test_file {
            continue;
        }
        let cc = item.metrics.cyclomatic.max(1);
        let cov_frac = cov_report.as_ref().map(|rep| {
            rep.lookup(&file.path)
                .and_then(|fc| fc.function_coverage(item.start_line, item.end_line))
                .unwrap_or(0.0)
        });
        let crap = cov_frac.map(|c| compute_crap(cc, c));

        let mod_qual = model
            .tree
            .get(item.module)
            .map(|n| n.qual_name.clone())
            .unwrap_or_default();

        res.function_metrics.push(FunctionMetric {
            qual_name: item.qual_name.clone(),
            file: file.path.clone(),
            module: mod_qual,
            start_line: item.start_line,
            end_line: item.end_line,
            lines: item.metrics.lines,
            cyclomatic: cc,
            cognitive: item.metrics.cognitive,
            coverage_pct: cov_frac.map(|c| c * 100.0),
            crap,
            mutants_killed: 0,
            mutants_survived: 0,
            mutants_uncovered: 0,
            body_sha256: item.body_sha256.clone(),
        });

        if let Some(filter) = changed_files
            && !filter.contains(&file.path)
        {
            continue;
        }

        if let (Some(score), Some(c)) = (crap, cov_frac) {
            saw_crap = true;
            max_crap = max_crap.max(score);
            if score > cfg.thresholds.max_crap {
                let sev = if score >= 30.0 {
                    Severity::Error
                } else {
                    Severity::Warning
                };
                res.findings.push(
                    Finding::new(
                        "CK_TEST_HIGH_CRAP",
                        Blade::Tests,
                        sev,
                        Span::lines(&file.path, item.start_line, item.end_line)
                            .with_symbol(item.qual_name.clone()),
                        format!(
                            "`{}` CRAP score is {score:.1} (CC={cc}, cov={:.0}%, limit {:.1})",
                            item.name,
                            c * 100.0,
                            cfg.thresholds.max_crap
                        ),
                        format!(
                            "Reduce complexity below {} or add tests covering `{}` to bring CRAP below {:.1}.",
                            (cc / 2).max(3),
                            item.name,
                            cfg.thresholds.max_crap
                        ),
                    )
                    .with_impact((score as f32).min(95.0))
                    .with_metric(score),
                );
            }
        } else if cc >= 8 {
            res.findings.push(
                Finding::new(
                    "CK_TEST_UNCOVERED_COMPLEXITY",
                    Blade::Tests,
                    Severity::Warning,
                    Span::lines(&file.path, item.start_line, item.end_line)
                        .with_symbol(item.qual_name.clone()),
                    format!(
                        "`{}` has high cyclomatic complexity (CC={cc}) with no coverage report loaded",
                        item.name
                    ),
                    "Split conditional branches into smaller tested functions or supply `--coverage` for CRAP scoring.",
                )
                .with_impact(55.0)
                .with_metric(cc as f64),
            );
        }
    }

    if saw_crap {
        res.max_crap = Some(max_crap);
    }

    Ok(res)
}

/// Computes `CRAP = CC^2 * (1 - coverage)^3 + CC`.
#[must_use]
pub fn compute_crap(cc: usize, coverage: f64) -> f64 {
    let cc_f = cc as f64;
    let uncov = (1.0 - coverage.clamp(0.0, 1.0)).powi(3);
    cc_f * cc_f * uncov + cc_f
}

fn evaluate_test_theater(
    model: &CodeModel,
    cfg: &Config,
    changed_files: Option<&BTreeSet<String>>,
    out: &mut Vec<Finding>,
) {
    let strict = cfg.strictness == Strictness::Strict;

    for t in &model.tests {
        let file = model.file(t.file);
        if let Some(filter) = changed_files
            && !filter.contains(&file.path)
        {
            continue;
        }
        let span = Span::lines(&file.path, t.start_line, t.end_line).with_symbol(t.name.clone());

        if t.total_assertions == 0 {
            out.push(
                Finding::new(
                    "CK_TEST_ZERO_ASSERT",
                    Blade::Tests,
                    Severity::Error,
                    span.clone(),
                    format!("test `{}` executes with zero assertions", t.name),
                    "Assert concrete observable outputs or side effects through the public interface.",
                )
                .with_impact(80.0),
            );
        } else if t.weak_assertions == t.total_assertions {
            out.push(
                Finding::new(
                    "CK_TEST_WEAK_ASSERT",
                    Blade::Tests,
                    if strict { Severity::Error } else { Severity::Warning },
                    span.clone(),
                    format!(
                        "test `{}` has only weak existence/truthiness assertions ({} weak / {} total)",
                        t.name, t.weak_assertions, t.total_assertions
                    ),
                    "Replace `.is_ok()` / `.toBeDefined()` with assertions checking exact returned values or state changes.",
                )
                .with_impact(65.0),
            );
        }

        if t.mock_setups >= 3
            && t.mock_assertions >= t.total_assertions.saturating_sub(t.mock_assertions)
        {
            out.push(
                Finding::new(
                    "CK_TEST_MOCK_THEATER",
                    Blade::Tests,
                    Severity::Warning,
                    span.clone(),
                    format!(
                        "test `{}` sets up {} mocks and asserts mock calls rather than observable behavior",
                        t.name, t.mock_setups
                    ),
                    "Test real behavior against in-memory fakes/fixtures instead of verifying mock call wiring.",
                )
                .with_impact(70.0),
            );
        }

        if t.control_flow_branches > 0 {
            out.push(
                Finding::new(
                    "CK_TEST_BRANCHING",
                    Blade::Tests,
                    Severity::Warning,
                    span.clone(),
                    format!(
                        "test `{}` contains {} conditional/loop control-flow branch(es)",
                        t.name, t.control_flow_branches
                    ),
                    "Split into deterministic flat test cases or parameterized test tables so assertions never silently skip.",
                )
                .with_impact(50.0),
            );
        }

        if t.impl_coupled_assertions > 0 {
            out.push(
                Finding::new(
                    "CK_TEST_IMPL_COUPLED",
                    Blade::Tests,
                    Severity::Info,
                    span.clone(),
                    format!(
                        "test `{}` asserts implementation details (call counts or brittle error strings)",
                        t.name
                    ),
                    "Assert error variants/codes and observable outputs so refactors do not break tests.",
                )
                .with_impact(35.0),
            );
        }

        for (ln, msg) in &t.flake_smells {
            out.push(
                Finding::new(
                    "CK_TEST_FLAKE_SMELL",
                    Blade::Tests,
                    Severity::Warning,
                    Span::lines(&file.path, *ln, *ln).with_symbol(t.name.clone()),
                    format!("{msg} in test `{}`", t.name),
                    "Inject deterministic clocks/seeds/channels instead of sleeping or reading wall time.",
                )
                .with_impact(60.0),
            );
        }
    }
}

fn suggest_coverage_hint(model: &CodeModel) -> String {
    let has = |lang: Language| model.files.iter().any(|f| f.language == lang);
    let mut cmds = Vec::new();
    if has(Language::Rust) {
        cmds.push("cargo llvm-cov --lcov --output-path lcov.info");
    }
    if has(Language::TypeScript) || has(Language::JavaScript) {
        cmds.push("npx vitest run --coverage");
    }
    if has(Language::Python) {
        cmds.push("pytest --cov --cov-report=xml:coverage.xml");
    }
    if has(Language::Go) {
        cmds.push("go test -coverprofile=coverage.out ./...");
    }
    if cmds.is_empty() {
        "no coverage file found; pass `--coverage <path>` to enable CRAP scoring".into()
    } else {
        format!(
            "no coverage file found (running complexity-only mode); generate one with: {}",
            cmds.join(" | ")
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use codeknife_lang::build_code_model;
    use tempfile::TempDir;

    #[test]
    fn detects_test_theater_and_high_crap_from_lcov() {
        let dir = TempDir::new().unwrap();
        std::fs::create_dir_all(dir.path().join("src")).unwrap();
        std::fs::write(
            dir.path().join("Cargo.toml"),
            "[package]\nname=\"td\"\nversion=\"0.1.0\"\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("src/lib.rs"),
            r#"
pub fn branchy(a: bool, b: bool, c: bool, d: bool) -> i32 {
    let mut x = 0;
    if a { x += 1; }
    if b { x += 2; }
    if c { x += 4; }
    if d { x += 8; }
    x
}

#[cfg(test)]
mod tests {
    use super::branchy;
    #[test]
    fn empty_smoke() {
        let _ = branchy(true, false, false, false);
    }
    #[test]
    fn weak_and_branching() {
        let r: Result<i32, ()> = Ok(branchy(true, true, false, false));
        if r.is_ok() {
            assert!(r.is_ok());
        }
    }
}
"#,
        )
        .unwrap();
        std::fs::write(
            dir.path().join("lcov.info"),
            "SF:src/lib.rs\nDA:2,1\nDA:3,0\nDA:4,0\nDA:5,0\nDA:6,0\nDA:7,0\nDA:8,0\nend_of_record\n",
        )
        .unwrap();

        let cfg = Config::default();
        let model = build_code_model(dir.path(), &cfg).unwrap();
        let res = analyze(&model, &cfg, None, &TestsOptions::default()).unwrap();

        assert!(res.findings.iter().any(|f| f.rule == "CK_TEST_ZERO_ASSERT"));
        assert!(res.findings.iter().any(|f| f.rule == "CK_TEST_WEAK_ASSERT"));
        assert!(res.findings.iter().any(|f| f.rule == "CK_TEST_BRANCHING"));
        assert!(res.max_crap.is_some_and(|m| m > 15.0));
        assert!(res.findings.iter().any(|f| f.rule == "CK_TEST_HIGH_CRAP"));
        assert!(compute_crap(5, 1.0) == 5.0);
        assert!(compute_crap(5, 0.0) == 30.0);
    }
}
