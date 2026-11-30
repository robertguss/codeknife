//! Blade 7: Test Theater (`scrap`) + CRAP & Diff-CRAP over coverage reports (`crapper`).

use std::collections::BTreeSet;
use std::path::PathBuf;

use anyhow::Result;
use codeknife_core::config::{Config, Strictness};
use codeknife_core::coverage::CoverageReport;
use codeknife_core::finding::{Blade, Finding, Severity, Span};
use codeknife_core::ir::FunctionMetric;
use codeknife_core::model::{CodeModel, Item, ItemKind, Language, TestUnit};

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
    evaluate_test_theater(model, cfg, changed_files, &mut res.findings);

    let cov_report = match &opts.coverage_path {
        Some(p) => Some(CoverageReport::load_file(p, &model.root)?),
        None => CoverageReport::discover(&model.root, &cfg.coverage.paths)?,
    };
    record_cov_note(model, cov_report.as_ref(), &mut res.notes);

    let mut scorer = CrapScorer {
        model,
        cfg,
        changed_files,
        cov_report: cov_report.as_ref(),
        max_crap: 0.0,
        saw_crap: false,
    };
    scorer.score_all(&mut res);
    Ok(res)
}

fn record_cov_note(model: &CodeModel, cov: Option<&CoverageReport>, notes: &mut Vec<String>) {
    if let Some(c) = cov {
        notes.push(format!(
            "loaded coverage report ({}, {} files)",
            c.format_name,
            c.files.len()
        ));
    } else {
        notes.push(suggest_coverage_hint(model));
    }
}

struct CrapScorer<'a> {
    model: &'a CodeModel,
    cfg: &'a Config,
    changed_files: Option<&'a BTreeSet<String>>,
    cov_report: Option<&'a CoverageReport>,
    max_crap: f64,
    saw_crap: bool,
}

impl CrapScorer<'_> {
    fn score_all(&mut self, res: &mut TestsResult) {
        for item in &self.model.items {
            if item.is_test || !matches!(item.kind, ItemKind::Function | ItemKind::Method) {
                continue;
            }
            let file = self.model.file(item.file);
            if file.is_test_file {
                continue;
            }
            self.score_item(item, &file.path, res);
        }
        if self.saw_crap {
            res.max_crap = Some(self.max_crap);
        }
    }

    fn score_item(&mut self, item: &Item, path: &str, res: &mut TestsResult) {
        let cc = item.metrics.cyclomatic.max(1);
        let cov_frac = self.cov_report.map(|rep| {
            rep.lookup(path)
                .and_then(|fc| fc.function_coverage(item.start_line, item.end_line))
                .unwrap_or(0.0)
        });
        let crap = cov_frac.map(|c| compute_crap(cc, c));
        let mod_qual = self
            .model
            .tree
            .get(item.module)
            .map(|n| n.qual_name.clone())
            .unwrap_or_default();
        res.function_metrics.push(FunctionMetric {
            qual_name: item.qual_name.clone(),
            file: path.to_string(),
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
        if self.changed_files.is_none_or(|f| f.contains(path)) {
            self.push_item_crap_finding(item, path, (cc, cov_frac, crap), &mut res.findings);
        }
    }

    fn push_item_crap_finding(
        &mut self,
        item: &Item,
        path: &str,
        (cc, cov_frac, crap): (usize, Option<f64>, Option<f64>),
        findings: &mut Vec<Finding>,
    ) {
        let span =
            Span::lines(path, item.start_line, item.end_line).with_symbol(item.qual_name.clone());
        if let (Some(score), Some(c)) = (crap, cov_frac) {
            self.saw_crap = true;
            self.max_crap = self.max_crap.max(score);
            if score > self.cfg.thresholds.max_crap {
                let sev = if score >= 30.0 {
                    Severity::Error
                } else {
                    Severity::Warning
                };
                findings.push(
                    Finding::new("CK_TEST_HIGH_CRAP", Blade::Tests, sev, span)
                        .with_advice(
                            format!("`{}` CRAP score is {score:.1} (CC={cc}, cov={:.0}%, limit {:.1})", item.name, c * 100.0, self.cfg.thresholds.max_crap),
                            format!("Reduce complexity below {} or add tests covering `{}` to bring CRAP below {:.1}.", (cc / 2).max(3), item.name, self.cfg.thresholds.max_crap),
                        )
                        .with_impact((score as f32).min(95.0))
                        .with_metric(score),
                );
            }
        } else if cc >= 10 {
            findings.push(
                Finding::new("CK_TEST_UNCOVERED_COMPLEXITY", Blade::Tests, Severity::Info, span)
                    .with_advice(
                        format!("`{}` has high cyclomatic complexity (CC={cc}) with no coverage report loaded", item.name),
                        "Split conditional branches into smaller tested functions or supply `--coverage` for CRAP scoring.",
                    )
                    .with_impact(30.0)
                    .with_metric(cc as f64),
            );
        }
    }
}

/// Computes `CRAP = CC^2 * (1 - coverage)^3 + CC`.
#[must_use]
pub fn compute_crap(cc: usize, coverage: f64) -> f64 {
    let cc_f = cc as f64;
    let uncov = (1.0 - coverage.clamp(0.0, 1.0)).powi(3);
    cc_f * cc_f * uncov + cc_f
}

struct TestTheaterAuditor<'a> {
    strict: bool,
    out: &'a mut Vec<Finding>,
}

struct TestUnitCtx<'a> {
    unit: &'a TestUnit,
    path: &'a str,
    span: Span,
    delegates_to_assertion: bool,
}

fn evaluate_test_theater(
    model: &CodeModel,
    cfg: &Config,
    changed_files: Option<&BTreeSet<String>>,
    out: &mut Vec<Finding>,
) {
    let mut auditor = TestTheaterAuditor {
        strict: cfg.strictness == Strictness::Strict,
        out,
    };
    for unit in &model.tests {
        let path = &model.file(unit.file).path;
        if changed_files.is_none_or(|f| f.contains(path)) {
            let ctx = TestUnitCtx {
                unit,
                path,
                span: Span::lines(path, unit.start_line, unit.end_line)
                    .with_symbol(unit.name.clone()),
                delegates_to_assertion: test_delegates_to_assertion(model, unit),
            };
            auditor.audit_unit(&ctx);
        }
    }
}

impl TestTheaterAuditor<'_> {
    fn audit_unit(&mut self, ctx: &TestUnitCtx<'_>) {
        self.check_assertions(ctx);
        let t = ctx.unit;
        if t.mock_setups >= 3
            && t.mock_assertions >= t.total_assertions.saturating_sub(t.mock_assertions)
        {
            self.out.push(
                Finding::new("CK_TEST_MOCK_THEATER", Blade::Tests, Severity::Warning, ctx.span.clone())
                    .with_advice(
                        format!("test `{}` sets up {} mocks and asserts mock calls rather than observable behavior", t.name, t.mock_setups),
                        "Test real behavior against in-memory fakes/fixtures instead of verifying mock call wiring.",
                    )
                    .with_impact(70.0),
            );
        }
        if t.control_flow_branches >= 3 {
            self.out.push(
                Finding::new("CK_TEST_BRANCHING", Blade::Tests, Severity::Warning, ctx.span.clone())
                    .with_advice(
                        format!("test `{}` contains {} conditional/loop control-flow branch(es)", t.name, t.control_flow_branches),
                        "Split into deterministic flat test cases or parameterized test tables so assertions never silently skip.",
                    )
                    .with_impact(50.0),
            );
        }
        self.check_fragility(ctx);
    }

    fn check_assertions(&mut self, ctx: &TestUnitCtx<'_>) {
        let t = ctx.unit;
        if t.total_assertions == 0 {
            if ctx.delegates_to_assertion {
                return;
            }
            let sev = if self.strict {
                Severity::Error
            } else {
                Severity::Warning
            };
            self.out.push(
                Finding::new("CK_TEST_ZERO_ASSERT", Blade::Tests, sev, ctx.span.clone())
                    .with_advice(
                        format!("test `{}` executes with zero assertions", t.name),
                        "Assert concrete observable outputs or side effects through the public interface.",
                    )
                    .with_impact(80.0),
            );
        } else if t.weak_assertions == t.total_assertions {
            let sev = if self.strict {
                Severity::Error
            } else {
                Severity::Warning
            };
            self.out.push(
                Finding::new("CK_TEST_WEAK_ASSERT", Blade::Tests, sev, ctx.span.clone())
                    .with_advice(
                        format!("test `{}` has only weak existence/truthiness assertions ({} weak / {} total)", t.name, t.weak_assertions, t.total_assertions),
                        "Replace `.is_ok()` / `.toBeDefined()` with assertions checking exact returned values or state changes.",
                    )
                    .with_impact(65.0),
            );
        }
    }

    fn check_fragility(&mut self, ctx: &TestUnitCtx<'_>) {
        let t = ctx.unit;
        if t.impl_coupled_assertions > 0 {
            self.out.push(
                Finding::new("CK_TEST_IMPL_COUPLED", Blade::Tests, Severity::Info, ctx.span.clone())
                    .with_advice(
                        format!("test `{}` asserts implementation details (call counts or brittle error strings)", t.name),
                        "Assert error variants/codes and observable outputs so refactors do not break tests.",
                    )
                    .with_impact(35.0),
            );
        }
        for (ln, msg) in &t.flake_smells {
            self.out.push(
                Finding::new(
                    "CK_TEST_FLAKE_SMELL",
                    Blade::Tests,
                    Severity::Warning,
                    Span::lines(ctx.path, *ln, *ln).with_symbol(t.name.clone()),
                )
                .with_advice(
                    format!("{msg} in test `{}`", t.name),
                    "Inject deterministic clocks/seeds/channels instead of sleeping or reading wall time.",
                )
                .with_impact(60.0),
            );
        }
    }
}

fn test_delegates_to_assertion(model: &CodeModel, unit: &TestUnit) -> bool {
    model.references.iter().any(|r| {
        r.kind == codeknife_core::model::RefKind::Call
            && r.from_file == unit.file
            && (r.from_item == Some(unit.id) || (unit.start_line..=unit.end_line).contains(&r.line))
            && r.target_item
                .is_some_and(|target| target_contains_assertion(model, target, unit.file))
    })
}

fn target_contains_assertion(
    model: &CodeModel,
    target: codeknife_core::model::ItemId,
    unit_file: codeknife_core::model::FileId,
) -> bool {
    if model
        .tests
        .iter()
        .any(|t| t.id == target && t.total_assertions > 0)
    {
        return true;
    }
    let item = model.item(target);
    if item.file != unit_file {
        return false;
    }
    let file = model.file(item.file);
    let end = item.end_byte.min(file.source.len());
    let start = item.start_byte.min(end);
    source_has_assertion(&file.source[start..end])
}

fn source_has_assertion(src: &str) -> bool {
    [
        "assert!",
        "assert ",
        "assert_eq!",
        "assert_ne!",
        "assert_matches!",
        "debug_assert",
        "expect(",
        "assert.",
        "require.",
        "t.Fatal",
        "t.Error",
        "pytest.raises",
        "pytest.warns",
        "self.assert",
    ]
    .iter()
    .any(|p| src.contains(p))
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
            for i in 0..2 {
                if i == 0 {
                    assert!(r.is_ok());
                }
            }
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

    #[test]
    fn recognizes_custom_assert_macros_ts_expect_error_should_panic_and_info_uncovered() {
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("rs/src")).unwrap();
        std::fs::write(
            root.join("rs/Cargo.toml"),
            "[package]\nname=\"tt\"\nversion=\"0.1.0\"\n",
        )
        .unwrap();
        std::fs::write(
            root.join("rs/src/lib.rs"),
            r#"
pub fn many_branches(x: i32) -> i32 {
    match x {
        1 => 1, 2 => 2, 3 => 3, 4 => 4, 5 => 5,
        6 => 6, 7 => 7, 8 => 8, 9 => 9, 10 => 10,
        _ => 0,
    }
}
#[cfg(test)]
mod tests {
    #[test]
    fn uses_helper_and_macro() {
        macro_rules! check { ($a:expr, $b:expr) => { assert_eq!($a, $b); }; }
        check!(1, 1);
    }
    #[test]
    #[should_panic]
    fn panics_as_expected() {
        panic!("boom");
    }
}
"#,
        )
        .unwrap();
        std::fs::create_dir_all(root.join("ts")).unwrap();
        std::fs::write(root.join("ts/package.json"), "{\"name\":\"ts-test\"}").unwrap();
        std::fs::write(
            root.join("ts/types.test.ts"),
            "test('compile time', () => {\n  // @ts-expect-error bad input\n  const x: number = 1;\n  [x];\n});\n",
        )
        .unwrap();

        let cfg = Config::default();
        let model = build_code_model(root, &cfg).unwrap();
        let res = analyze(&model, &cfg, None, &TestsOptions::default()).unwrap();
        assert!(
            !res.findings.iter().any(|f| f.rule == "CK_TEST_ZERO_ASSERT"),
            "unexpected zero-assert findings: {:?}",
            res.findings
        );
        let uncov: Vec<_> = res
            .findings
            .iter()
            .filter(|f| f.rule == "CK_TEST_UNCOVERED_COMPLEXITY")
            .collect();
        assert!(!uncov.is_empty());
        assert!(uncov.iter().all(|f| f.severity == Severity::Info));
    }
    #[test]
    fn guard_assertions_type_assertions_and_helper_delegation_count() {
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("go")).unwrap();
        std::fs::write(
            root.join("go/go.mod"),
            "module example.com/guard\ngo 1.22\n",
        )
        .unwrap();
        std::fs::write(
            root.join("go/guard_test.go"),
            r#"package guard
import "testing"
func TestGuards(t *testing.T) {
    if err != nil { t.Fatal(err) }
    if err != nil { t.Fatal(err) }
    if err != nil { t.Fatal(err) }
    if err != nil { t.Fatal(err) }
}
"#,
        )
        .unwrap();
        std::fs::create_dir_all(root.join("py")).unwrap();
        std::fs::write(
            root.join("py/test_warns.py"),
            "import pytest\ndef test_warns():\n    with pytest.warns(UserWarning):\n        pow(1, 1)\n",
        )
        .unwrap();
        std::fs::create_dir_all(root.join("ts")).unwrap();
        std::fs::write(
            root.join("ts/types.test.ts"),
            "test('compile types', () => {\n  type verify = Expect<Equal<A, B>>;\n});\n",
        )
        .unwrap();
        std::fs::create_dir_all(root.join("rs/src")).unwrap();
        std::fs::write(
            root.join("rs/Cargo.toml"),
            "[package]\nname=\"helpertest\"\nversion=\"0.1.0\"\n",
        )
        .unwrap();
        std::fs::write(
            root.join("rs/src/lib.rs"),
            r#"
pub fn branchy(x: bool) -> bool { x }
#[cfg(test)]
mod tests {
    fn helper() { assert_eq!(1, 1); }
    #[test]
    fn delegates_to_helper() { helper(); }
    #[test]
    fn empty_smoke() { let _ = branchy(true); }
}
"#,
        )
        .unwrap();

        let cfg = Config::default();
        let model = build_code_model(root, &cfg).unwrap();
        let res = analyze(&model, &cfg, None, &TestsOptions::default()).unwrap();
        assert!(
            !res.findings
                .iter()
                .any(|f| { f.rule == "CK_TEST_BRANCHING" && f.location.file.starts_with("go/") }),
            "Go guard assertions must not count as branching: {:?}",
            res.findings
        );
        let zero_symbols: Vec<_> = res
            .findings
            .iter()
            .filter(|f| f.rule == "CK_TEST_ZERO_ASSERT")
            .filter_map(|f| f.location.symbol.clone())
            .collect();
        assert!(
            zero_symbols.iter().any(|s| s.contains("empty_smoke")),
            "{zero_symbols:?}"
        );
        assert!(
            !zero_symbols
                .iter()
                .any(|s| s.contains("delegates_to_helper")),
            "{zero_symbols:?}"
        );
        assert!(
            !zero_symbols.iter().any(|s| s.contains("test_warns")),
            "{zero_symbols:?}"
        );
        assert!(
            !zero_symbols.iter().any(|s| s.contains("compile types")),
            "{zero_symbols:?}"
        );
        let empty = res
            .findings
            .iter()
            .find(|f| f.rule == "CK_TEST_ZERO_ASSERT" && f.message.contains("empty_smoke"))
            .unwrap();
        assert_eq!(empty.severity, Severity::Warning);
    }
}
