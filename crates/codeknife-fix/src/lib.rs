//! Cascading deterministic zero-LLM autofix orchestrator (`codeknife fix`) & blast-scoped test runner (`codeknife test`).

mod fixers_comments;
mod fixers_dead;
mod fixers_docs_deps;
mod fixers_slop;
pub mod patch;
pub mod smart_test;
mod toolchains;

use std::collections::BTreeSet;
use std::path::Path;

use anyhow::Result;
use codeknife_core::config::Config;
use codeknife_core::graph::Graph;
use codeknife_core::model::CodeModel;
use codeknife_lang::build_code_model_with_cache;
use serde::{Deserialize, Serialize};

use crate::fixers_comments::plan_comment_fixes;
use crate::fixers_dead::plan_dead_fixes;
use crate::fixers_docs_deps::plan_doc_and_dep_fixes;
use crate::fixers_slop::plan_slop_fixes;
use crate::patch::{
    ApplyOutcome, FixPatch, RevertedPatch, apply_patches_transactional, detect_verify_command,
};
use crate::toolchains::run_native_toolchains;

#[derive(Debug, Clone, Default)]
pub struct FixOptions {
    pub write: bool,
    pub verify: bool,
    pub verify_cmd: Option<String>,
    pub aggressive: bool,
    pub toolchains: bool,
    pub max_passes: usize,
    pub no_cache: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FixReport {
    pub dry_run: bool,
    pub passes: usize,
    pub applied: Vec<FixPatch>,
    pub reverted: Vec<RevertedPatch>,
    pub skipped_conflicts: usize,
    pub files_modified: Vec<String>,
    pub notes: Vec<String>,
}

/// Runs deterministic cascading autofixes (dry-run by default) across all safe/aggressive fixers.
pub fn run_fixes(root: &Path, cfg: &Config, opts: &FixOptions) -> Result<FixReport> {
    let verify_cmd = resolve_verify_cmd(root, opts);
    let max_passes = if opts.write {
        opts.max_passes.clamp(1, 5)
    } else {
        1
    };
    let mut report = FixReport {
        dry_run: !opts.write,
        ..Default::default()
    };
    let mut mod_files = BTreeSet::new();
    for _pass in 0..max_passes {
        let model = build_code_model_with_cache(root, cfg, !opts.no_cache)?;
        let graph = Graph::build(&model);
        let patches = gather_patches(&model, &graph, cfg, opts.aggressive);
        if patches.is_empty() {
            break;
        }
        let outcome =
            apply_patches_transactional(root, patches, opts.write, verify_cmd.as_deref())?;
        report.passes += 1;
        let stop = outcome.applied.is_empty() || !opts.write;
        record_pass_outcome(&mut report, &mut mod_files, outcome);
        if stop {
            break;
        }
    }
    if opts.toolchains && opts.write {
        report
            .notes
            .extend(run_native_toolchains(root, opts.aggressive));
    }
    report.files_modified = mod_files.into_iter().collect();
    Ok(report)
}

fn resolve_verify_cmd(root: &Path, opts: &FixOptions) -> Option<String> {
    opts.verify.then(|| {
        opts.verify_cmd
            .clone()
            .or_else(|| detect_verify_command(root))
    })?
}

fn gather_patches(
    model: &CodeModel,
    graph: &Graph,
    cfg: &Config,
    aggressive: bool,
) -> Vec<FixPatch> {
    let mut patches = Vec::new();
    patches.extend(plan_comment_fixes(model, cfg));
    patches.extend(plan_dead_fixes(model, graph, aggressive));
    patches.extend(plan_slop_fixes(model, aggressive));
    patches.extend(plan_doc_and_dep_fixes(model, aggressive));
    patches
}

fn record_pass_outcome(
    report: &mut FixReport,
    mod_files: &mut BTreeSet<String>,
    outcome: ApplyOutcome,
) {
    report.skipped_conflicts += outcome.skipped_conflicts;
    report.applied.extend(outcome.applied);
    report.reverted.extend(outcome.reverted);
    mod_files.extend(outcome.files_modified);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::patch::FixSafety;
    use crate::smart_test::plan_smart_tests;
    use tempfile::TempDir;

    #[test]
    fn cascading_safe_fixes_and_dry_run_work() {
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("src/moved")).unwrap();
        std::fs::write(
            root.join("Cargo.toml"),
            "[package]\nname=\"fixdemo\"\nversion=\"0.1.0\"\n",
        )
        .unwrap();
        std::fs::write(
            root.join("src/moved/helper.rs"),
            "pub fn active() -> i32 { 1 }\n",
        )
        .unwrap();
        std::fs::write(
            root.join("src/main.rs"),
            r#"mod moved;
use moved::helper::active;

// ======== Helpers ========
pub fn run(x: i32) -> i32 {
    // eslint-disable-next-line until: 2020-01-01 -- old workaround
    dbg!(x);
    active() + x
}

fn never_called_dead() -> i32 {
    99
}

fn main() {
    let _ = run(2);
}
"#,
        )
        .unwrap();
        std::fs::write(root.join("README.md"), "See [helper](src/old/helper.rs).\n").unwrap();

        let cfg = Config::default();
        let dry = run_fixes(
            root,
            &cfg,
            &FixOptions {
                no_cache: true,
                ..Default::default()
            },
        )
        .unwrap();
        assert!(dry.dry_run);
        assert!(
            !dry.applied.is_empty(),
            "dry-run must report planned patches"
        );
        let main_before = std::fs::read_to_string(root.join("src/main.rs")).unwrap();
        assert!(
            main_before.contains("never_called_dead"),
            "dry-run must not mutate disk"
        );

        let applied = run_fixes(
            root,
            &cfg,
            &FixOptions {
                write: true,
                no_cache: true,
                max_passes: 3,
                ..Default::default()
            },
        )
        .unwrap();
        assert!(!applied.dry_run);
        let main_after = std::fs::read_to_string(root.join("src/main.rs")).unwrap();
        let readme_after = std::fs::read_to_string(root.join("README.md")).unwrap();
        assert!(
            !main_after.contains("never_called_dead"),
            "dead fn removed: {main_after}"
        );
        assert!(
            !main_after.contains("Helpers"),
            "banner comment removed: {main_after}"
        );
        assert!(
            !main_after.contains("2020-01-01"),
            "expired suppression removed: {main_after}"
        );
        assert!(!main_after.contains("dbg!(x)"), "dbg removed: {main_after}");
        assert!(
            readme_after.contains("(src/moved/helper.rs)"),
            "broken link repaired: {readme_after}"
        );
    }

    #[test]
    fn transactional_verify_bisects_and_rolls_back_only_breaking_patch() {
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(root.join("src/good.txt"), "hello world").unwrap();
        std::fs::write(root.join("src/bad.txt"), "MUST_STAY_GOOD").unwrap();

        let p_good = FixPatch {
            id: "good".into(),
            rule: "TEST_GOOD".into(),
            description: "safe edit".into(),
            safety: FixSafety::Safe,
            edits: vec![codeknife_core::finding::TextEdit {
                file: "src/good.txt".into(),
                start_byte: 6,
                end_byte: 11,
                replacement: "rust".into(),
            }],
        };
        let p_bad = FixPatch {
            id: "bad".into(),
            rule: "TEST_BAD".into(),
            description: "breaking edit".into(),
            safety: FixSafety::Safe,
            edits: vec![codeknife_core::finding::TextEdit {
                file: "src/bad.txt".into(),
                start_byte: 0,
                end_byte: 14,
                replacement: "BROKEN".into(),
            }],
        };

        let out = apply_patches_transactional(
            root,
            vec![p_good, p_bad],
            true,
            Some("grep -q MUST_STAY_GOOD src/bad.txt"),
        )
        .unwrap();
        assert_eq!(out.applied.len(), 1);
        assert_eq!(out.applied[0].id, "good");
        assert_eq!(out.reverted.len(), 1);
        assert_eq!(out.reverted[0].id, "bad");
        assert_eq!(
            std::fs::read_to_string(root.join("src/good.txt")).unwrap(),
            "hello rust"
        );
        assert_eq!(
            std::fs::read_to_string(root.join("src/bad.txt")).unwrap(),
            "MUST_STAY_GOOD"
        );
    }

    #[test]
    fn aggressive_fixes_inject_timeout_and_prune_unused_package_json_dep() {
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(
            root.join("package.json"),
            "{\n  \"name\": \"aggr\",\n  \"dependencies\": {\n    \"unused-pkg\": \"^1.0.0\"\n  }\n}\n",
        )
        .unwrap();
        std::fs::write(
            root.join("src/client.py"),
            "import requests\ndef ping(url):\n    return requests.get(url)\n",
        )
        .unwrap();

        let report = run_fixes(
            root,
            &Config::default(),
            &FixOptions {
                write: true,
                aggressive: true,
                no_cache: true,
                ..Default::default()
            },
        )
        .unwrap();
        assert!(
            report.reverted.is_empty(),
            "valid edits should not revert: {:?}",
            report.reverted
        );
        let py_after = std::fs::read_to_string(root.join("src/client.py")).unwrap();
        let pkg_after = std::fs::read_to_string(root.join("package.json")).unwrap();
        assert!(
            py_after.contains("timeout=30"),
            "timeout injected: {py_after}"
        );
        assert!(
            !pkg_after.contains("unused-pkg"),
            "unused npm dep pruned: {pkg_after}"
        );
        assert!(serde_json::from_str::<serde_json::Value>(&pkg_after).is_ok());
    }

    #[test]
    fn smart_test_planner_scopes_to_covering_test_only() {
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(
            root.join("Cargo.toml"),
            "[package]\nname=\"smart\"\nversion=\"0.1.0\"\n",
        )
        .unwrap();
        std::fs::write(
            root.join("src/math.rs"),
            "pub fn add(a: i32, b: i32) -> i32 { a + b }\n",
        )
        .unwrap();
        std::fs::write(root.join("src/other.rs"), "pub fn nope() -> i32 { 0 }\n").unwrap();
        std::fs::write(
            root.join("src/lib.rs"),
            r#"pub mod math;
pub mod other;
#[test]
fn test_math_path() {
    assert_eq!(math::add(1, 2), 3);
}
#[test]
fn test_other_path() {
    assert_eq!(other::nope(), 0);
}
"#,
        )
        .unwrap();

        let model = build_code_model_with_cache(root, &Config::default(), false).unwrap();
        let graph = Graph::build(&model);
        let mut changed = BTreeSet::new();
        changed.insert("src/math.rs".to_string());
        let plan = plan_smart_tests(&model, &graph, &changed);
        assert!(
            plan.targeted_tests
                .iter()
                .any(|t| t.contains("test_math_path")),
            "expected test_math_path in {:?}",
            plan.targeted_tests
        );
        assert!(
            !plan
                .targeted_tests
                .iter()
                .any(|t| t.contains("test_other_path")),
            "unrelated test_other_path must not be targeted: {:?}",
            plan.targeted_tests
        );
        assert!(
            plan.commands
                .iter()
                .any(|c| c.contains("cargo test -p smart test_math_path")),
            "expected targeted cargo test cmd: {:?}",
            plan.commands
        );
    }
    #[test]
    fn dead_import_fixer_protects_future_barrels_attributes_and_rust_traits() {
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(
            root.join("Cargo.toml"),
            "[package]\nname=\"importfix\"\nversion=\"0.1.0\"\n",
        )
        .unwrap();
        std::fs::write(
            root.join("src/lib.rs"),
            "use std::io::Write;\n#[cfg(unix)]\nuse std::sync::Arc;\npub fn active() {}\n",
        )
        .unwrap();
        std::fs::write(
            root.join("src/tool.py"),
            "from __future__ import annotations\nimport os\n\ndef active_py():\n    return 1\n",
        )
        .unwrap();
        std::fs::write(
            root.join("src/__init__.py"),
            "from .tool import active_py\n",
        )
        .unwrap();

        let cfg = Config::default();
        let opts = FixOptions {
            no_cache: true,
            ..Default::default()
        };
        let safe = run_fixes(root, &cfg, &opts).unwrap();
        let aggressive = run_fixes(
            root,
            &cfg,
            &FixOptions {
                aggressive: true,
                no_cache: true,
                ..Default::default()
            },
        )
        .unwrap();
        for report in [safe, aggressive] {
            assert!(
                report
                    .applied
                    .iter()
                    .any(|p| p.description.contains("`os`")),
                "ordinary unused Python import should still be planned: {:?}",
                report.applied
            );
            assert!(!report.applied.iter().any(|p| {
                p.description.contains("annotations")
                    || p.description.contains("active_py`")
                    || p.description.contains("Write")
                    || p.description.contains("Arc")
            }));
        }
    }
}
