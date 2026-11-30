//! Blade 5: AI Behavioral Slop, Error Masking, Type Escapes, Async Footguns & Hygiene.

mod ast_checks;
mod hygiene;

use std::collections::BTreeSet;

use anyhow::Result;
use codeknife_core::config::Config;
use codeknife_core::finding::Finding;
use codeknife_core::graph::Graph;
use codeknife_core::model::CodeModel;
use codeknife_lang::parse_source;

use self::ast_checks::FileAstScanner;
use self::hygiene::{check_guard_scatter, check_unwired_env};

/// Runs all behavioral slop, escape-hatch, boundary-scatter, async-leak, and hygiene checks.
pub fn analyze(
    model: &CodeModel,
    graph: &Graph,
    cfg: &Config,
    changed_files: Option<&BTreeSet<String>>,
) -> Result<Vec<Finding>> {
    let mut findings = Vec::new();
    for file in &model.files {
        if file.is_test_file || changed_files.is_some_and(|f| !f.contains(&file.path)) {
            continue;
        }
        if let Some(tree) = parse_source(file.language, &file.path, &file.source) {
            FileAstScanner::new(model, file, cfg).scan(&tree, &mut findings);
        }
    }
    check_guard_scatter(model, graph, changed_files, &mut findings);
    check_unwired_env(model, changed_files, &mut findings);
    Ok(findings)
}

#[cfg(test)]
mod tests {
    use super::*;
    use codeknife_lang::build_code_model;
    use tempfile::TempDir;

    #[test]
    fn catches_slop_patterns_cleanly() {
        let dir = TempDir::new().unwrap();
        std::fs::create_dir_all(dir.path().join("src")).unwrap();
        std::fs::write(
            dir.path().join("Cargo.toml"),
            "[package]\nname=\"s\"\nversion=\"0.1.0\"\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("src/lib.rs"),
            r#"
pub async fn fetch_it(url: &str) -> String {
    std::thread::sleep(std::time::Duration::from_secs(1));
    let _ = std::fs::read_to_string(url);
    todo!()
}
pub fn bad_unsafe() {
    unsafe { let _x = 1; }
}
"#,
        )
        .unwrap();
        std::fs::write(
            dir.path().join("src/ui.ts"),
            "export function load(x: any) {\n  try { return (x as any).val!; } catch (e) {}\n}\n",
        )
        .unwrap();

        let cfg = Config::default();
        let model = build_code_model(dir.path(), &cfg).unwrap();
        let graph = Graph::build(&model);
        let findings = analyze(&model, &graph, &cfg, None).unwrap();

        assert!(
            findings
                .iter()
                .any(|f| f.rule == "CK_SLOP_BLOCKING_IN_ASYNC")
        );
        assert!(findings.iter().any(|f| f.rule == "CK_SLOP_EMPTY_CATCH"));
        assert!(findings.iter().any(|f| f.rule == "CK_SLOP_STUB_HANDLER"));
        assert!(findings.iter().any(|f| f.rule == "CK_SLOP_TYPE_ESCAPE"));
    }
}
