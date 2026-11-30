//! Blade 5: AI Behavioral Slop, Error Masking, Type Escapes, Async Footguns & Hygiene.

mod ast_checks;
mod hygiene;
mod n_plus_one;
mod reliability;
mod rust_escapes;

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
            reliability::scan_reliability(model, file, &tree, &mut findings);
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

    #[test]
    fn catches_n_plus_one_lock_across_await_floating_promise_go_and_py_reliability() {
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(
            root.join("Cargo.toml"),
            "[package]\nname=\"reltest\"\nversion=\"0.1.0\"\n",
        )
        .unwrap();
        std::fs::write(
            root.join("src/lib.rs"),
            r#"
pub async fn bad_lock(m: &std::sync::Mutex<i32>, ids: &[i32]) {
    let guard = m.lock();
    do_work().await;
    drop(guard);
    for id in ids {
        sqlx::query("SELECT 1").execute(id).await;
    }
}
"#,
        )
        .unwrap();
        std::fs::write(
            root.join("src/app.ts"),
            "export async function sync(urls: string[]) {\n  fetch('/ping');\n  for (const u of urls) { fetch(u); }\n}\n",
        )
        .unwrap();
        std::fs::write(
            root.join("src/svc.go"),
            "package main\nfunc run(items []string) {\n  for _, it := range items {\n    defer cleanup(it)\n    _ = writer.Close()\n  }\n}\n",
        )
        .unwrap();
        std::fs::write(
            root.join("src/err.py"),
            "def parse(x):\n    try:\n        return int(x)\n    except ValueError:\n        raise RuntimeError('bad')\n",
        )
        .unwrap();

        let cfg = Config::default();
        let model = build_code_model(root, &cfg).unwrap();
        let graph = Graph::build(&model);
        let findings = analyze(&model, &graph, &cfg, None).unwrap();
        let rules: BTreeSet<&str> = findings.iter().map(|f| f.rule.as_str()).collect();
        for expected in [
            "CK_SLOP_LOCK_ACROSS_AWAIT",
            "CK_SLOP_N_PLUS_ONE",
            "CK_SLOP_FLOATING_PROMISE",
            "CK_SLOP_GO_DEFER_IN_LOOP",
            "CK_SLOP_IGNORED_ERROR",
            "CK_SLOP_ERROR_CONTEXT_LOSS",
        ] {
            assert!(rules.contains(expected), "missing {expected} in {rules:?}");
        }
    }
    #[test]
    fn multiline_safety_comment_documents_unsafe_block() {
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(
            root.join("Cargo.toml"),
            "[package]\nname=\"safetydemo\"\nversion=\"0.1.0\"\n",
        )
        .unwrap();
        std::fs::write(
            root.join("src/lib.rs"),
            r#"
pub fn documented() -> i32 {
    // SAFETY: this example only reads a plain integer.
    // The invariant continuation is part of the same comment block.
    let x = unsafe { 1 };
    x
}
pub fn undocumented() -> i32 {
    let y = unsafe { 1 };
    y
}
"#,
        )
        .unwrap();

        let cfg = Config::default();
        let model = build_code_model(root, &cfg).unwrap();
        let graph = Graph::build(&model);
        let findings = analyze(&model, &graph, &cfg, None).unwrap();
        let escapes: Vec<_> = findings
            .iter()
            .filter(|f| f.rule == "CK_SLOP_TYPE_ESCAPE")
            .collect();
        assert_eq!(escapes.len(), 1, "unexpected type escapes: {findings:?}");
        assert_eq!(escapes[0].location.start_line, 9);
    }

    #[test]
    fn n_plus_one_requires_db_receiver_or_sql_text() {
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(
            root.join("Cargo.toml"),
            "[package]\nname=\"nplus\"\nversion=\"0.1.0\"\n",
        )
        .unwrap();
        std::fs::write(
            root.join("src/lib.rs"),
            r#"
pub async fn load(items: &[i32], cmd: i32, git: i32, db: i32, tx: i32) {
    for item in items {
        cmd.execute(item);
        git.execute(item);
        db.execute(item);
        tx.query(item);
        sqlx::query("SELECT 1").execute(db).await;
    }
}
"#,
        )
        .unwrap();

        let cfg = Config::default();
        let model = build_code_model(root, &cfg).unwrap();
        let graph = Graph::build(&model);
        let findings = analyze(&model, &graph, &cfg, None).unwrap();
        let messages: Vec<&str> = findings
            .iter()
            .filter(|f| f.rule == "CK_SLOP_N_PLUS_ONE")
            .map(|f| f.message.as_str())
            .collect();
        assert!(
            messages.iter().any(|m| m.contains("db.execute")),
            "{messages:?}"
        );
        assert!(
            messages.iter().any(|m| m.contains("tx.query")),
            "{messages:?}"
        );
        assert!(
            messages.iter().any(|m| m.contains("sqlx::query")),
            "{messages:?}"
        );
        assert!(
            !messages.iter().any(|m| m.contains("cmd.execute")),
            "{messages:?}"
        );
        assert!(
            !messages.iter().any(|m| m.contains("git.execute")),
            "{messages:?}"
        );
    }
}
