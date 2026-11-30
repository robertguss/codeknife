//! End-to-end tests for Wave 3 Phase E (`score`, `arch --infer`, `--format markdown`, `--deep`).

use std::path::PathBuf;

use assert_cmd::Command;
use codeknife_core::config::ArchConfig;
use serde_json::Value;
use tempfile::TempDir;

fn ck() -> Command {
    Command::cargo_bin("codeknife").expect("codeknife binary")
}

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures")
        .join(name)
}

#[test]
fn score_computes_grade_records_history_and_honors_no_cache() {
    let dir = TempDir::new().unwrap();
    let root = dir.path();
    std::fs::create_dir_all(root.join("src")).unwrap();
    std::fs::write(
        root.join("src/clean.py"),
        "def add(a: int, b: int) -> int:\n    return a + b\n\ndef main() -> int:\n    return add(1, 2)\n",
    )
    .unwrap();

    let no_cache_out = ck()
        .args([
            "--path",
            &root.to_string_lossy(),
            "--no-cache",
            "--format",
            "json",
            "score",
            "--record",
        ])
        .output()
        .unwrap();
    assert_eq!(no_cache_out.status.code(), Some(0));
    let j1: Value = serde_json::from_slice(&no_cache_out.stdout).unwrap();
    assert_eq!(j1["recorded"], false);
    assert!(j1["overall"].as_f64().unwrap() >= 90.0);
    assert!(!root.join(".codeknife").exists());

    ck().args(["--path", &root.to_string_lossy(), "score", "--record"])
        .assert()
        .success();
    assert!(root.join(".codeknife/history.jsonl").exists());

    let second = ck()
        .args([
            "--path",
            &root.to_string_lossy(),
            "--format",
            "json",
            "score",
            "--record",
        ])
        .output()
        .unwrap();
    assert_eq!(second.status.code(), Some(0));
    let j2: Value = serde_json::from_slice(&second.stdout).unwrap();
    assert_eq!(j2["recorded"], true);
    assert!(!j2["delta"].is_null());
    assert!(j2["sparkline"].as_str().unwrap().chars().count() >= 2);
}

#[test]
fn arch_infer_generates_parseable_clean_arch_toml() {
    let dir = TempDir::new().unwrap();
    let root = dir.path();
    std::fs::create_dir_all(root.join("src/domain")).unwrap();
    std::fs::create_dir_all(root.join("src/infra")).unwrap();
    std::fs::create_dir_all(root.join("src/api")).unwrap();
    std::fs::write(
        root.join("Cargo.toml"),
        "[package]\nname=\"layered\"\nversion=\"0.1.0\"\n",
    )
    .unwrap();
    std::fs::write(
        root.join("src/lib.rs"),
        "pub mod domain;\npub mod infra;\npub mod api;\n",
    )
    .unwrap();
    std::fs::write(
        root.join("src/domain/mod.rs"),
        "pub fn zero() -> i32 { 0 }\n",
    )
    .unwrap();
    std::fs::write(
        root.join("src/infra/mod.rs"),
        "use crate::domain::zero;\npub fn fetch() -> i32 { zero() }\n",
    )
    .unwrap();
    std::fs::write(
        root.join("src/api/mod.rs"),
        "use crate::infra::fetch;\npub fn serve() -> i32 { fetch() }\n",
    )
    .unwrap();

    let out = ck()
        .args([
            "--path",
            &root.to_string_lossy(),
            "--no-cache",
            "arch",
            "--infer",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let toml_txt = String::from_utf8(out.stdout).unwrap();
    assert!(toml_txt.contains("[[layers]]"));
    assert!(toml_txt.contains("[[deny]]"));
    let parsed = ArchConfig::parse_toml(&toml_txt).unwrap();
    assert!(parsed.layers.len() >= 3);
    assert!(!parsed.deny.is_empty());
}

#[test]
fn markdown_format_renders_gfm_table_and_deep_check_handles_clean_repo() {
    let sloppy = fixture("sloppy_polyglot");
    let md_out = ck()
        .args([
            "--path",
            &sloppy.to_string_lossy(),
            "--no-cache",
            "--format",
            "markdown",
            "check",
        ])
        .output()
        .unwrap();
    assert_eq!(md_out.status.code(), Some(1));
    let md = String::from_utf8(md_out.stdout).unwrap();
    assert!(md.contains("## CodeKnife `check` — FAIL"));
    assert!(md.contains("| Severity | Rule | Location | Message | Fix Hint |"));

    let clean = fixture("clean_polyglot");
    ck().args([
        "--path",
        &clean.to_string_lossy(),
        "--no-cache",
        "--format",
        "markdown",
        "check",
        "--deep",
    ])
    .assert()
    .success();
}
