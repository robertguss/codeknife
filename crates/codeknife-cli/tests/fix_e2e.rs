//! End-to-end tests for `codeknife fix` (dry-run, write+verify, JSON/Agent) and `codeknife test --changed`.

use std::path::Path;
use std::process::Command as StdCommand;

use assert_cmd::Command;
use tempfile::TempDir;

fn ck() -> Command {
    Command::cargo_bin("codeknife").expect("codeknife binary")
}

fn git(root: &Path, args: &[&str]) {
    let out = StdCommand::new("git")
        .args(args)
        .current_dir(root)
        .env("GIT_AUTHOR_NAME", "Tester")
        .env("GIT_AUTHOR_EMAIL", "tester@example.com")
        .env("GIT_COMMITTER_NAME", "Tester")
        .env("GIT_COMMITTER_EMAIL", "tester@example.com")
        .output()
        .expect("git must execute");
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn fix_dry_run_then_write_with_verify_and_json_agent_formats() {
    let dir = TempDir::new().unwrap();
    let root = dir.path();
    std::fs::create_dir_all(root.join("src/moved")).unwrap();
    std::fs::write(
        root.join("Cargo.toml"),
        "[package]\nname = \"fix_e2e_demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(root.join("src/moved/mod.rs"), "pub mod helper;\n").unwrap();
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
    dbg!(x);
    active() + x
}

fn dead_unused() -> i32 {
    7
}

fn main() {
    let _ = run(2);
}
"#,
    )
    .unwrap();
    std::fs::write(root.join("README.md"), "See [helper](src/old/helper.rs).\n").unwrap();

    let dry = ck()
        .args([
            "--path",
            &root.to_string_lossy(),
            "--no-cache",
            "--format",
            "json",
            "fix",
        ])
        .output()
        .unwrap();
    assert_eq!(dry.status.code(), Some(0));
    let dry_json: serde_json::Value = serde_json::from_slice(&dry.stdout).unwrap();
    assert_eq!(dry_json["dry_run"], true);
    assert!(
        dry_json["applied"]
            .as_array()
            .is_some_and(|a| !a.is_empty()),
        "dry-run should report planned fixes: {dry_json}"
    );
    let main_before = std::fs::read_to_string(root.join("src/main.rs")).unwrap();
    assert!(main_before.contains("dead_unused"));

    let write_out = ck()
        .args([
            "--path",
            &root.to_string_lossy(),
            "--no-cache",
            "--format",
            "agent",
            "fix",
            "--write",
            "--verify",
            "--verify-cmd",
            "cargo check",
        ])
        .output()
        .unwrap();
    assert_eq!(
        write_out.status.code(),
        Some(0),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&write_out.stdout),
        String::from_utf8_lossy(&write_out.stderr)
    );
    let stdout = String::from_utf8_lossy(&write_out.stdout);
    assert!(
        stdout.contains("CODEKNIFE fix mode=write"),
        "stdout={stdout}"
    );

    let main_after = std::fs::read_to_string(root.join("src/main.rs")).unwrap();
    let readme_after = std::fs::read_to_string(root.join("README.md")).unwrap();
    assert!(
        !main_after.contains("dead_unused"),
        "main_after={main_after}"
    );
    assert!(!main_after.contains("Helpers"), "main_after={main_after}");
    assert!(!main_after.contains("dbg!(x)"), "main_after={main_after}");
    assert!(
        readme_after.contains("(src/moved/helper.rs)"),
        "readme={readme_after}"
    );
}

#[test]
fn smart_test_changed_dry_run_scopes_to_affected_tests() {
    let dir = TempDir::new().unwrap();
    let root = dir.path();
    std::fs::create_dir_all(root.join("src")).unwrap();
    std::fs::write(
        root.join("Cargo.toml"),
        "[package]\nname = \"smart_e2e\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(
        root.join("src/math.rs"),
        "pub fn add(a: i32, b: i32) -> i32 { a + b }\n",
    )
    .unwrap();
    std::fs::write(root.join("src/other.rs"), "pub fn zero() -> i32 { 0 }\n").unwrap();
    std::fs::write(
        root.join("src/lib.rs"),
        r#"pub mod math;
pub mod other;
#[test]
fn test_math_only() {
    assert_eq!(math::add(1, 2), 3);
}
#[test]
fn test_other_only() {
    assert_eq!(other::zero(), 0);
}
"#,
    )
    .unwrap();

    git(root, &["init"]);
    git(root, &["add", "."]);
    git(root, &["commit", "-m", "init"]);

    std::fs::write(
        root.join("src/math.rs"),
        "pub fn add(a: i32, b: i32) -> i32 { a + b + 0 }\n",
    )
    .unwrap();

    let out = ck()
        .args([
            "--path",
            &root.to_string_lossy(),
            "--no-cache",
            "--changed",
            "--format",
            "json",
            "test",
            "--dry-run",
        ])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let targeted: Vec<String> = json["plan"]["targeted_tests"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str().map(str::to_string))
        .collect();
    assert!(
        targeted.iter().any(|t| t.contains("test_math_only")),
        "targeted={targeted:?}"
    );
    assert!(
        !targeted.iter().any(|t| t.contains("test_other_only")),
        "targeted={targeted:?}"
    );
}
