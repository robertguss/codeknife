//! Phase 2 CLI integration tests over polyglot fixtures.

use std::path::PathBuf;

use assert_cmd::Command;

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures")
        .join(name)
}

#[test]
fn clean_fixture_passes_comments_arch_clones_and_dead() {
    let root = fixture("clean_polyglot");
    for blade in ["comments", "arch", "clones", "dead"] {
        let mut cmd = Command::cargo_bin("codeknife").unwrap();
        cmd.arg("--path")
            .arg(&root)
            .arg("--format")
            .arg("json")
            .arg(blade);
        cmd.assert().success();
    }
}

#[test]
fn sloppy_fixture_flags_comments_arch_and_dead_with_exit_1() {
    let root = fixture("sloppy_polyglot");

    let arch_out = Command::cargo_bin("codeknife")
        .unwrap()
        .args([
            "--path",
            &root.to_string_lossy(),
            "--format",
            "json",
            "arch",
        ])
        .output()
        .unwrap();
    assert_eq!(arch_out.status.code(), Some(1));
    let json: serde_json::Value = serde_json::from_slice(&arch_out.stdout).unwrap();
    let rules: Vec<&str> = json["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|f| f["rule"].as_str())
        .collect();
    assert!(rules.contains(&"CK_ARCH_TOO_MANY_PARAMS"));
    assert!(rules.contains(&"CK_ARCH_BOOL_TRAP"));
    assert!(rules.contains(&"CK_ARCH_DEEP_NESTING"));

    let dead_out = Command::cargo_bin("codeknife")
        .unwrap()
        .args([
            "--path",
            &root.to_string_lossy(),
            "--format",
            "json",
            "dead",
        ])
        .output()
        .unwrap();
    assert_eq!(dead_out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&dead_out.stdout).contains("CK_DEAD_SYMBOL"));

    let cmt_out = Command::cargo_bin("codeknife")
        .unwrap()
        .args([
            "--path",
            &root.to_string_lossy(),
            "--format",
            "json",
            "comments",
        ])
        .output()
        .unwrap();
    assert_eq!(cmt_out.status.code(), Some(1));
    let cmt_txt = String::from_utf8_lossy(&cmt_out.stdout);
    assert!(cmt_txt.contains("CK_CMT_APOLOGY"));
    assert!(cmt_txt.contains("CK_CMT_BANNER"));
}
