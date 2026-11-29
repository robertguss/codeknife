//! Comprehensive CLI end-to-end tests covering all 13 blades, formats, exit codes, git, and hooks.

use std::path::{Path, PathBuf};
use std::process::Command as StdCommand;

use assert_cmd::Command;
use tempfile::TempDir;

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures")
        .join(name)
}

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
fn check_passes_clean_fixture_and_fails_sloppy_fixture_with_all_formats() {
    let clean = fixture("clean_polyglot");
    let clean_out = ck()
        .args([
            "--path",
            &clean.to_string_lossy(),
            "--no-cache",
            "--format",
            "json",
            "check",
        ])
        .output()
        .unwrap();
    assert_eq!(
        clean_out.status.code(),
        Some(0),
        "clean fixture stdout={} stderr={}",
        String::from_utf8_lossy(&clean_out.stdout),
        String::from_utf8_lossy(&clean_out.stderr)
    );
    let clean_json: serde_json::Value = serde_json::from_slice(&clean_out.stdout).unwrap();
    assert_eq!(clean_json["passed"], true);
    assert!(!clean.join(".codeknife/metrics.json").exists());

    let sloppy = fixture("sloppy_polyglot");
    let json_out = ck()
        .args([
            "--path",
            &sloppy.to_string_lossy(),
            "--no-cache",
            "--format",
            "json",
            "check",
        ])
        .output()
        .unwrap();
    assert_eq!(json_out.status.code(), Some(1));
    assert!(
        json_out.stderr.is_empty(),
        "json output must not pollute stderr unless error: {}",
        String::from_utf8_lossy(&json_out.stderr)
    );
    let parsed: serde_json::Value = serde_json::from_slice(&json_out.stdout).unwrap();
    assert_eq!(parsed["passed"], false);
    assert!(!parsed["findings"].as_array().unwrap().is_empty());

    let sarif_out = ck()
        .args([
            "--path",
            &sloppy.to_string_lossy(),
            "--no-cache",
            "--format",
            "sarif",
            "check",
        ])
        .output()
        .unwrap();
    assert_eq!(sarif_out.status.code(), Some(1));
    let sarif: serde_json::Value = serde_json::from_slice(&sarif_out.stdout).unwrap();
    assert_eq!(sarif["version"], "2.1.0");
    assert!(!sarif["runs"][0]["results"].as_array().unwrap().is_empty());

    let agent_out = ck()
        .args([
            "--path",
            &sloppy.to_string_lossy(),
            "--no-cache",
            "--format",
            "agent",
            "--max-items",
            "3",
            "check",
        ])
        .output()
        .unwrap();
    assert_eq!(agent_out.status.code(), Some(1));
    let txt = String::from_utf8(agent_out.stdout).unwrap();
    assert!(txt.contains("CODEKNIFE check status=fail"));
    assert!(txt.contains("[1] "));
    assert!(txt.contains("... truncated "));
}

#[test]
fn exit_code_2_on_malformed_config() {
    let dir = TempDir::new().unwrap();
    std::fs::write(dir.path().join("codeknife.toml"), "not = [valid\n").unwrap();
    let out = ck()
        .args([
            "--path",
            &dir.path().to_string_lossy(),
            "--no-cache",
            "check",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn plan_map_init_skill_usage_and_hooks_work() {
    let dir = TempDir::new().unwrap();
    let root = dir.path();

    // init
    ck().args(["--path", &root.to_string_lossy(), "init"])
        .assert()
        .success();
    assert!(root.join("codeknife.toml").exists());
    assert!(root.join("codeknife.baseline").exists());
    assert!(root.join("arch.toml").exists());

    // skill & usage
    let skill_out = ck().arg("skill").output().unwrap();
    assert_eq!(skill_out.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&skill_out.stdout).contains("codeknife"));

    let usage_out = ck().arg("usage").output().unwrap();
    assert_eq!(usage_out.status.code(), Some(0));
    let usage_txt = String::from_utf8_lossy(&usage_out.stdout);
    assert!(usage_txt.contains("name codeknife"));
    assert!(usage_txt.contains("cmd check"));

    // hook claude: blocks protected edits & --no-verify, allows regular source edit
    let deny_cfg = ck()
        .args(["hook", "claude"])
        .write_stdin(r#"{"tool_name":"Write","tool_input":{"file_path":"codeknife.toml"}}"#)
        .output()
        .unwrap();
    assert_eq!(deny_cfg.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&deny_cfg.stdout).contains("deny"));

    let deny_commit = ck()
        .args(["hook", "claude"])
        .write_stdin(
            r#"{"tool_name":"Bash","tool_input":{"command":"git commit --no-verify -m x"}}"#,
        )
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&deny_commit.stdout).contains("deny"));

    let allow_src = ck()
        .args(["hook", "claude"])
        .write_stdin(r#"{"tool_name":"Edit","tool_input":{"file_path":"src/lib.rs"}}"#)
        .output()
        .unwrap();
    assert_eq!(allow_src.status.code(), Some(0));
    assert!(allow_src.stdout.is_empty());

    // plan & map on sloppy fixture
    let sloppy = fixture("sloppy_polyglot");
    let plan_out = ck()
        .args([
            "--path",
            &sloppy.to_string_lossy(),
            "--no-cache",
            "--format",
            "json",
            "plan",
            "--top",
            "4",
        ])
        .output()
        .unwrap();
    assert_eq!(plan_out.status.code(), Some(0));
    let plan_json: serde_json::Value = serde_json::from_slice(&plan_out.stdout).unwrap();
    assert!(plan_json["findings"].as_array().unwrap().len() <= 4);
    assert!(!plan_json["findings"].as_array().unwrap().is_empty());

    let map_path = root.join("garden-map.html");
    ck().args([
        "--path",
        &sloppy.to_string_lossy(),
        "--no-cache",
        "map",
        "--out",
        &map_path.to_string_lossy(),
    ])
    .assert()
    .success();
    let html = std::fs::read_to_string(&map_path).unwrap();
    assert!(html.contains("CodeKnife Garden Map"));
    assert!(!html.contains("https://"));
}

#[test]
fn git_changed_churn_blast_loosening_and_baseline_ratchet_e2e() {
    let dir = TempDir::new().unwrap();
    let root = dir.path();
    git(root, &["init", "-b", "main"]);

    std::fs::create_dir_all(root.join("src")).unwrap();
    std::fs::write(
        root.join("codeknife.toml"),
        "[thresholds]\nmax_fn_lines = 40\n",
    )
    .unwrap();
    std::fs::write(
        root.join("src/app.py"),
        "def leaf_helper(x):\n\treturn x + 1\n\n\
         def controller(x):\n\treturn leaf_helper(x)\n\n\
         def main():\n\treturn controller(5)\n",
    )
    .unwrap();
    git(root, &["add", "."]);
    git(root, &["commit", "-m", "initial clean commit"]);

    // Baseline update succeeds and allows check exit 0 even if findings exist
    std::fs::write(
        root.join("src/sloppy.py"),
        "def risky(flag):\n\
         \ttry:\n\
         \t\tx = 1\n\
         \texcept:\n\
         \t\tpass\n\
         \treturn flag\n",
    )
    .unwrap();
    git(root, &["add", "."]);
    git(root, &["commit", "-m", "add risky fn"]);

    let fail_before = ck()
        .args(["--path", &root.to_string_lossy(), "--no-cache", "check"])
        .output()
        .unwrap();
    assert_eq!(fail_before.status.code(), Some(1));

    ck().args(["--path", &root.to_string_lossy(), "baseline", "update"])
        .assert()
        .success();
    let pass_after = ck()
        .args(["--path", &root.to_string_lossy(), "--no-cache", "check"])
        .output()
        .unwrap();
    assert_eq!(
        pass_after.status.code(),
        Some(0),
        "baselined repo must pass: {}",
        String::from_utf8_lossy(&pass_after.stdout)
    );

    // Fix risky.py then prune baseline shrinks it back down
    std::fs::remove_file(root.join("src/sloppy.py")).unwrap();
    ck().args(["--path", &root.to_string_lossy(), "baseline", "prune"])
        .assert()
        .success();
    let pruned = std::fs::read_to_string(root.join("codeknife.baseline")).unwrap();
    assert!(!pruned.contains("sloppy.py"));
    git(root, &["add", "."]);
    git(root, &["commit", "-m", "prune baseline"]);

    // Modify app.py and check `--changed` emits `pr_brief`
    std::fs::write(
        root.join("src/app.py"),
        "def leaf_helper(x):\n\treturn x + 2\n\n\
         def controller(x):\n\treturn leaf_helper(x)\n\n\
         def main():\n\treturn controller(5)\n",
    )
    .unwrap();
    let changed_out = ck()
        .args([
            "--path",
            &root.to_string_lossy(),
            "--changed",
            "--no-cache",
            "--format",
            "json",
            "check",
        ])
        .output()
        .unwrap();
    let changed_json: serde_json::Value = serde_json::from_slice(&changed_out.stdout).unwrap();
    assert_eq!(changed_json["pr_brief"]["changed_files"], 1);

    // Config loosening triggers blocking loosening warning (exit 1)
    std::fs::write(
        root.join("codeknife.toml"),
        "[thresholds]\nmax_fn_lines = 120\n",
    )
    .unwrap();
    let loosened = ck()
        .args([
            "--path",
            &root.to_string_lossy(),
            "--no-cache",
            "--format",
            "json",
            "check",
        ])
        .output()
        .unwrap();
    assert_eq!(loosened.status.code(), Some(1));
    let loosened_json: serde_json::Value = serde_json::from_slice(&loosened.stdout).unwrap();
    assert!(!loosened_json["loosenings"].as_array().unwrap().is_empty());

    // blast & churn commands execute cleanly
    let blast_out = ck()
        .args([
            "--path",
            &root.to_string_lossy(),
            "--no-cache",
            "--format",
            "json",
            "blast",
            "--symbol",
            "leaf_helper",
        ])
        .output()
        .unwrap();
    assert_eq!(blast_out.status.code(), Some(0));
    let blast_json: serde_json::Value = serde_json::from_slice(&blast_out.stdout).unwrap();
    assert!(
        blast_json["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["rule"] == "CK_BLAST_IMPACT")
    );

    ck().args([
        "--path",
        &root.to_string_lossy(),
        "--no-cache",
        "churn",
        "--days",
        "30",
    ])
    .assert()
    .success();

    // Comments dry-run vs --write
    std::fs::write(
        root.join("src/comments_sample.py"),
        "# ============ helper ============\n# added as requested\ndef bump_counter(counter):\n\treturn counter + 1\n",
    )
    .unwrap();
    let _dry = ck()
        .args([
            "--path",
            &root.to_string_lossy(),
            "--no-cache",
            "comments",
            "--strip",
        ])
        .output()
        .unwrap();
    let before = std::fs::read_to_string(root.join("src/comments_sample.py")).unwrap();
    assert!(before.contains("# added as requested"));

    let _wrote = ck()
        .args([
            "--path",
            &root.to_string_lossy(),
            "--no-cache",
            "comments",
            "--strip",
            "--write",
        ])
        .output()
        .unwrap();
    let after = std::fs::read_to_string(root.join("src/comments_sample.py")).unwrap();
    assert!(!after.contains("# added as requested"));
    assert!(after.contains("def bump_counter(counter):"));

    // Baseline 3-way merge-driver via CLI
    let merge_dir = TempDir::new().unwrap();
    let base = merge_dir.path().join("base.baseline");
    let ours = merge_dir.path().join("ours.baseline");
    let theirs = merge_dir.path().join("theirs.baseline");
    std::fs::write(&base, "CK_SLOP\ta.rs\tfn_a\t5\nCK_SLOP\tb.rs\tfn_b\t2\n").unwrap();
    std::fs::write(&ours, "CK_SLOP\ta.rs\tfn_a\t3\n").unwrap();
    std::fs::write(&theirs, "CK_SLOP\ta.rs\tfn_a\t4\nCK_SLOP\tb.rs\tfn_b\t2\n").unwrap();
    ck().args([
        "baseline",
        "merge-driver",
        &base.to_string_lossy(),
        &ours.to_string_lossy(),
        &theirs.to_string_lossy(),
    ])
    .assert()
    .success();
    let merged = std::fs::read_to_string(&ours).unwrap();
    assert!(merged.contains("CK_SLOP\ta.rs\tfn_a\t3"));
    assert!(!merged.contains("fn_b"));
}
