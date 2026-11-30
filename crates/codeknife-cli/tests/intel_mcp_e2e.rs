//! End-to-end tests for `dossier`, `reuse`, `verify`, `plan --grouped`, and `mcp`.

use assert_cmd::Command;
use serde_json::Value;
use tempfile::TempDir;

fn ck() -> Command {
    Command::cargo_bin("codeknife").expect("codeknife binary")
}

#[test]
fn dossier_repo_and_target_modes_and_plan_grouped() {
    let dir = TempDir::new().unwrap();
    let root = dir.path();
    std::fs::create_dir_all(root.join("src")).unwrap();
    std::fs::write(
        root.join("src/engine.py"),
        "def validate_order(total):\n    try:\n        return total > 0\n    except:\n        return False\n\ndef submit_order(total):\n    return validate_order(total)\n",
    )
    .unwrap();
    std::fs::write(
        root.join("src/helper.py"),
        "def verify_positive_amount(amount):\n    return amount > 0\n",
    )
    .unwrap();

    let repo_out = ck()
        .args([
            "--path",
            &root.to_string_lossy(),
            "--no-cache",
            "--format",
            "json",
            "dossier",
        ])
        .output()
        .unwrap();
    assert_eq!(repo_out.status.code(), Some(0));
    let repo_json: Value = serde_json::from_slice(&repo_out.stdout).unwrap();
    assert_eq!(repo_json["mode"], "repo");
    assert!(!repo_json["work_orders"].as_array().unwrap().is_empty());
    assert!(!repo_json["excerpts"].as_array().unwrap().is_empty());

    let tgt_out = ck()
        .args([
            "--path",
            &root.to_string_lossy(),
            "--no-cache",
            "--format",
            "json",
            "dossier",
            "--target",
            "validate_order",
            "--budget",
            "600",
        ])
        .output()
        .unwrap();
    assert_eq!(tgt_out.status.code(), Some(0));
    let tgt_json: Value = serde_json::from_slice(&tgt_out.stdout).unwrap();
    assert_eq!(tgt_json["mode"], "target");
    assert!(tgt_json["target"]["blast_callers"].as_u64().unwrap() >= 1);
    assert!(
        tgt_json["target"]["excerpt"]["content"]
            .as_str()
            .unwrap()
            .contains("validate_order")
    );

    let grouped_out = ck()
        .args([
            "--path",
            &root.to_string_lossy(),
            "--no-cache",
            "--format",
            "json",
            "plan",
            "--grouped",
            "--top",
            "4",
        ])
        .output()
        .unwrap();
    assert_eq!(grouped_out.status.code(), Some(0));
    let orders: Value = serde_json::from_slice(&grouped_out.stdout).unwrap();
    assert!(!orders.as_array().unwrap().is_empty());
}

#[test]
fn reuse_oracle_finds_existing_helpers_across_languages() {
    let dir = TempDir::new().unwrap();
    let root = dir.path();
    std::fs::create_dir_all(root.join("src")).unwrap();
    std::fs::write(
        root.join("src/coverage.ts"),
        "/** Decodes coverage reports into percentage metrics. */\n\
         export function parseCoverageReport(rawText: string): number {\n\
             return rawText.length;\n\
         }\n\
         export function unrelatedSum(a: number, b: number): number { return a + b; }\n",
    )
    .unwrap();
    std::fs::write(
        root.join("src/auth.py"),
        "def verify_jwt_token(token: str) -> bool:\n    return len(token) > 0\n",
    )
    .unwrap();

    let out = ck()
        .args([
            "--path",
            &root.to_string_lossy(),
            "--no-cache",
            "--format",
            "json",
            "reuse",
            "decode coverage report metrics",
            "--lang",
            "ts",
            "--snippet",
            "function readCov(rawText: string) { return rawText.length; }",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let rep: Value = serde_json::from_slice(&out.stdout).unwrap();
    let cands = rep["candidates"].as_array().unwrap();
    assert!(!cands.is_empty());
    assert_eq!(cands[0]["name"], "parseCoverageReport");
    assert!(cands[0]["reuse_hint"].as_str().unwrap().contains("import"));
}

#[test]
fn verify_runs_fix_check_and_scoped_tests_in_one_call() {
    let dir = TempDir::new().unwrap();
    let root = dir.path();
    std::fs::create_dir_all(root.join("src")).unwrap();
    std::fs::write(
        root.join("src/app.py"),
        "# ============ Banner ============\n\
         def bump(value: int) -> int:\n\
             return value + 1\n\
         \n\
         def _never_called_dead():\n\
             return 42\n\
         \n\
         def main():\n\
             return bump(1)\n",
    )
    .unwrap();

    let ok_out = ck()
        .args([
            "--path",
            &root.to_string_lossy(),
            "--no-cache",
            "--format",
            "json",
            "verify",
            "--fix",
            "--test-cmd",
            "true",
        ])
        .output()
        .unwrap();
    assert_eq!(
        ok_out.status.code(),
        Some(0),
        "verify --fix should clean slop and pass: {}",
        String::from_utf8_lossy(&ok_out.stdout)
    );
    let ok_json: Value = serde_json::from_slice(&ok_out.stdout).unwrap();
    assert_eq!(ok_json["passed"], true);
    assert_eq!(ok_json["check_passed"], true);
    assert!(!ok_json["fix"]["applied"].as_array().unwrap().is_empty());
    let after = std::fs::read_to_string(root.join("src/app.py")).unwrap();
    assert!(!after.contains("_never_called_dead"));

    let fail_out = ck()
        .args([
            "--path",
            &root.to_string_lossy(),
            "--no-cache",
            "--format",
            "json",
            "verify",
            "--test-cmd",
            "false",
        ])
        .output()
        .unwrap();
    assert_eq!(fail_out.status.code(), Some(1));
    let fail_json: Value = serde_json::from_slice(&fail_out.stdout).unwrap();
    assert_eq!(fail_json["passed"], false);
    assert_eq!(fail_json["tests"]["passed"], false);
}

#[test]
fn mcp_stdio_server_end_to_end() {
    let dir = TempDir::new().unwrap();
    let root = dir.path();
    std::fs::create_dir_all(root.join("src")).unwrap();
    std::fs::write(
        root.join("src/math.py"),
        "def compute_checksum(data: str) -> int:\n    return len(data)\n",
    )
    .unwrap();

    let payload = concat!(
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}"#,
        "\n",
        r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
        "\n",
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
        "\n",
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"codeknife_reuse","arguments":{"query":"compute digest checksum"}}}"#,
        "\n",
        r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"codeknife_dossier","arguments":{"target":"compute_checksum"}}}"#,
        "\n",
        r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"codeknife_check","arguments":{}}}"#,
        "\n",
        r#"{"jsonrpc":"2.0","id":6,"method":"does/not/exist"}"#,
        "\n"
    );

    let out = ck()
        .args(["--path", &root.to_string_lossy(), "--no-cache", "mcp"])
        .write_stdin(payload)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8(out.stdout).unwrap();
    let msgs: Vec<Value> = stdout
        .lines()
        .map(|l| serde_json::from_str(l).expect("every MCP line must be valid JSON-RPC"))
        .collect();
    assert_eq!(msgs.len(), 6, "notification must not emit a response");
    assert_eq!(msgs[0]["result"]["serverInfo"]["name"], "codeknife");
    assert_eq!(msgs[1]["result"]["tools"].as_array().unwrap().len(), 7);
    assert!(
        msgs[2]["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("compute_checksum")
    );
    assert!(
        msgs[3]["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("\"mode\": \"target\"")
    );
    assert!(
        msgs[4]["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("\"command\": \"check\"")
    );
    assert_eq!(msgs[5]["error"]["code"], -32601);
}

#[test]
fn dossier_and_plan_grouped_emit_clone_and_lcom4_refactor_recipes() {
    let dir = TempDir::new().unwrap();
    let root = dir.path();
    std::fs::create_dir_all(root.join("src")).unwrap();
    std::fs::write(
        root.join("src/a.ts"),
        "export function scoreOrder(items: number[], rate: number): number {\n\
         let total = 0;\n\
         const tag = \"order\";\n\
         for (const item of items) {\n\
           if (item > 10) {\n\
             const taxed = item * rate;\n\
             const rounded = Math.round(taxed);\n\
             if (rounded > 5) {\n\
               total += rounded;\n\
             } else {\n\
               total += item;\n\
             }\n\
           }\n\
         }\n\
         return tag.length + total;\n\
         }\n",
    )
    .unwrap();
    std::fs::write(
        root.join("src/b.ts"),
        "export function scoreInvoice(rows: number[], mult: number): number {\n\
         let acc = 0;\n\
         const tag = \"invoice\";\n\
         for (const row of rows) {\n\
           if (row > 25) {\n\
             const scaled = row * mult;\n\
             const rounded = Math.round(scaled);\n\
             if (rounded > 5) {\n\
               acc += rounded;\n\
             } else {\n\
               acc += row;\n\
             }\n\
           }\n\
         }\n\
         return tag.length + acc;\n\
         }\n",
    )
    .unwrap();
    std::fs::write(
        root.join("src/hub.rs"),
        "pub struct Hub {\n\
         pub billing_total: i64,\n\
         pub billing_rate: i64,\n\
         pub cache_hits: u64,\n\
         pub cache_size: u64,\n\
         }\n\
         impl Hub {\n\
         pub fn billing_add(&mut self, n: i64) { self.billing_total += n * self.billing_rate; }\n\
         pub fn billing_clear(&mut self) { self.billing_total = 0; }\n\
         pub fn billing_tax(&self) -> i64 { self.billing_total * self.billing_rate }\n\
         pub fn cache_hit(&mut self) { self.cache_hits += 1; }\n\
         pub fn cache_grow(&mut self) { self.cache_size += self.cache_hits; }\n\
         pub fn cache_ratio(&self) -> u64 { self.cache_hits + self.cache_size }\n\
         }\n",
    )
    .unwrap();

    let dossier_out = ck()
        .args([
            "--path",
            &root.to_string_lossy(),
            "--no-cache",
            "--format",
            "json",
            "dossier",
            "--top",
            "10",
        ])
        .output()
        .unwrap();
    assert_eq!(dossier_out.status.code(), Some(0));
    let dossier_json: Value = serde_json::from_slice(&dossier_out.stdout).unwrap();
    let recipes: Vec<&Value> = dossier_json["work_orders"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|o| o.get("recipes").and_then(Value::as_array))
        .flatten()
        .collect();
    assert!(
        recipes.iter().any(|r| r["kind"] == "clone_extract"),
        "expected clone_extract recipe in dossier JSON: {dossier_json}"
    );
    assert!(
        recipes.iter().any(|r| r["kind"] == "cohesion_split"),
        "expected cohesion_split recipe in dossier JSON: {dossier_json}"
    );

    let grouped_out = ck()
        .args([
            "--path",
            &root.to_string_lossy(),
            "--no-cache",
            "--format",
            "agent",
            "plan",
            "--grouped",
            "--top",
            "10",
        ])
        .output()
        .unwrap();
    assert_eq!(grouped_out.status.code(), Some(0));
    let text = String::from_utf8_lossy(&grouped_out.stdout);
    assert!(
        text.contains("recipe: clone_extract") && text.contains("recipe: cohesion_split"),
        "expected rendered recipes in plan --grouped:\n{text}"
    );
}
