//! Blade 6: High-signal AST security, taint, secret, and IaC checks.

mod iac;
mod patterns;
mod secrets;
mod sql;
mod taint;

use std::collections::BTreeSet;

use anyhow::Result;
use codeknife_core::finding::Finding;
use codeknife_core::model::{CodeModel, SourceFile};
use codeknife_lang::parse_source;
use tree_sitter::Tree;

use self::patterns::SecFileScan;

/// Runs AST security, taint, secret, and IaC checks across the repository.
pub fn analyze(
    model: &CodeModel,
    changed_files: Option<&BTreeSet<String>>,
) -> Result<Vec<Finding>> {
    let mut findings = Vec::new();
    for file in &model.files {
        if file.is_test_file || changed_files.is_some_and(|f| !f.contains(&file.path)) {
            continue;
        }
        if let Some(tree) = parse_source(file.language, &file.path, &file.source) {
            scan_security_ast(model, file, &tree, &mut findings);
        }
    }
    iac::scan_iac(model, changed_files, &mut findings);
    Ok(findings)
}

fn scan_security_ast(model: &CodeModel, file: &SourceFile, tree: &Tree, out: &mut Vec<Finding>) {
    let test_ranges: Vec<(usize, usize)> = model
        .items
        .iter()
        .filter(|i| i.file == file.id && i.is_test)
        .map(|i| (i.start_line, i.end_line))
        .collect();
    let mut scanner = SecFileScan::new(file);
    let mut stack = vec![tree.root_node()];
    while let Some(node) = stack.pop() {
        let line = node.start_position().row + 1;
        if test_ranges.iter().any(|(s, e)| line >= *s && line <= *e) {
            continue;
        }
        scanner.scan_node(node);
        let mut cursor = node.walk();
        for c in node.children(&mut cursor) {
            stack.push(c);
        }
    }
    scanner.finish(out);
    taint::scan_file_taint(file, tree, &test_ranges, out);
}

#[cfg(test)]
mod tests {
    use super::*;
    use codeknife_core::config::Config;
    use codeknife_lang::build_code_model;
    use tempfile::TempDir;

    #[test]
    fn detects_sql_injection_xss_weak_crypto_and_auth_parity() {
        let dir = TempDir::new().unwrap();
        std::fs::create_dir_all(dir.path().join("src")).unwrap();
        std::fs::write(
            dir.path().join("src/api.ts"),
            r#"
export function badQuery(userId: string) {
    const q = `SELECT * FROM users WHERE id = ${userId}`;
    const token = Math.random().toString(36);
    return { q, token };
}
export function registerRoutes(app: any, requireAuth: any) {
    app.get("/api/a", requireAuth, () => {});
    app.get("/api/b", requireAuth, () => {});
    app.get("/api/c", requireAuth, () => {});
    app.post("/api/d", requireAuth, () => {});
    app.delete("/api/admin-nuke", () => {});
}
"#,
        )
        .unwrap();

        let model = build_code_model(dir.path(), &Config::default()).unwrap();
        let findings = analyze(&model, None).unwrap();
        assert!(findings.iter().any(|f| f.rule == "CK_SEC_SQL_INTERP"));
        assert!(findings.iter().any(|f| f.rule == "CK_SEC_WEAK_CRYPTO"));
        assert!(findings.iter().any(|f| f.rule == "CK_SEC_AUTH_PARITY"));
    }

    #[test]
    fn ignores_backticked_sql_in_prose_format_hints() {
        let dir = TempDir::new().unwrap();
        std::fs::create_dir_all(dir.path().join("src")).unwrap();
        std::fs::write(
            dir.path().join("Cargo.toml"),
            "[package]\nname=\"secprose\"\nversion=\"0.1.0\"\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("src/lib.rs"),
            r#"
pub fn hint(tbl: &str) -> String {
    format!("Deduplicate `{tbl}` using `SELECT DISTINCT ON (id) ...` first.")
}
"#,
        )
        .unwrap();

        let model = build_code_model(dir.path(), &Config::default()).unwrap();
        let findings = analyze(&model, None).unwrap();
        assert!(!findings.iter().any(|f| f.rule == "CK_SEC_SQL_INTERP"));
    }

    #[test]
    fn detects_taint_deser_jwt_expanded_secrets_and_iac_issues() {
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::create_dir_all(root.join(".github/workflows")).unwrap();

        std::fs::write(
            root.join("src/handlers.ts"),
            r#"
import * as fs from 'fs';
export async function handleFile(req: any, res: any) {
    const fname = req.query.file;
    const data = fs.readFileSync(fname, 'utf8');
    const url = req.body.callback;
    await fetch(url);
    res.redirect(req.query.next);
    const key = req.body.k;
    const obj: any = {};
    obj[key] = req.body.v;
    return data;
}
export function secretsAndNegative() {
    const db = "postgres://admin:S3cr3tP4ssw0rd99@db.prod.local/app";
    const api_key = "a9F$kL2!pQ8#zX4@mW7^vN3&cR5*";
    const long_sentence = "This is just a descriptive non secret message about configuration";
    const regular_id = "user_profile_preferences_layout_panel_id";
    return { db, api_key, long_sentence, regular_id };
}
"#,
        )
        .unwrap();

        std::fs::write(
            root.join("src/deser.py"),
            r#"
import pickle
def load_cfg(raw):
    return pickle.loads(raw)
def verify_tok(tok):
    return jwt.decode(tok, algorithms=["none"])
"#,
        )
        .unwrap();

        std::fs::write(
            root.join(".github/workflows/ci.yml"),
            "jobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: thirdparty/tool@main\n      - run: echo ${{ github.event.issue.title }}\n",
        )
        .unwrap();

        std::fs::write(
            root.join("Dockerfile"),
            "FROM alpine:3.19\nRUN curl -fsSL https://example.com/install.sh | sh\nCMD [\"/app\"]\n",
        )
        .unwrap();

        let model = build_code_model(root, &Config::default()).unwrap();
        let findings = analyze(&model, None).unwrap();
        let rules: BTreeSet<&str> = findings.iter().map(|f| f.rule.as_str()).collect();
        for expected in [
            "CK_SEC_PATH_TRAVERSAL",
            "CK_SEC_SSRF",
            "CK_SEC_OPEN_REDIRECT",
            "CK_SEC_PROTO_POLLUTION",
            "CK_SEC_UNSAFE_DESER",
            "CK_SEC_JWT_NONE",
            "CK_SEC_WORKFLOW_INJECTION",
            "CK_SEC_UNPINNED_ACTION",
            "CK_SEC_DOCKER_PIPE_SH",
            "CK_SEC_DOCKER_ROOT",
        ] {
            assert!(rules.contains(expected), "missing {expected} in {rules:?}");
        }
        let secret_hits: Vec<_> = findings
            .iter()
            .filter(|f| f.rule == "CK_SEC_HARDCODED_SECRET")
            .collect();
        assert_eq!(
            secret_hits.len(),
            2,
            "expected exactly DB URL + high-entropy api_key secrets, got: {secret_hits:?}"
        );
    }
    #[test]
    fn parameterized_sql_tags_are_safe_but_raw_and_untagged_templates_are_not() {
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(
            root.join("src/tagged.ts"),
            r#"
export function queries(sql: any, prisma: any, id: string, v: string, table: string, name: string) {
    const a = sql`SELECT * FROM users WHERE id = ${id}`;
    const b = sql<{ id: string }>`SELECT id FROM t WHERE x = ${v}`;
    const c = prisma.$queryRaw`SELECT * FROM t WHERE id = ${id}`;
    const d = sql.unsafe(`INSERT INTO main."${name}" SELECT * FROM src."${name}"`);
    const e = sql.raw`SELECT * FROM ${table}`;
    const f = `SELECT * FROM users WHERE id = ${id}`;
    return [a, b, c, d, e, f];
}
"#,
        )
        .unwrap();
        let model = build_code_model(root, &Config::default()).unwrap();
        let findings = analyze(&model, None).unwrap();
        let sql_hits: Vec<_> = findings
            .iter()
            .filter(|f| f.rule == "CK_SEC_SQL_INTERP")
            .collect();
        assert_eq!(
            sql_hits.len(),
            3,
            "expected raw/unsafe/untagged SQL only, got: {sql_hits:?}"
        );
    }

    #[test]
    fn sql_interpolation_requires_real_sql_clauses() {
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(
            root.join("src/messages.ts"),
            r#"
export function messages(offer: any, key: string, id: string, n: string) {
    const a = `Update to ${offer.version}`;
    const b = `Failed to update plist key "${key}"`;
    const good = `SELECT * FROM users WHERE id = ${id}`;
    const upd = `UPDATE users SET name = ${n} WHERE id = 1`;
    return [a, b, good, upd];
}
"#,
        )
        .unwrap();
        std::fs::write(
            root.join("Cargo.toml"),
            "[package]\nname=\"secsql\"\nversion=\"0.1.0\"\n",
        )
        .unwrap();
        std::fs::write(
            root.join("src/lib.rs"),
            r#"
pub fn hint(x: &str, id: &str) -> String {
    let false_positive = format!("Only read-only SELECT / WITH queries are permitted (got `{}`)", x);
    let real_delete = format!("DELETE FROM sessions WHERE id = {}", id);
    format!("{false_positive}{real_delete}")
}
"#,
        )
        .unwrap();
        std::fs::write(
            root.join("src/q.py"),
            "def q(x):\n    return f\"INSERT INTO logs VALUES ({x})\"\n",
        )
        .unwrap();

        let model = build_code_model(root, &Config::default()).unwrap();
        let findings = analyze(&model, None).unwrap();
        let count = findings
            .iter()
            .filter(|f| f.rule == "CK_SEC_SQL_INTERP")
            .count();
        assert_eq!(
            count, 4,
            "unexpected SQL interpolation findings: {findings:?}"
        );
    }
}
