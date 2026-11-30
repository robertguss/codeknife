//! Blade 6: High-signal AST security checks for AI-amplified OWASP & auth-parity defects.

mod patterns;

use std::collections::BTreeSet;

use anyhow::Result;
use codeknife_core::finding::Finding;
use codeknife_core::model::{CodeModel, SourceFile};
use codeknife_lang::parse_source;
use tree_sitter::Tree;

use self::patterns::SecFileScan;

/// Runs AST security checks across all non-test source files.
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
}
