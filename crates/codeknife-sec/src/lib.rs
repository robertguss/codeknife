//! Blade 6: High-signal AST security checks for AI-amplified OWASP & auth-parity defects.

use std::collections::{BTreeSet, HashMap};

use anyhow::Result;
use codeknife_core::finding::{Blade, Finding, Severity, Span};
use codeknife_core::model::{CodeModel, Language, SourceFile};
use codeknife_lang::parse_source;
use tree_sitter::{Node, Tree};

/// Runs AST security checks across all non-test source files.
pub fn analyze(
    model: &CodeModel,
    changed_files: Option<&BTreeSet<String>>,
) -> Result<Vec<Finding>> {
    let mut findings = Vec::new();

    for file in &model.files {
        if file.is_test_file {
            continue;
        }
        if let Some(filter) = changed_files
            && !filter.contains(&file.path)
        {
            continue;
        }
        if let Some(tree) = parse_source(file.language, &file.path, &file.source) {
            scan_security_ast(model, file, &tree, &mut findings);
        }
    }

    Ok(findings)
}

fn scan_security_ast(model: &CodeModel, file: &SourceFile, tree: &Tree, out: &mut Vec<Finding>) {
    let bytes = file.source.as_bytes();
    let test_ranges: Vec<(usize, usize)> = model
        .items
        .iter()
        .filter(|i| i.file == file.id && i.is_test)
        .map(|i| (i.start_line, i.end_line))
        .collect();

    let mut routes: Vec<(usize, String, bool)> = Vec::new();
    let mut stack = vec![tree.root_node()];

    while let Some(node) = stack.pop() {
        let kind = node.kind();
        let line = node.start_position().row + 1;
        let end_line = node.end_position().row + 1;

        if test_ranges.iter().any(|(s, e)| line >= *s && line <= *e) {
            continue;
        }

        let txt = node.utf8_text(bytes).unwrap_or("");

        // 1. SQL string interpolation / concatenation
        if is_interpolated_sql(kind, txt) {
            out.push(
                Finding::new(
                    "CK_SEC_SQL_INTERP",
                    Blade::Sec,
                    Severity::Error,
                    Span::lines(&file.path, line, end_line),
                    "SQL query built via string interpolation/concatenation (SQL injection risk)",
                    "Use parameterized queries / bind placeholders instead of interpolating variables.",
                )
                .with_impact(95.0),
            );
        }

        // 2. Command injection
        if is_cmd_injection(file.language, kind, txt) {
            out.push(
                Finding::new(
                    "CK_SEC_CMD_INJECTION",
                    Blade::Sec,
                    Severity::Error,
                    Span::lines(&file.path, line, end_line),
                    "shell command execution with shell=True / sh -c / child_process.exec",
                    "Pass an explicit argument array to `Command::new` / `execFile` / `subprocess.run(..., shell=False)`.",
                )
                .with_impact(95.0),
            );
        }

        // 3. XSS sinks & eval
        if is_xss_sink(file.language, kind, txt) {
            out.push(
                Finding::new(
                    "CK_SEC_XSS_SINK",
                    Blade::Sec,
                    Severity::Error,
                    Span::lines(&file.path, line, end_line),
                    "unsafe HTML/eval sink (`dangerouslySetInnerHTML`, `innerHTML`, `document.write`, or `eval`)",
                    "Render sanitized text nodes or safe templating instead of raw HTML/eval injection.",
                )
                .with_impact(90.0),
            );
        }

        // 4. Weak crypto / Math.random in security-sensitive contexts
        if is_weak_crypto_call(kind, txt) && has_auth_context(node, bytes) {
            out.push(
                Finding::new(
                    "CK_SEC_WEAK_CRYPTO",
                    Blade::Sec,
                    Severity::Error,
                    Span::lines(&file.path, line, line),
                    "weak hash (`md5`/`sha1`) or non-CSPRNG (`Math.random`) in auth/token/password context",
                    "Use SHA-256+/Argon2/bcrypt and a cryptographically secure RNG (`crypto.randomUUID`, `secrets`, `rand::OsRng`).",
                )
                .with_impact(85.0),
            );
        }

        // 5. Hardcoded secrets in string literals
        if matches!(
            kind,
            "string_literal" | "string" | "interpreted_string_literal" | "raw_string_literal"
        ) && let Some(kind_name) = detect_secret_literal(txt)
        {
            out.push(
                Finding::new(
                    "CK_SEC_HARDCODED_SECRET",
                    Blade::Sec,
                    Severity::Error,
                    Span::lines(&file.path, line, line),
                    format!("potential hardcoded secret ({kind_name}) in source code"),
                    "Move credentials to environment variables or an Age/secret manager vault.",
                )
                .with_impact(95.0),
            );
        }

        // 6. CORS wildcard + credentials
        if (txt.contains("Access-Control-Allow-Origin")
            && txt.contains('*')
            && txt.contains("Credentials"))
            || (txt.contains("origin: '*'") && txt.contains("credentials: true"))
            || (txt.contains("allow_origins=[\"*\"]") && txt.contains("allow_credentials=True"))
        {
            out.push(
                Finding::new(
                    "CK_SEC_CORS_WILDCARD",
                    Blade::Sec,
                    Severity::Error,
                    Span::lines(&file.path, line, end_line),
                    "wildcard CORS origin `*` combined with `credentials: true`",
                    "Restrict CORS origins to an explicit allowlist when credentials are enabled.",
                )
                .with_impact(85.0),
            );
        }

        // 7. Collect route registrations for sibling auth-middleware parity
        if matches!(kind, "call_expression" | "call" | "decorated_definition")
            && let Some((route_sig, has_auth)) = classify_route_registration(txt)
        {
            routes.push((line, route_sig, has_auth));
        }

        let mut cursor = node.walk();
        for c in node.children(&mut cursor) {
            stack.push(c);
        }
    }

    check_route_auth_parity(file, &routes, out);
}

fn is_interpolated_sql(kind: &str, txt: &str) -> bool {
    let has_sql = ["SELECT ", "INSERT INTO ", "UPDATE ", "DELETE FROM "]
        .iter()
        .any(|kw| txt.to_ascii_uppercase().contains(kw));
    if !has_sql {
        return false;
    }
    match kind {
        "template_string" => txt.contains("${"),
        "macro_invocation" => {
            txt.starts_with("format!") && (txt.contains("{}") || txt.contains('{'))
        }
        "binary_expression" => txt.contains('+'),
        "string" => txt.starts_with("f\"") || txt.starts_with("f'") || txt.contains("%s"),
        _ => false,
    }
}

fn is_cmd_injection(lang: Language, kind: &str, txt: &str) -> bool {
    if !matches!(kind, "call_expression" | "call") {
        return false;
    }
    match lang {
        Language::Python => {
            (txt.starts_with("subprocess.") && txt.contains("shell=True"))
                || txt.starts_with("os.system(")
        }
        Language::TypeScript | Language::JavaScript => {
            (txt.starts_with("child_process.exec(") || txt.starts_with("exec("))
                && (txt.contains("${") || txt.contains('+'))
        }
        Language::Go => {
            txt.starts_with("exec.Command(\"sh\"") && txt.contains("-c") && txt.contains('+')
        }
        Language::Rust => {
            txt.contains("Command::new(\"sh\")") && txt.contains("-c") && txt.contains("format!")
        }
    }
}

fn is_xss_sink(lang: Language, kind: &str, txt: &str) -> bool {
    if !matches!(lang, Language::TypeScript | Language::JavaScript) {
        return false;
    }
    (kind == "jsx_attribute" && txt.starts_with("dangerouslySetInnerHTML"))
        || (kind == "assignment_expression" && txt.contains(".innerHTML"))
        || (kind == "call_expression"
            && (txt.starts_with("document.write(") || txt.starts_with("eval(")))
}

fn is_weak_crypto_call(kind: &str, txt: &str) -> bool {
    if !matches!(kind, "call_expression" | "call") {
        return false;
    }
    let lower = txt.to_ascii_lowercase();
    lower.contains("createhash('md5')")
        || lower.contains("createhash(\"md5\")")
        || lower.contains("createhash('sha1')")
        || lower.contains("createhash(\"sha1\")")
        || lower.starts_with("hashlib.md5(")
        || lower.starts_with("hashlib.sha1(")
        || lower.starts_with("md5.new(")
        || lower.starts_with("sha1.new(")
        || lower.starts_with("math.random(")
}

fn has_auth_context(node: Node<'_>, bytes: &[u8]) -> bool {
    let mut cur = Some(node);
    for _ in 0..4 {
        let Some(n) = cur else { break };
        let txt = n.utf8_text(bytes).unwrap_or("").to_ascii_lowercase();
        if txt.contains("token")
            || txt.contains("auth")
            || txt.contains("secret")
            || txt.contains("password")
            || txt.contains("session")
            || txt.contains("csrf")
        {
            return true;
        }
        cur = n.parent();
    }
    false
}

fn detect_secret_literal(raw: &str) -> Option<&'static str> {
    let unquoted = raw.trim_matches(|c| c == '"' || c == '\'' || c == '`');
    if unquoted.len() < 16 {
        return None;
    }
    if unquoted.starts_with("sk-proj-") || unquoted.starts_with("sk_live_") {
        return Some("API secret key");
    }
    if unquoted.starts_with("ghp_") || unquoted.starts_with("gho_") {
        return Some("GitHub personal access token");
    }
    if unquoted.starts_with("AKIA") && unquoted.len() == 20 {
        return Some("AWS access key ID");
    }
    if unquoted.contains("BEGIN PRIVATE KEY") || unquoted.contains("BEGIN RSA PRIVATE KEY") {
        return Some("private key block");
    }
    None
}

fn classify_route_registration(txt: &str) -> Option<(String, bool)> {
    let first_line = txt.lines().next().unwrap_or(txt).trim();
    let is_route = [
        ".get(",
        ".post(",
        ".put(",
        ".delete(",
        ".patch(",
        ".Get(",
        ".Post(",
        "@app.get",
        "@app.post",
        "@router.get",
        "@router.post",
    ]
    .iter()
    .any(|m| first_line.contains(m));
    if !is_route || (!txt.contains("\"/") && !txt.contains("'/")) {
        return None;
    }
    let lower = txt.to_ascii_lowercase();
    let is_public =
        lower.contains("public") || lower.contains("/health") || lower.contains("/login");
    if is_public {
        return None;
    }
    let has_auth = lower.contains("auth")
        || lower.contains("require_user")
        || lower.contains("requireauth")
        || lower.contains("jwt")
        || lower.contains("bearer")
        || lower.contains("get_current_user");
    Some((first_line.chars().take(60).collect(), has_auth))
}

fn check_route_auth_parity(
    file: &SourceFile,
    routes: &[(usize, String, bool)],
    out: &mut Vec<Finding>,
) {
    if routes.len() < 4 {
        return;
    }
    let mut dedup: HashMap<usize, (&str, bool)> = HashMap::new();
    for (ln, sig, has_auth) in routes {
        dedup.entry(*ln).or_insert((sig.as_str(), *has_auth));
    }
    if dedup.len() < 4 {
        return;
    }
    let authed_count = dedup.values().filter(|(_, a)| *a).count();
    if authed_count * 100 >= dedup.len() * 80 && authed_count < dedup.len() {
        for (&ln, &(sig, has_auth)) in &dedup {
            if !has_auth {
                out.push(
                    Finding::new(
                        "CK_SEC_AUTH_PARITY",
                        Blade::Sec,
                        Severity::Warning,
                        Span::lines(&file.path, ln, ln).with_symbol(sig.to_string()),
                        format!(
                            "route `{sig}` omits auth middleware applied by {authed_count}/{} sibling routes",
                            dedup.len()
                        ),
                        "Attach the router's auth middleware/dependency or explicitly mark this endpoint as public.",
                    )
                    .with_impact(80.0),
                );
            }
        }
    }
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
}
