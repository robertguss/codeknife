//! Security pattern detectors for SQL interpolation, command injection, XSS, weak crypto, and route parity.

use std::collections::HashMap;

use codeknife_core::finding::{Blade, Finding, Severity, Span};
use codeknife_core::model::{Language, SourceFile};
use tree_sitter::Node;

use crate::secrets::{detect_high_entropy_secret, detect_secret_literal};
use crate::sql::{is_interpolated_sql, is_safe_parameterized_sql_tag};

pub(crate) struct SecFileScan<'a> {
    file: &'a SourceFile,
    bytes: &'a [u8],
    routes: Vec<(usize, String, bool)>,
    findings: Vec<Finding>,
}

impl<'a> SecFileScan<'a> {
    pub(crate) fn new(file: &'a SourceFile) -> Self {
        Self {
            file,
            bytes: file.source.as_bytes(),
            routes: Vec::new(),
            findings: Vec::new(),
        }
    }

    pub(crate) fn finish(self, out: &mut Vec<Finding>) {
        out.extend(self.findings);
        check_route_auth_parity(self.file, &self.routes, out);
    }

    pub(crate) fn scan_node(&mut self, node: Node<'_>) {
        let kind = node.kind();
        let line = node.start_position().row + 1;
        let end_line = node.end_position().row + 1;
        let txt = node.utf8_text(self.bytes).unwrap_or("");
        self.check_injection_and_xss(node, (kind, txt, line, end_line));
        self.check_weak_crypto_and_secret(node, (kind, txt, line));
        self.check_deser_and_jwt((kind, txt, line));
        self.check_cors_wildcard((kind, txt, line, end_line));
        if matches!(kind, "call_expression" | "call" | "decorated_definition")
            && let Some((route_sig, has_auth)) = classify_route_registration(txt)
        {
            self.routes.push((line, route_sig, has_auth));
        }
    }

    fn check_injection_and_xss(
        &mut self,
        node: Node<'_>,
        (kind, txt, line, end_line): (&str, &str, usize, usize),
    ) {
        if is_interpolated_sql(kind, txt) && !is_safe_parameterized_sql_tag(node, self.bytes) {
            let msg = "SQL query built via string interpolation/concatenation (SQL injection risk)";
            let hint =
                "Use parameterized queries / bind placeholders instead of interpolating variables.";
            self.findings.push(sec_err(
                ("CK_SEC_SQL_INTERP", 95.0),
                Span::lines(&self.file.path, line, end_line),
                (msg, hint),
            ));
        }
        if is_cmd_injection(self.file.language, kind, txt) {
            let msg = "shell command execution with shell=True / sh -c / child_process.exec";
            let hint = "Pass an explicit argument array to `Command::new` / `execFile` / `subprocess.run(..., shell=False)`.";
            self.findings.push(sec_err(
                ("CK_SEC_CMD_INJECTION", 95.0),
                Span::lines(&self.file.path, line, end_line),
                (msg, hint),
            ));
        }
        if is_xss_sink(self.file.language, node, self.bytes, txt) {
            let msg = "unsafe HTML/eval sink (`dangerouslySetInnerHTML`, `innerHTML`, `document.write`, or `eval`)";
            let hint = "Render sanitized text nodes or safe templating instead of raw HTML/eval injection.";
            self.findings.push(sec_err(
                ("CK_SEC_XSS_SINK", 90.0),
                Span::lines(&self.file.path, line, line),
                (msg, hint),
            ));
        }
    }

    fn check_weak_crypto_and_secret(
        &mut self,
        node: Node<'_>,
        (kind, txt, line): (&str, &str, usize),
    ) {
        if is_weak_crypto_call(kind, txt) && has_auth_context(node, self.bytes) {
            let msg = "weak hash (`md5`/`sha1`) or non-CSPRNG (`Math.random`) in auth/token/password context";
            let hint = "Use SHA-256+/Argon2/bcrypt and a cryptographically secure RNG (`crypto.randomUUID`, `secrets`, `rand::OsRng`).";
            self.findings.push(sec_err(
                ("CK_SEC_WEAK_CRYPTO", 85.0),
                Span::lines(&self.file.path, line, line),
                (msg, hint),
            ));
        }
        if is_string_node(kind)
            && let Some(kind_name) = detect_secret_literal(txt)
                .or_else(|| detect_high_entropy_secret(node, self.bytes, self.file.language, txt))
        {
            let msg = format!("potential hardcoded secret ({kind_name}) in source code");
            let hint = "Move credentials to environment variables or an Age/secret manager vault.";
            self.findings.push(sec_err(
                ("CK_SEC_HARDCODED_SECRET", 95.0),
                Span::lines(&self.file.path, line, line),
                (&msg, hint),
            ));
        }
    }

    fn check_deser_and_jwt(&mut self, (kind, txt, line): (&str, &str, usize)) {
        if !matches!(kind, "call_expression" | "call")
            || txt.len() > 400
            || txt.contains(".contains(")
        {
            return;
        }
        if is_unsafe_deser(txt) {
            self.findings.push(sec_err(
                ("CK_SEC_UNSAFE_DESER", 90.0),
                Span::lines(&self.file.path, line, line),
                (
                    "unsafe deserialization (`pickle.load*`, `marshal.loads`, `yaml.load` without SafeLoader)",
                    "Use `yaml.safe_load` / `SafeLoader` or a safe structured format like JSON.",
                ),
            ));
        }
        if is_jwt_none_or_noverify(txt) {
            self.findings.push(sec_err(
                ("CK_SEC_JWT_NONE", 90.0),
                Span::lines(&self.file.path, line, line),
                (
                    "JWT verification weakened (`alg=none` or signature/expiration checks disabled)",
                    "Enforce strong asymmetric/HMAC algorithms and keep signature/expiration checks enabled.",
                ),
            ));
        }
    }

    fn check_cors_wildcard(&mut self, (kind, txt, line, end_line): (&str, &str, usize, usize)) {
        if is_cors_wildcard_with_credentials(kind, txt) {
            let msg = "wildcard CORS origin `*` combined with `credentials: true`";
            let hint =
                "Restrict CORS origins to an explicit allowlist when credentials are enabled.";
            self.findings.push(sec_err(
                ("CK_SEC_CORS_WILDCARD", 85.0),
                Span::lines(&self.file.path, line, end_line),
                (msg, hint),
            ));
        }
    }
}

fn sec_err((rule, impact): (&str, f32), span: Span, (msg, hint): (&str, &str)) -> Finding {
    Finding::new(rule, Blade::Sec, Severity::Error, span)
        .with_advice(msg, hint)
        .with_impact(impact)
}

fn is_string_node(kind: &str) -> bool {
    matches!(
        kind,
        "string_literal" | "string" | "interpreted_string_literal" | "raw_string_literal"
    )
}

fn is_cors_wildcard_with_credentials(kind: &str, txt: &str) -> bool {
    matches!(kind, "call_expression" | "call" | "object" | "dictionary")
        && txt.len() <= 500
        && !txt.contains(".contains(")
        && ((txt.contains("Access-Control-Allow-Origin")
            && txt.contains('*')
            && txt.contains("Credentials"))
            || (txt.contains("origin: '*'") && txt.contains("credentials: true"))
            || (txt.contains("allow_origins=[\"*\"]") && txt.contains("allow_credentials=True")))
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
            txt.len() <= 400
                && txt.contains("Command::new(\"sh\")")
                && txt.contains("-c")
                && txt.contains("format!")
        }
    }
}

fn is_xss_sink(lang: Language, node: Node<'_>, bytes: &[u8], txt: &str) -> bool {
    if !matches!(lang, Language::TypeScript | Language::JavaScript) {
        return false;
    }
    let kind = node.kind();
    if kind == "jsx_attribute" && txt.starts_with("dangerouslySetInnerHTML") {
        return true;
    }
    if kind == "assignment_expression"
        && let Some(lhs) = node.child_by_field_name("left")
        && let Ok(ltxt) = lhs.utf8_text(bytes)
    {
        return ltxt.trim_end().ends_with(".innerHTML");
    }
    kind == "call_expression" && (txt.starts_with("document.write(") || txt.starts_with("eval("))
}

fn is_unsafe_deser(txt: &str) -> bool {
    let trimmed = txt.trim_start();
    trimmed.starts_with("pickle.loads(")
        || trimmed.starts_with("pickle.load(")
        || trimmed.starts_with("marshal.loads(")
        || trimmed.starts_with("unserialize(")
        || (trimmed.starts_with("yaml.load(")
            && !trimmed.contains("SafeLoader")
            && !trimmed.contains("CSafeLoader")
            && !trimmed.contains("BaseLoader"))
}

fn is_jwt_none_or_noverify(txt: &str) -> bool {
    let lower = txt.to_ascii_lowercase();
    (lower.contains("jwt") || lower.contains("verify(") || lower.contains("decode("))
        && (lower.contains("\"none\"")
            || lower.contains("'none'")
            || lower.contains("verify_signature: false")
            || lower.contains("verify_signature\": false")
            || lower.contains("verify: false")
            || lower.contains("ignoreexpiration: true"))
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
    if lower.contains("public") || lower.contains("/health") || lower.contains("/login") {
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

pub(crate) fn check_route_auth_parity(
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
                    )
                    .with_advice(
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
