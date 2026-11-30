//! Hardcoded secret, DB credential, and high-entropy token detection for `codeknife-sec`.

use codeknife_core::model::Language;
use tree_sitter::Node;

const SECRET_PREFIXES: &[(&str, &str)] = &[
    ("sk-proj-", "OpenAI project API key"),
    ("sk_live_", "Stripe live secret key"),
    ("rk_live_", "Stripe restricted key"),
    ("sk-ant-", "Anthropic API key"),
    ("ghp_", "GitHub personal access token"),
    ("gho_", "GitHub OAuth token"),
    ("ghs_", "GitHub server token"),
    ("ghu_", "GitHub user token"),
    ("github_pat_", "GitHub fine-grained PAT"),
    ("xoxb-", "Slack bot token"),
    ("xoxp-", "Slack user token"),
    ("AIza", "Google/Firebase API key"),
    ("SG.", "SendGrid API key"),
    ("npm_", "npm access token"),
    ("pypi-", "PyPI API token"),
    ("glpat-", "GitLab personal access token"),
    ("hf_", "Hugging Face token"),
];

const DB_SCHEMES: &[&str] = &[
    "postgres://",
    "postgresql://",
    "mysql://",
    "mongodb://",
    "mongodb+srv://",
    "redis://",
];

const SENSITIVE_BIND_HINTS: &[&str] = &[
    "api_key",
    "apikey",
    "secret",
    "token",
    "password",
    "passwd",
    "private_key",
    "auth_key",
    "client_secret",
];

/// Detects known provider secret prefixes, PEM private keys, and DB connection URL credentials.
pub(crate) fn detect_secret_literal(raw: &str) -> Option<&'static str> {
    let unquoted = strip_quotes(raw);
    if unquoted.len() < 16 {
        return None;
    }
    for &(prefix, label) in SECRET_PREFIXES {
        if unquoted.starts_with(prefix) {
            return Some(label);
        }
    }
    if unquoted.starts_with("AKIA")
        && unquoted.len() == 20
        && unquoted.chars().all(|c| c.is_ascii_alphanumeric())
    {
        return Some("AWS access key ID");
    }
    if unquoted.len() >= 32
        && unquoted.contains("-----BEGIN ")
        && unquoted.contains("PRIVATE KEY-----")
    {
        return Some("private key block");
    }
    detect_db_credential_url(unquoted)
}

/// Detects high-entropy string literals assigned to sensitive variable/const/field names.
pub(crate) fn detect_high_entropy_secret(
    node: Node<'_>,
    bytes: &[u8],
    lang: Language,
    raw: &str,
) -> Option<&'static str> {
    let _ = lang;
    let unquoted = strip_quotes(raw);
    if !is_entropy_candidate(unquoted) || detect_secret_literal(raw).is_some() {
        return None;
    }
    if shannon_entropy(unquoted) < 4.5 {
        return None;
    }
    has_sensitive_binding_name(node, bytes).then_some("high-entropy secret in sensitive variable")
}

fn strip_quotes(raw: &str) -> &str {
    raw.trim_matches(['"', '\'', '`'])
}

fn detect_db_credential_url(s: &str) -> Option<&'static str> {
    let scheme = DB_SCHEMES.iter().find(|p| s.starts_with(**p))?;
    let after = &s[scheme.len()..];
    let authority = after.split('/').next().unwrap_or("");
    let creds = authority.rsplit_once('@')?.0;
    let password = creds.split_once(':')?.1;
    if password.is_empty()
        || password.contains("${")
        || password.contains('<')
        || is_placeholder_value(password)
    {
        return None;
    }
    Some("database connection URL with embedded credentials")
}

fn is_entropy_candidate(s: &str) -> bool {
    s.len() >= 20
        && !s.contains(char::is_whitespace)
        && !s.contains('/')
        && !s.contains('\\')
        && !s.starts_with("http://")
        && !s.starts_with("https://")
        && !is_placeholder_value(s)
}

fn is_placeholder_value(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    lower.contains("test")
        || lower.contains("dummy")
        || lower.contains("example")
        || lower.contains("changeme")
        || lower.contains("placeholder")
        || lower.contains("xxxx")
        || lower.contains("localhost")
        || lower.contains("your_")
}

fn shannon_entropy(s: &str) -> f64 {
    let mut counts = [0usize; 256];
    let bytes = s.as_bytes();
    for &b in bytes {
        counts[b as usize] += 1;
    }
    let len = bytes.len() as f64;
    let mut ent = 0.0f64;
    for &c in &counts {
        if c > 0 {
            let p = c as f64 / len;
            ent -= p * p.log2();
        }
    }
    ent
}

fn has_sensitive_binding_name(node: Node<'_>, bytes: &[u8]) -> bool {
    let mut cur = node.parent();
    for _ in 0..4 {
        let Some(p) = cur else { break };
        if let Some(lhs_txt) = binding_lhs_text(p, bytes) {
            let lower = lhs_txt.to_ascii_lowercase();
            return SENSITIVE_BIND_HINTS.iter().any(|k| lower.contains(k));
        }
        cur = p.parent();
    }
    false
}

fn binding_lhs_text<'a>(node: Node<'_>, bytes: &'a [u8]) -> Option<&'a str> {
    let target = match node.kind() {
        "variable_declarator" | "const_item" | "static_item" => node.child_by_field_name("name"),
        "let_declaration" => node.child_by_field_name("pattern"),
        "assignment" | "assignment_expression" | "short_var_declaration" => {
            node.child_by_field_name("left")
        }
        "pair" | "field_declaration" => node
            .child_by_field_name("key")
            .or_else(|| node.child_by_field_name("name")),
        _ => None,
    }?;
    target.utf8_text(bytes).ok()
}
