//! Intraprocedural taint tracking and unsafe deserialization / JWT checks.

use std::collections::HashSet;

use codeknife_core::finding::{Blade, Finding, Severity, Span};
use codeknife_core::model::{Language, SourceFile};
use tree_sitter::{Node, Tree};

const TAINT_PARAM_HINTS: &[&str] = &[
    "req",
    "request",
    "user_input",
    "user_path",
    "redirect_url",
    "target_url",
    "callback_url",
    "untrusted",
];

const INLINE_SOURCES: &[&str] = &[
    "req.query",
    "req.params",
    "req.body",
    "req.headers",
    "request.args",
    "request.form",
    "request.json",
    "request.GET",
    "request.POST",
    "r.URL.Query",
    "r.FormValue",
    "os.Args",
    "std::env::args",
    "env::args",
];

const SANITIZERS: &[&str] = &[
    "basename",
    "canonicalize",
    "starts_with",
    "validate",
    "allowlist",
    "whitelist",
    "escape",
    "is_safe_url",
];

pub(crate) fn scan_file_taint(
    file: &SourceFile,
    tree: &Tree,
    test_ranges: &[(usize, usize)],
    out: &mut Vec<Finding>,
) {
    let bytes = file.source.as_bytes();
    let mut stack = vec![tree.root_node()];
    while let Some(node) = stack.pop() {
        let line = node.start_position().row + 1;
        if test_ranges.iter().any(|(s, e)| line >= *s && line <= *e) {
            continue;
        }
        if is_fn_boundary(node.kind()) {
            analyze_fn_taint(file, bytes, node, out);
            continue;
        }
        let mut cursor = node.walk();
        for c in node.children(&mut cursor) {
            stack.push(c);
        }
    }
}

fn is_fn_boundary(kind: &str) -> bool {
    matches!(
        kind,
        "function_item"
            | "function_declaration"
            | "method_definition"
            | "method_declaration"
            | "function_definition"
            | "arrow_function"
            | "function_expression"
    )
}

fn analyze_fn_taint(file: &SourceFile, bytes: &[u8], fn_node: Node<'_>, out: &mut Vec<Finding>) {
    let fn_txt = fn_node.utf8_text(bytes).unwrap_or("");
    let has_proto_guard = fn_txt.contains("__proto__")
        || fn_txt.contains("\"constructor\"")
        || fn_txt.contains("'constructor'")
        || fn_txt.contains("\"prototype\"");
    let mut tainted = seed_param_taint(fn_node, bytes);
    let mut sanitized_fn = SANITIZERS.iter().any(|s| fn_txt.contains(s));
    let body = fn_node.child_by_field_name("body").unwrap_or(fn_node);
    let mut ctx = FnTaintCtx {
        file,
        bytes,
        tainted: &mut tainted,
        sanitized_fn: &mut sanitized_fn,
        has_proto_guard,
        out,
    };
    walk_fn_body(body, &mut ctx);
}

struct FnTaintCtx<'a> {
    file: &'a SourceFile,
    bytes: &'a [u8],
    tainted: &'a mut HashSet<String>,
    sanitized_fn: &'a mut bool,
    has_proto_guard: bool,
    out: &'a mut Vec<Finding>,
}

fn seed_param_taint(fn_node: Node<'_>, bytes: &[u8]) -> HashSet<String> {
    let mut tainted = HashSet::new();
    let Some(plist) = fn_node.child_by_field_name("parameters") else {
        return tainted;
    };
    let mut stack = vec![plist];
    while let Some(n) = stack.pop() {
        if n.kind() == "identifier"
            && let Ok(name) = n.utf8_text(bytes)
            && is_tainted_param_name(name)
        {
            tainted.insert(name.to_string());
        }
        let mut cursor = n.walk();
        for c in n.children(&mut cursor) {
            stack.push(c);
        }
    }
    tainted
}

fn is_tainted_param_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    TAINT_PARAM_HINTS
        .iter()
        .any(|h| lower == *h || lower.contains(h))
}

fn walk_fn_body(node: Node<'_>, ctx: &mut FnTaintCtx<'_>) {
    let mut cursor = node.walk();
    for ch in node.children(&mut cursor) {
        if is_fn_boundary(ch.kind()) {
            analyze_fn_taint(ctx.file, ctx.bytes, ch, ctx.out);
            continue;
        }
        inspect_taint_node(ch, ctx);
        walk_fn_body(ch, ctx);
    }
}

fn inspect_taint_node(node: Node<'_>, ctx: &mut FnTaintCtx<'_>) {
    let kind = node.kind();
    let txt = node.utf8_text(ctx.bytes).unwrap_or("");
    let line = node.start_position().row + 1;
    propagate_binding(node, kind, txt, ctx);
    if matches!(kind, "call_expression" | "call") {
        check_tainted_call_sink(node, txt, line, ctx);
    }
    if matches!(
        ctx.file.language,
        Language::TypeScript | Language::JavaScript
    ) && kind == "assignment_expression"
        && !ctx.has_proto_guard
    {
        check_bracket_proto_pollution(node, line, ctx);
    }
}

fn propagate_binding(node: Node<'_>, kind: &str, txt: &str, ctx: &mut FnTaintCtx<'_>) {
    let (lhs, rhs) = match kind {
        "variable_declarator" => (
            node.child_by_field_name("name"),
            node.child_by_field_name("value"),
        ),
        "let_declaration" => (
            node.child_by_field_name("pattern"),
            node.child_by_field_name("value"),
        ),
        "assignment_expression" | "assignment" | "short_var_declaration" => (
            node.child_by_field_name("left"),
            node.child_by_field_name("right"),
        ),
        _ => return,
    };
    let (Some(lhs_n), Some(rhs_n)) = (lhs, rhs) else {
        return;
    };
    let rhs_txt = rhs_n.utf8_text(ctx.bytes).unwrap_or(txt);
    if SANITIZERS.iter().any(|s| rhs_txt.contains(s)) {
        *ctx.sanitized_fn = true;
        return;
    }
    if expr_is_tainted(rhs_n, rhs_txt, ctx.bytes, ctx.tainted)
        && let Some(ident) = first_ident(lhs_n, ctx.bytes)
    {
        ctx.tainted.insert(ident);
    }
}

fn first_ident(node: Node<'_>, bytes: &[u8]) -> Option<String> {
    if node.kind() == "identifier" {
        return node.utf8_text(bytes).ok().map(str::to_string);
    }
    let mut stack = vec![node];
    while let Some(n) = stack.pop() {
        if n.kind() == "identifier"
            && let Ok(s) = n.utf8_text(bytes)
        {
            return Some(s.to_string());
        }
        let mut c = n.walk();
        for ch in n.children(&mut c) {
            stack.push(ch);
        }
    }
    None
}

fn expr_is_tainted(node: Node<'_>, txt: &str, bytes: &[u8], tainted: &HashSet<String>) -> bool {
    if INLINE_SOURCES.iter().any(|src| txt.contains(src)) {
        return true;
    }
    let mut stack = vec![node];
    while let Some(n) = stack.pop() {
        if n.kind() == "identifier"
            && let Ok(id) = n.utf8_text(bytes)
            && tainted.contains(id)
        {
            return true;
        }
        let mut c = n.walk();
        for ch in n.children(&mut c) {
            stack.push(ch);
        }
    }
    false
}

fn check_tainted_call_sink(node: Node<'_>, txt: &str, line: usize, ctx: &mut FnTaintCtx<'_>) {
    let callee = node
        .child_by_field_name("function")
        .and_then(|n| n.utf8_text(ctx.bytes).ok())
        .unwrap_or("");
    let args = node.child_by_field_name("arguments").unwrap_or(node);
    let args_txt = args.utf8_text(ctx.bytes).unwrap_or(txt);
    if !expr_is_tainted(args, args_txt, ctx.bytes, ctx.tainted) {
        return;
    }
    if is_proto_merge_sink(callee) && !ctx.has_proto_guard {
        ctx.out.push(taint_finding(
            ("CK_SEC_PROTO_POLLUTION", Severity::Warning, 75.0),
            Span::lines(&ctx.file.path, line, line),
            "untrusted object passed into merge/Object.assign without prototype-key guard",
            "Reject `__proto__`, `constructor`, and `prototype` keys or use `Object.create(null)`.",
        ));
        return;
    }
    if *ctx.sanitized_fn || SANITIZERS.iter().any(|s| args_txt.contains(s)) {
        return;
    }
    if let Some((rule, impact, msg, hint)) = classify_tainted_sink(callee) {
        ctx.out.push(taint_finding(
            (rule, Severity::Warning, impact),
            Span::lines(&ctx.file.path, line, line),
            msg,
            hint,
        ));
    }
}

fn classify_tainted_sink(callee: &str) -> Option<(&'static str, f32, &'static str, &'static str)> {
    if is_path_sink(callee) {
        Some((
            "CK_SEC_PATH_TRAVERSAL",
            85.0,
            "unvalidated user input flows into filesystem path operation",
            "Canonicalize and verify the resolved path stays inside the allowed base directory.",
        ))
    } else if is_ssrf_sink(callee) {
        Some((
            "CK_SEC_SSRF",
            85.0,
            "unvalidated URL input flows into outbound HTTP request (SSRF risk)",
            "Validate URL scheme/host against an explicit allowlist and block private IP ranges.",
        ))
    } else if is_redirect_sink(callee) {
        Some((
            "CK_SEC_OPEN_REDIRECT",
            75.0,
            "unvalidated input flows into HTTP redirect destination",
            "Restrict redirect targets to relative paths or an allowlisted origin.",
        ))
    } else {
        None
    }
}

fn check_bracket_proto_pollution(node: Node<'_>, line: usize, ctx: &mut FnTaintCtx<'_>) {
    let Some(lhs) = node.child_by_field_name("left") else {
        return;
    };
    if lhs.kind() != "subscript_expression" {
        return;
    }
    let idx = lhs.child_by_field_name("index").unwrap_or(lhs);
    let rhs = node.child_by_field_name("right").unwrap_or(node);
    let idx_txt = idx.utf8_text(ctx.bytes).unwrap_or("");
    let rhs_txt = rhs.utf8_text(ctx.bytes).unwrap_or("");
    if expr_is_tainted(idx, idx_txt, ctx.bytes, ctx.tainted)
        || expr_is_tainted(rhs, rhs_txt, ctx.bytes, ctx.tainted)
    {
        ctx.out.push(taint_finding(
            ("CK_SEC_PROTO_POLLUTION", Severity::Warning, 75.0),
            Span::lines(&ctx.file.path, line, line),
            "dynamic bracket write with tainted key/value without prototype pollution guard",
            "Guard against `__proto__`, `constructor`, and `prototype` before dynamic property writes.",
        ));
    }
}

fn is_path_sink(callee: &str) -> bool {
    callee == "open"
        || [
            "fs.readFile",
            "fs.readFileSync",
            "fs.writeFile",
            "fs.writeFileSync",
            "fs.promises.readFile",
            "path.join",
            "path.resolve",
            "os.ReadFile",
            "os.Open",
            "std::fs::read",
            "std::fs::read_to_string",
            "File::open",
        ]
        .iter()
        .any(|s| callee == *s || callee.ends_with(&format!(".{s}")))
}

fn is_ssrf_sink(callee: &str) -> bool {
    matches!(
        callee,
        "fetch"
            | "axios"
            | "axios.get"
            | "axios.post"
            | "axios.request"
            | "requests.get"
            | "requests.post"
            | "httpx.get"
            | "urllib.request.urlopen"
            | "http.Get"
            | "reqwest::get"
            | "ureq::get"
    )
}

fn is_redirect_sink(callee: &str) -> bool {
    matches!(
        callee,
        "res.redirect" | "redirect" | "http.Redirect" | "RedirectResponse"
    )
}

fn is_proto_merge_sink(callee: &str) -> bool {
    matches!(callee, "Object.assign" | "merge" | "deepMerge")
}

fn taint_finding(
    (rule, sev, impact): (&str, Severity, f32),
    span: Span,
    msg: &str,
    hint: &str,
) -> Finding {
    Finding::new(rule, Blade::Sec, sev, span)
        .with_advice(msg, hint)
        .with_impact(impact)
}
