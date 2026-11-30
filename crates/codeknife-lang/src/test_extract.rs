//! AST test-theater extraction and guard-parameter scanning helpers.

use codeknife_core::model::Language;
use tree_sitter::Node;

use crate::types::ExtractedTest;

/// Request payload for `analyze_test_body`.
pub struct TestBodyRequest<'a> {
    pub node: Node<'a>,
    pub src: &'a [u8],
    pub item_idx: usize,
    pub name: String,
    pub lang: Language,
}

#[derive(Default)]
struct TestCounters {
    total_assertions: usize,
    weak_assertions: usize,
    mock_setups: usize,
    mock_assertions: usize,
    control_flow_branches: usize,
    impl_coupled_assertions: usize,
    flake_smells: Vec<(usize, String)>,
}

/// Analyzes a test function/block AST node for assertion strength, mock theater, and flakes.
#[must_use]
pub fn analyze_test_body(req: TestBodyRequest<'_>) -> ExtractedTest {
    let start_line = req.node.start_position().row + 1;
    let end_line = req.node.end_position().row + 1;
    let mut counters = TestCounters::default();
    let mut stack = vec![req.node];

    while let Some(cur) = stack.pop() {
        inspect_test_node(cur, req.src, req.lang, &mut counters);
        let mut cursor = cur.walk();
        for child in cur.children(&mut cursor) {
            stack.push(child);
        }
    }

    ExtractedTest {
        item_idx: req.item_idx,
        name: req.name,
        start_line,
        end_line,
        total_assertions: counters.total_assertions,
        weak_assertions: counters.weak_assertions,
        mock_setups: counters.mock_setups,
        mock_assertions: counters.mock_assertions,
        control_flow_branches: counters.control_flow_branches,
        impl_coupled_assertions: counters.impl_coupled_assertions,
        flake_smells: counters.flake_smells,
    }
}

fn inspect_test_node(cur: Node<'_>, src: &[u8], lang: Language, c: &mut TestCounters) {
    let kind = cur.kind();
    let line = cur.start_position().row + 1;
    if is_branch_kind(kind) && !is_go_guard_assertion(kind, cur, src, lang) {
        c.control_flow_branches += 1;
    }
    if is_implicit_assert_node(kind, cur, src, lang) {
        c.total_assertions += 1;
    }
    if is_call_like(kind)
        && let Ok(txt) = cur.utf8_text(src)
    {
        let first_line = txt.lines().next().unwrap_or(txt);
        classify_test_expr(first_line, line, lang, c);
    }
}

fn is_go_guard_assertion(kind: &str, cur: Node<'_>, src: &[u8], lang: Language) -> bool {
    if lang != Language::Go || kind != "if_statement" {
        return false;
    }
    if cur.child_by_field_name("alternative").is_some() {
        return false;
    }
    cur.utf8_text(src).is_ok_and(|txt| {
        [
            "t.Error", "t.Fatal", "t.Fail", "b.Error", "b.Fatal", "assert.", "require.",
        ]
        .iter()
        .any(|p| txt.contains(p))
    })
}

fn is_branch_kind(kind: &str) -> bool {
    matches!(
        kind,
        "if_expression"
            | "if_statement"
            | "for_expression"
            | "for_statement"
            | "while_expression"
            | "while_statement"
            | "try_statement"
    )
}

fn is_call_like(kind: &str) -> bool {
    matches!(
        kind,
        "call_expression" | "call" | "macro_invocation" | "assert_statement"
    )
}

fn is_implicit_assert_node(kind: &str, cur: Node<'_>, src: &[u8], lang: Language) -> bool {
    if kind == "comment" && matches!(lang, Language::TypeScript | Language::JavaScript) {
        return cur
            .utf8_text(src)
            .is_ok_and(|t| t.contains("@ts-expect-error"));
    }
    if kind == "macro_definition" && lang == Language::Rust {
        return cur
            .utf8_text(src)
            .is_ok_and(|t| t.contains("assert") || t.contains("panic!"));
    }
    kind == "type_alias_declaration"
        && matches!(lang, Language::TypeScript | Language::JavaScript)
        && cur.utf8_text(src).is_ok_and(|t| {
            t.contains("Expect<") || t.contains("AssertTrue<") || t.contains("AssertEqual<")
        })
}

fn classify_test_expr(line_txt: &str, line: usize, lang: Language, c: &mut TestCounters) {
    let t = line_txt.trim();
    if is_lang_assertion(lang, t) {
        c.total_assertions += 1;
        record_assert_quality(t, c);
    }
    if is_mock_setup(t) {
        c.mock_setups += 1;
    }
    record_flake_smell(t, line, &mut c.flake_smells);
}

fn is_lang_assertion(lang: Language, t: &str) -> bool {
    match lang {
        Language::Rust => is_rust_assert(t),
        Language::TypeScript | Language::JavaScript => is_js_assert(t),
        Language::Python => is_py_assert(t),
        Language::Go => is_go_assert(t),
    }
}

fn is_rust_assert(t: &str) -> bool {
    t.starts_with("assert!")
        || t.starts_with("assert_")
        || t.starts_with("debug_assert")
        || t.starts_with("panic!(")
        || t.starts_with("unreachable!(")
        || t.starts_with("matches!(")
        || t.starts_with("check!(")
        || t.starts_with("assert_matches!")
        || [".assert()", ".assert_", ".success()", ".failure()"]
            .iter()
            .any(|p| t.contains(p))
}

fn is_js_assert(t: &str) -> bool {
    t.starts_with("assert(")
        || [
            "expect(",
            "expect.assertions",
            "t.is(",
            "t.deepEqual(",
            "t.throws(",
            "t.true(",
            "t.false(",
            "fail(",
            "expectTypeOf(",
            "expectType<",
            "assert.",
            "assertEquals(",
            "assertStrictEquals(",
            "assertThrows(",
            ".assertEqual",
            "assertType",
        ]
        .iter()
        .any(|p| t.contains(p))
}

fn is_py_assert(t: &str) -> bool {
    t.starts_with("assert ")
        || [
            "self.assert",
            "self.fail",
            "assertRaises",
            "assertWarns",
            "assertLogs",
            ".assert_",
            "pytest.raises",
            "pytest.warns",
            "pytest.deprecated_call",
            "pytest.fail",
            "warnings.catch_warnings",
            "with raises(",
        ]
        .iter()
        .any(|p| t.contains(p))
}

fn is_go_assert(t: &str) -> bool {
    ["t.Error", "t.Fatal", "t.Fail", "assert.", "require."]
        .iter()
        .any(|p| t.contains(p))
        || is_go_test_helper_call(t)
}

fn is_go_test_helper_call(line: &str) -> bool {
    let Some((lhs, args)) = line.split_once('(') else {
        return false;
    };
    let callee = lhs
        .trim()
        .rsplit('.')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    let names_check = ["assert", "check", "verify", "expect"]
        .iter()
        .any(|p| callee.starts_with(p));
    names_check && (args.starts_with("t,") || args.starts_with("t)") || args.contains(", t,"))
}

fn record_assert_quality(t: &str, c: &mut TestCounters) {
    if [
        ".is_ok()",
        ".is_some()",
        ".toBeDefined()",
        ".toBeTruthy()",
        "is not None",
        "NotNil(",
        "NoError(",
    ]
    .iter()
    .any(|p| t.contains(p))
    {
        c.weak_assertions += 1;
    }
    if t.contains("toHaveBeenCalled") || t.contains("assert_called") {
        c.mock_assertions += 1;
    }
    if [
        "toHaveBeenCalledTimes",
        "assert_called_once",
        "toThrow(\"",
        ".to_string(),",
    ]
    .iter()
    .any(|p| t.contains(p))
    {
        c.impl_coupled_assertions += 1;
    }
}

fn is_mock_setup(t: &str) -> bool {
    [
        "vi.mock(",
        "jest.mock(",
        "vi.spyOn(",
        "jest.spyOn(",
        "MagicMock(",
        "@patch(",
        "monkeypatch.",
        "mocker.patch",
        "gomock.",
    ]
    .iter()
    .any(|p| t.contains(p))
}

fn record_flake_smell(t: &str, line: usize, smells: &mut Vec<(usize, String)>) {
    let msg = if ["thread::sleep", "setTimeout(", "time.sleep(", "time.Sleep("]
        .iter()
        .any(|p| t.contains(p))
    {
        Some("wall-clock sleep inside unit test")
    } else if ["SystemTime::now", "Date.now(", "time.time(", "time.Now("]
        .iter()
        .any(|p| t.contains(p))
    {
        Some("uninjected wall-clock time dependency in test")
    } else if t.contains("Math.random(") || t.contains("rand::random") {
        Some("unseeded randomness in test")
    } else {
        None
    };
    if let Some(m) = msg
        && !smells.iter().any(|(l, s)| *l == line && s == m)
    {
        smells.push((line, m.to_string()));
    }
}

/// Scans function body for parameter guard statements (`if param.is_empty()` / `if (!param)` / `if param is None`).
#[must_use]
pub fn detect_guarded_params(body: Node<'_>, src: &[u8], param_names: &[String]) -> Vec<String> {
    if param_names.is_empty() {
        return Vec::new();
    }
    let mut guarded = Vec::new();
    let mut cursor = body.walk();
    for child in body.named_children(&mut cursor) {
        collect_guards_from_child(child, src, param_names, &mut guarded);
    }
    guarded
}

fn collect_guards_from_child(
    child: Node<'_>,
    src: &[u8],
    param_names: &[String],
    guarded: &mut Vec<String>,
) {
    if !matches!(child.kind(), "if_expression" | "if_statement") {
        return;
    }
    let Ok(txt) = child.utf8_text(src) else {
        return;
    };
    if !txt.contains("return") && !txt.contains("throw ") && !txt.contains("raise ") {
        return;
    }
    let header = txt.lines().next().unwrap_or("");
    for p in param_names {
        if is_param_guard_header(header, p) && !guarded.contains(p) {
            guarded.push(p.clone());
        }
    }
}

fn is_param_guard_header(header: &str, param: &str) -> bool {
    if !contains_ident(header, param) {
        return false;
    }
    [
        "None",
        "null",
        "undefined",
        "nil",
        "empty",
        "== 0",
        "<= 0",
        "!<",
    ]
    .iter()
    .any(|tok| header.contains(tok))
        || header.contains(&format!("!{param}"))
}

/// Checks whole-word identifier presence without regex allocation.
#[must_use]
pub fn contains_ident(haystack: &str, ident: &str) -> bool {
    if ident.is_empty() {
        return false;
    }
    for (idx, _) in haystack.match_indices(ident) {
        let before_ok = idx == 0
            || !haystack[..idx]
                .chars()
                .next_back()
                .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
        let after_idx = idx + ident.len();
        let after_ok = after_idx >= haystack.len()
            || !haystack[after_idx..]
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
        if before_ok && after_ok {
            return true;
        }
    }
    false
}
