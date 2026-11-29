//! Shared AST helpers for test-theater analysis, guard-param scanning, package discovery, and mutation sites.

use std::path::Path;

use codeknife_core::model::{ItemKind, Language, SourceFile};
use ignore::WalkBuilder;
use tree_sitter::{Node, Tree};

use crate::adapter::{ExtractedTest, MutationOp, MutationSite};

/// Walks `root` looking for manifest files matching `filename` (skipping vendor/build dirs).
pub fn find_manifest_dirs(root: &Path, filename: &str) -> Vec<std::path::PathBuf> {
    let mut dirs = Vec::new();
    let walker = WalkBuilder::new(root)
        .hidden(true)
        .git_ignore(true)
        .filter_entry(|entry| {
            let name = entry.file_name().to_string_lossy();
            !matches!(
                name.as_ref(),
                "target"
                    | "node_modules"
                    | ".git"
                    | "vendor"
                    | "dist"
                    | "build"
                    | ".venv"
                    | "__pycache__"
            )
        })
        .build();
    for entry in walker.flatten() {
        if entry.file_type().is_some_and(|ft| ft.is_file())
            && entry.file_name() == filename
            && let Some(parent) = entry.path().parent()
        {
            dirs.push(parent.to_path_buf());
        }
    }
    dirs.sort();
    dirs
}

struct TestCounters {
    total_assertions: usize,
    weak_assertions: usize,
    mock_setups: usize,
    mock_assertions: usize,
    control_flow_branches: usize,
    impl_coupled_assertions: usize,
    flake_smells: Vec<(usize, String)>,
}

/// Analyzes a test function/block AST node for assertion strength, mock theater, branching, and flake smells.
#[must_use]
pub fn analyze_test_body(
    node: Node<'_>,
    src: &[u8],
    item_idx: usize,
    name: String,
    lang: Language,
) -> ExtractedTest {
    let start_line = node.start_position().row + 1;
    let end_line = node.end_position().row + 1;

    let mut counters = TestCounters {
        total_assertions: 0,
        weak_assertions: 0,
        mock_setups: 0,
        mock_assertions: 0,
        control_flow_branches: 0,
        impl_coupled_assertions: 0,
        flake_smells: Vec::new(),
    };

    let mut stack = vec![node];
    while let Some(cur) = stack.pop() {
        let kind = cur.kind();
        let line = cur.start_position().row + 1;

        if matches!(
            kind,
            "if_expression"
                | "if_statement"
                | "for_expression"
                | "for_statement"
                | "while_expression"
                | "while_statement"
                | "try_statement"
        ) {
            counters.control_flow_branches += 1;
        }

        if is_statement_or_call(kind)
            && let Ok(txt) = cur.utf8_text(src)
        {
            let first_line = txt.lines().next().unwrap_or(txt);
            classify_test_expr(first_line, line, lang, &mut counters);
        }

        let mut cursor = cur.walk();
        for child in cur.children(&mut cursor) {
            stack.push(child);
        }
    }

    ExtractedTest {
        item_idx,
        name,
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

fn is_statement_or_call(kind: &str) -> bool {
    matches!(
        kind,
        "call_expression"
            | "call"
            | "macro_invocation"
            | "assert_statement"
            | "expression_statement"
    )
}

fn classify_test_expr(line_txt: &str, line: usize, lang: Language, c: &mut TestCounters) {
    let t = line_txt.trim();

    let is_assert = match lang {
        Language::Rust => {
            t.starts_with("assert!") || t.starts_with("assert_eq!") || t.starts_with("assert_ne!")
        }
        Language::TypeScript | Language::JavaScript => {
            t.contains("expect(") || t.contains("assert.") || t.starts_with("assert(")
        }
        Language::Python => {
            t.starts_with("assert ") || t.contains("self.assert") || t.contains("pytest.raises")
        }
        Language::Go => {
            t.contains("t.Error")
                || t.contains("t.Fatal")
                || t.contains("assert.")
                || t.contains("require.")
        }
    };

    if is_assert {
        c.total_assertions += 1;
        if t.contains(".is_ok()")
            || t.contains(".is_some()")
            || t.contains(".toBeDefined()")
            || t.contains(".toBeTruthy()")
            || t.contains("is not None")
            || t.contains("NotNil(")
            || t.contains("NoError(")
        {
            c.weak_assertions += 1;
        }
        if t.contains("toHaveBeenCalled") || t.contains("assert_called") {
            c.mock_assertions += 1;
        }
        if t.contains("toHaveBeenCalledTimes")
            || t.contains("assert_called_once")
            || t.contains("toThrow(\"")
            || t.contains(".to_string(),")
        {
            c.impl_coupled_assertions += 1;
        }
    }

    if t.contains("vi.mock(")
        || t.contains("jest.mock(")
        || t.contains("vi.spyOn(")
        || t.contains("jest.spyOn(")
        || t.contains("MagicMock(")
        || t.contains("@patch(")
        || t.contains("monkeypatch.")
        || t.contains("mocker.patch")
        || t.contains("gomock.")
    {
        c.mock_setups += 1;
    }

    if t.contains("thread::sleep")
        || t.contains("setTimeout(")
        || t.contains("time.sleep(")
        || t.contains("time.Sleep(")
    {
        c.flake_smells
            .push((line, "wall-clock sleep inside unit test".into()));
    } else if t.contains("SystemTime::now")
        || t.contains("Date.now(")
        || t.contains("time.time(")
        || t.contains("time.Now(")
    {
        c.flake_smells
            .push((line, "uninjected wall-clock time dependency in test".into()));
    } else if t.contains("Math.random(") || t.contains("rand::random") {
        c.flake_smells
            .push((line, "unseeded randomness in test".into()));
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
        let kind = child.kind();
        if matches!(kind, "if_expression" | "if_statement")
            && let Ok(txt) = child.utf8_text(src)
        {
            let header = txt.lines().next().unwrap_or("");
            let is_early_exit =
                txt.contains("return") || txt.contains("throw ") || txt.contains("raise ");
            if is_early_exit {
                for p in param_names {
                    if contains_ident(header, p)
                        && (header.contains("None")
                            || header.contains("null")
                            || header.contains("undefined")
                            || header.contains("nil")
                            || header.contains("empty")
                            || header.contains("== 0")
                            || header.contains("<= 0")
                            || header.contains("!<")
                            || header.contains(&format!("!{p}")))
                        && !guarded.contains(p)
                    {
                        guarded.push(p.clone());
                    }
                }
            }
        }
    }
    guarded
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

/// Collects AST-level high-signal mutation sites within non-test functions/methods of `file`.
#[must_use]
pub fn collect_ast_mutations(
    file: &SourceFile,
    tree: &Tree,
    items: &[codeknife_core::model::Item],
) -> Vec<MutationSite> {
    let bytes = file.source.as_bytes();
    let mut sites = Vec::new();
    let fn_spans: Vec<(usize, usize, &str)> = items
        .iter()
        .filter(|i| {
            i.file == file.id
                && !i.is_test
                && matches!(i.kind, ItemKind::Function | ItemKind::Method)
        })
        .map(|i| (i.start_line, i.end_line, i.qual_name.as_str()))
        .collect();

    let mut stack = vec![tree.root_node()];
    while let Some(node) = stack.pop() {
        let line = node.start_position().row + 1;
        let enclosing = fn_spans
            .iter()
            .find(|(s, e, _)| line >= *s && line <= *e)
            .map(|(_, _, q)| *q);

        if let Some(fn_sym) = enclosing {
            let kind = node.kind();

            // 1. Binary comparison / boolean flips
            if matches!(
                kind,
                "binary_expression" | "boolean_operator" | "comparison_operator"
            ) && let Some(op_node) = find_operator_child(node)
                && let Ok(op_txt) = op_node.utf8_text(bytes)
            {
                let (mut_op, repl) = match op_txt {
                    "<" => (Some(MutationOp::BoundaryFlip), Some("<=")),
                    "<=" => (Some(MutationOp::BoundaryFlip), Some("<")),
                    ">" => (Some(MutationOp::BoundaryFlip), Some(">=")),
                    ">=" => (Some(MutationOp::BoundaryFlip), Some(">")),
                    "==" => (Some(MutationOp::BoolFlip), Some("!=")),
                    "!=" => (Some(MutationOp::BoolFlip), Some("==")),
                    "===" => (Some(MutationOp::BoolFlip), Some("!==")),
                    "!==" => (Some(MutationOp::BoolFlip), Some("===")),
                    "&&" => (Some(MutationOp::BoolFlip), Some("||")),
                    "||" => (Some(MutationOp::BoolFlip), Some("&&")),
                    "and" => (Some(MutationOp::BoolFlip), Some("or")),
                    "or" => (Some(MutationOp::BoolFlip), Some("and")),
                    _ => (None, None),
                };
                if let (Some(op), Some(replacement)) = (mut_op, repl) {
                    sites.push(MutationSite {
                        file: file.path.clone(),
                        fn_symbol: fn_sym.to_string(),
                        line,
                        start_byte: op_node.start_byte(),
                        end_byte: op_node.end_byte(),
                        original: op_txt.to_string(),
                        replacement: replacement.to_string(),
                        op,
                        description: format!("flip operator `{op_txt}` -> `{replacement}`"),
                    });
                }
            }

            // 2. Boolean literals
            if matches!(kind, "boolean_literal" | "true" | "false")
                && let Ok(lit) = node.utf8_text(bytes)
                && let Some(repl) = match lit {
                    "true" => Some("false"),
                    "false" => Some("true"),
                    "True" => Some("False"),
                    "False" => Some("True"),
                    _ => None,
                }
            {
                sites.push(MutationSite {
                    file: file.path.clone(),
                    fn_symbol: fn_sym.to_string(),
                    line,
                    start_byte: node.start_byte(),
                    end_byte: node.end_byte(),
                    original: lit.to_string(),
                    replacement: repl.to_string(),
                    op: MutationOp::BoolFlip,
                    description: format!("flip bool `{lit}` -> `{repl}`"),
                });
            }

            // 3. Return-default killer on non-trivial return expressions
            if matches!(kind, "return_expression" | "return_statement")
                && let Ok(raw) = node.utf8_text(bytes)
                && let Some(repl) = return_default_replacement(raw, file.language)
                && repl != raw
            {
                sites.push(MutationSite {
                    file: file.path.clone(),
                    fn_symbol: fn_sym.to_string(),
                    line,
                    start_byte: node.start_byte(),
                    end_byte: node.end_byte(),
                    original: raw.to_string(),
                    replacement: repl,
                    op: MutationOp::ReturnDefault,
                    description: "replace return value with default/empty value".into(),
                });
            }

            // 4. Early-return guard deletion
            if matches!(kind, "if_expression" | "if_statement")
                && let Ok(raw) = node.utf8_text(bytes)
                && raw.lines().count() <= 4
                && (raw.contains("return ") || raw.contains("return;"))
                && !raw.contains("else")
            {
                let comment_out = match file.language {
                    Language::Python => "pass".to_string(),
                    _ => "/* mutant: guard removed */ {}".to_string(),
                };
                sites.push(MutationSite {
                    file: file.path.clone(),
                    fn_symbol: fn_sym.to_string(),
                    line,
                    start_byte: node.start_byte(),
                    end_byte: node.end_byte(),
                    original: raw.to_string(),
                    replacement: comment_out,
                    op: MutationOp::DeleteGuard,
                    description: "delete early-return guard clause".into(),
                });
            }
        }

        let mut cursor = node.walk();
        for child in node.children(&mut cursor) {
            stack.push(child);
        }
    }

    sites
}

fn find_operator_child(node: Node<'_>) -> Option<Node<'_>> {
    let mut cursor = node.walk();
    node.children(&mut cursor).find(|&child| !child.is_named())
}

fn return_default_replacement(raw: &str, lang: Language) -> Option<String> {
    let t = raw.trim();
    if t == "return" || t == "return;" || t == "return ()" || t == "return () ;" {
        return None;
    }
    if t.contains("Default::default()")
        || t == "return None"
        || t == "return None;"
        || t == "return false"
        || t == "return false;"
        || t == "return 0"
        || t == "return 0;"
    {
        return None;
    }
    match lang {
        Language::Rust => {
            if t.starts_with("return Ok(") {
                Some("return Ok(Default::default());".into())
            } else if t.starts_with("return Some(") {
                Some("return None;".into())
            } else if t.contains("true")
                || t.contains("false")
                || t.contains("==")
                || t.contains(">")
                || t.contains("<")
            {
                Some("return false;".into())
            } else if t.ends_with(';') {
                Some("return Default::default();".into())
            } else {
                Some("Default::default()".into())
            }
        }
        Language::TypeScript | Language::JavaScript => {
            if t.contains("true") || t.contains("false") {
                Some("return false;".into())
            } else {
                Some("return null as any;".into())
            }
        }
        Language::Python => {
            if t.contains("True") || t.contains("False") {
                Some("return False".into())
            } else {
                Some("return None".into())
            }
        }
        Language::Go => None, // Go typed multi-returns require return arity; boundary/bool/guard operators remain exact & compile-safe.
    }
}
