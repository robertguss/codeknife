//! Language-specific reliability checks: N+1 loop I/O, locks across await, floating promises, Go defer/error drops, Python raise chaining.

use codeknife_core::finding::{Blade, Finding, Severity, Span};
use codeknife_core::model::{CodeModel, Language, SourceFile};
use tree_sitter::{Node, Tree};

use crate::n_plus_one::is_database_loop_call;

const GO_FALLIBLE_SUFFIXES: &[&str] = &[
    "Write",
    "Close",
    "Flush",
    "Exec",
    "Commit",
    "Sync",
    "Remove",
    "Encode",
    "Marshal",
    "Unmarshal",
    "Copy",
];

#[derive(Clone, Copy, Default)]
struct ScopeState {
    in_loop: bool,
    in_async: bool,
}

pub(crate) fn scan_reliability(
    model: &CodeModel,
    file: &SourceFile,
    tree: &Tree,
    out: &mut Vec<Finding>,
) {
    let test_ranges: Vec<(usize, usize)> = model
        .items
        .iter()
        .filter(|i| i.file == file.id && i.is_test)
        .map(|i| (i.start_line, i.end_line))
        .collect();
    let mut scanner = RelScanner {
        file,
        bytes: file.source.as_bytes(),
        test_ranges,
        out,
    };
    scanner.walk(tree.root_node(), ScopeState::default());
}

struct RelScanner<'a> {
    file: &'a SourceFile,
    bytes: &'a [u8],
    test_ranges: Vec<(usize, usize)>,
    out: &'a mut Vec<Finding>,
}

impl RelScanner<'_> {
    fn walk(&mut self, node: Node<'_>, scope: ScopeState) {
        let line = node.start_position().row + 1;
        if self
            .test_ranges
            .iter()
            .any(|(s, e)| line >= *s && line <= *e)
        {
            return;
        }
        let kind = node.kind();
        let next = ScopeState {
            in_loop: scope.in_loop || is_rel_loop(kind),
            in_async: update_async_scope(self.file.language, node, self.bytes, scope.in_async),
        };
        self.inspect_rel_node(node, next);
        if self.file.language == Language::Rust && next.in_async && kind == "block" {
            self.scan_rust_block_locks(node);
        }
        let mut cursor = node.walk();
        for ch in node.children(&mut cursor) {
            self.walk(ch, next);
        }
    }

    fn inspect_rel_node(&mut self, node: Node<'_>, scope: ScopeState) {
        let kind = node.kind();
        let line = node.start_position().row + 1;
        if scope.in_loop && matches!(kind, "call_expression" | "call") {
            self.check_n_plus_one(node, line);
        }
        match self.file.language {
            Language::TypeScript | Language::JavaScript if scope.in_async => {
                if kind == "expression_statement" {
                    self.check_floating_promise(node, line);
                }
            }
            Language::Go => self.check_go_node(node, line, scope.in_loop),
            Language::Python if kind == "except_clause" => self.check_python_except(node),
            _ => {}
        }
    }

    fn check_n_plus_one(&mut self, node: Node<'_>, line: usize) {
        let Some(callee) = call_callee(node, self.bytes) else {
            return;
        };
        let call_txt = node.utf8_text(self.bytes).unwrap_or("");
        let is_db = is_database_loop_call(callee, call_txt);
        let is_http = matches!(
            callee,
            "fetch"
                | "axios.get"
                | "axios.post"
                | "axios.put"
                | "axios.delete"
                | "axios.request"
                | "reqwest::get"
                | "requests.get"
                | "requests.post"
                | "http.Get"
                | "http.Do"
        );
        if is_db || is_http {
            self.out.push(rel_finding(
                ("CK_SLOP_N_PLUS_ONE", Severity::Warning, 65.0),
                Span::lines(&self.file.path, line, line),
                format!("potential N+1 I/O `{callee}` executed inside loop"),
                "Batch the query or prefetch records once before entering the loop.",
            ));
        }
    }

    fn check_floating_promise(&mut self, node: Node<'_>, line: usize) {
        let Some(call) = node
            .named_child(0)
            .filter(|c| c.kind() == "call_expression")
        else {
            return;
        };
        let Some(callee) = call_callee(call, self.bytes) else {
            return;
        };
        let is_async_io = callee == "fetch"
            || callee.starts_with("axios.")
            || callee.starts_with("prisma.")
            || callee.starts_with("fs.promises.");
        let txt = call.utf8_text(self.bytes).unwrap_or("");
        if is_async_io && !txt.contains(".then(") && !txt.contains(".catch(") {
            self.out.push(rel_finding(
                ("CK_SLOP_FLOATING_PROMISE", Severity::Warning, 60.0),
                Span::lines(&self.file.path, line, line),
                format!("unawaited promise `{callee}(...)` inside async function"),
                "`await` the returned promise, return it, or attach `.catch(...)`.",
            ));
        }
    }

    fn check_go_node(&mut self, node: Node<'_>, line: usize, in_loop: bool) {
        let kind = node.kind();
        if in_loop && kind == "defer_statement" {
            self.out.push(rel_finding(
                ("CK_SLOP_GO_DEFER_IN_LOOP", Severity::Warning, 70.0),
                Span::lines(&self.file.path, line, line),
                "`defer` executed inside Go `for` loop leaks resources until function returns",
                "Extract the loop body into a helper function or close resources before the next iteration.",
            ));
            return;
        }
        if kind == "assignment_statement" && has_ignored_fallible_go_call(node, self.bytes) {
            self.out.push(rel_finding(
                ("CK_SLOP_IGNORED_ERROR", Severity::Warning, 65.0),
                Span::lines(&self.file.path, line, line),
                "Go error return explicitly discarded with `_ = ...` on fallible call",
                "Handle or explicitly propagate the returned error value.",
            ));
        }
    }

    fn check_python_except(&mut self, except_node: Node<'_>) {
        let mut stack = vec![except_node];
        while let Some(cur) = stack.pop() {
            if matches!(cur.kind(), "function_definition" | "class_definition") {
                continue;
            }
            if cur.kind() == "raise_statement" {
                if let Some(ln) = unchained_raise_line(cur, self.bytes) {
                    self.out.push(rel_finding(
                        ("CK_SLOP_ERROR_CONTEXT_LOSS", Severity::Info, 40.0),
                        Span::lines(&self.file.path, ln, ln),
                        "`raise` inside `except` block omits `from err` / `from None` chaining",
                        "Use `raise NewError(...) from err` to preserve the original traceback context.",
                    ));
                }
                continue;
            }
            let mut cursor = cur.walk();
            for ch in cur.children(&mut cursor) {
                stack.push(ch);
            }
        }
    }

    fn scan_rust_block_locks(&mut self, block: Node<'_>) {
        let mut active_guards: Vec<(String, usize)> = Vec::new();
        let mut cursor = block.walk();
        for stmt in block.named_children(&mut cursor) {
            if let Some(guard) = extract_sync_lock_binding(stmt, self.bytes) {
                active_guards.push((guard, stmt.start_position().row + 1));
                continue;
            }
            let txt = stmt.utf8_text(self.bytes).unwrap_or("");
            active_guards.retain(|(g, _)| !txt.contains(&format!("drop({g})")));
            if !active_guards.is_empty() && has_direct_await(stmt) {
                let await_ln = stmt.start_position().row + 1;
                for (guard, bind_ln) in active_guards.drain(..) {
                    self.out.push(rel_finding(
                        ("CK_SLOP_LOCK_ACROSS_AWAIT", Severity::Warning, 75.0),
                        Span::lines(&self.file.path, bind_ln, await_ln),
                        format!("synchronous lock guard `{guard}` held across `.await` point"),
                        "Drop the lock guard before `.await`, narrow its scope, or use an async-aware lock.",
                    ));
                }
            }
        }
    }
}

fn has_ignored_fallible_go_call(node: Node<'_>, bytes: &[u8]) -> bool {
    let lhs = node
        .child_by_field_name("left")
        .and_then(|n| n.utf8_text(bytes).ok())
        .unwrap_or("")
        .trim();
    if lhs != "_" && !lhs.ends_with(", _") {
        return false;
    }
    let rhs = node
        .child_by_field_name("right")
        .and_then(|n| n.utf8_text(bytes).ok())
        .unwrap_or("");
    GO_FALLIBLE_SUFFIXES
        .iter()
        .any(|suf| rhs.contains(&format!(".{suf}(")) || rhs.starts_with(&format!("{suf}(")))
}

fn unchained_raise_line(cur: Node<'_>, bytes: &[u8]) -> Option<usize> {
    let txt = cur.utf8_text(bytes).unwrap_or("").trim();
    if txt == "raise" || cur.named_child_count() == 0 || txt.contains(" from ") {
        return None;
    }
    Some(cur.start_position().row + 1)
}

fn update_async_scope(lang: Language, node: Node<'_>, bytes: &[u8], cur: bool) -> bool {
    let kind = node.kind();
    if lang == Language::Rust {
        return match kind {
            "function_item" => is_async_fn_header(node, bytes, false),
            "async_block" => true,
            "closure_expression" => false,
            _ => cur,
        };
    }
    if matches!(lang, Language::TypeScript | Language::JavaScript)
        && matches!(
            kind,
            "function_declaration" | "method_definition" | "arrow_function" | "function_expression"
        )
    {
        return is_async_fn_header(node, bytes, true);
    }
    cur
}

fn is_async_fn_header(node: Node<'_>, bytes: &[u8], require_prefix: bool) -> bool {
    let start = node.start_byte().min(bytes.len());
    let head_end = (start + 64).min(bytes.len());
    let slice = String::from_utf8_lossy(&bytes[start..head_end]);
    if require_prefix {
        slice.trim_start().starts_with("async ")
    } else {
        let header = slice.split(['(', '{']).next().unwrap_or("");
        header.contains("async ")
    }
}

fn extract_sync_lock_binding(stmt: Node<'_>, bytes: &[u8]) -> Option<String> {
    if stmt.kind() != "let_declaration" {
        return None;
    }
    let val_txt = stmt
        .child_by_field_name("value")?
        .utf8_text(bytes)
        .ok()?
        .trim();
    if val_txt.ends_with(".await") {
        return None;
    }
    let acquires_lock =
        val_txt.contains(".lock()") || val_txt.contains(".read()") || val_txt.contains(".write()");
    if !acquires_lock {
        return None;
    }
    stmt.child_by_field_name("pattern")?
        .utf8_text(bytes)
        .ok()
        .map(|s| s.trim_start_matches("mut ").trim().to_string())
        .filter(|s| !s.is_empty())
}

fn has_direct_await(node: Node<'_>) -> bool {
    let mut stack = vec![node];
    while let Some(cur) = stack.pop() {
        if cur.kind() == "await_expression" {
            return true;
        }
        if matches!(cur.kind(), "closure_expression" | "async_block") {
            continue;
        }
        let mut cursor = cur.walk();
        for ch in cur.children(&mut cursor) {
            stack.push(ch);
        }
    }
    false
}

fn is_rel_loop(kind: &str) -> bool {
    matches!(
        kind,
        "for_expression"
            | "for_statement"
            | "for_in_statement"
            | "while_expression"
            | "while_statement"
            | "loop_expression"
            | "do_statement"
    )
}

fn call_callee<'a>(node: Node<'_>, bytes: &'a [u8]) -> Option<&'a str> {
    node.child_by_field_name("function")?.utf8_text(bytes).ok()
}

fn rel_finding(
    (rule, sev, impact): (&str, Severity, f32),
    span: Span,
    msg: impl Into<String>,
    hint: &str,
) -> Finding {
    Finding::new(rule, Blade::Slop, sev, span)
        .with_advice(msg.into(), hint)
        .with_impact(impact)
}
