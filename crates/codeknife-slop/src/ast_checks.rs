//! AST scans for swallowed exceptions, type safety escape hatches, async traps, and resource leaks.

use codeknife_core::finding::{Blade, Finding, Severity, Span};
use codeknife_core::model::{CodeModel, Language, SourceFile};
use tree_sitter::{Node, Tree};

use crate::hygiene::FileHygieneCtx;

pub(crate) struct FileAstScanner<'a> {
    file: &'a SourceFile,
    bytes: &'a [u8],
    test_ranges: Vec<(usize, usize)>,
    async_ranges: Vec<(usize, usize, &'a str)>,
    hygiene: FileHygieneCtx<'a>,
}

impl<'a> FileAstScanner<'a> {
    pub(crate) fn new(
        model: &'a CodeModel,
        file: &'a SourceFile,
        cfg: &'a codeknife_core::config::Config,
    ) -> Self {
        let test_ranges = model
            .items
            .iter()
            .filter(|i| i.file == file.id && i.is_test)
            .map(|i| (i.start_line, i.end_line))
            .collect();
        let async_ranges = model
            .items
            .iter()
            .filter(|i| i.file == file.id && i.is_async && !i.is_test)
            .map(|i| (i.start_line, i.end_line, i.qual_name.as_str()))
            .collect();
        Self {
            file,
            bytes: file.source.as_bytes(),
            test_ranges,
            async_ranges,
            hygiene: FileHygieneCtx { file, cfg },
        }
    }

    pub(crate) fn scan(&self, tree: &Tree, out: &mut Vec<Finding>) {
        let mut stack = vec![(tree.root_node(), false)];
        while let Some((node, in_loop)) = stack.pop() {
            let line = node.start_position().row + 1;
            if self
                .test_ranges
                .iter()
                .any(|(s, e)| line >= *s && line <= *e)
            {
                continue;
            }
            let next_loop = in_loop || is_loop_kind(node.kind());
            self.inspect_node(node, next_loop, out);
            let mut cursor = node.walk();
            for c in node.children(&mut cursor) {
                stack.push((c, next_loop));
            }
        }
    }

    fn inspect_node(&self, node: Node<'_>, in_loop: bool, out: &mut Vec<Finding>) {
        let txt = node.utf8_text(self.bytes).unwrap_or("");
        let line = node.start_position().row + 1;
        let end_line = node.end_position().row + 1;
        self.check_error_swallow(node, txt, (line, end_line), out);
        self.check_type_escapes(node, txt, (line, end_line), out);
        self.check_async_and_leaks(node.kind(), txt, (line, end_line, in_loop), out);
        self.hygiene.check_node(node, txt, line, out);
    }

    fn check_error_swallow(
        &self,
        node: Node<'_>,
        txt: &str,
        (line, end_line): (usize, usize),
        out: &mut Vec<Finding>,
    ) {
        let kind = node.kind();
        if matches!(kind, "catch_clause" | "except_clause") {
            let body = node.child_by_field_name("body").unwrap_or(node);
            let body_txt = body.utf8_text(self.bytes).unwrap_or("").trim();
            self.eval_catch_body(body_txt, txt, (line, end_line), out);
        } else if self.file.language == Language::Rust
            && kind == "match_arm"
            && txt.starts_with("Err(_)")
            && txt.ends_with("{}")
        {
            out.push(
                Finding::new(
                    "CK_SLOP_EMPTY_CATCH",
                    Blade::Slop,
                    Severity::Warning,
                    Span::lines(&self.file.path, line, end_line),
                )
                .with_advice(
                    "empty `Err(_) => {}` match arm silently swallows errors",
                    "Handle or propagate errors instead of discarding `Err(_)`.",
                )
                .with_impact(60.0),
            );
        }
    }

    fn eval_catch_body(
        &self,
        body_txt: &str,
        node_txt: &str,
        (line, end_line): (usize, usize),
        out: &mut Vec<Finding>,
    ) {
        let inner = body_txt.trim_matches(['{', '}', ':']).trim();
        let span = Span::lines(&self.file.path, line, end_line);
        if inner.is_empty() || inner == "pass" || inner == "..." {
            out.push(
                Finding::new("CK_SLOP_EMPTY_CATCH", Blade::Slop, Severity::Error, span)
                    .with_advice(
                        "empty catch/except block silently swallows errors",
                        "Propagate the error, log with context, or explicitly handle known recoverable variants.",
                    )
                    .with_impact(75.0),
            );
            return;
        }
        let first_line = node_txt.lines().next().unwrap_or(node_txt).trim();
        let is_broad = (first_line.contains("Exception") || first_line.starts_with("catch"))
            && !contains_rethrow(body_txt)
            && returns_fallback_literal(body_txt);
        if is_broad {
            out.push(
                Finding::new("CK_SLOP_BROAD_SWALLOW", Blade::Slop, Severity::Warning, span)
                    .with_advice(
                        "broad exception catch returns fallback default without propagating or handling error",
                        "Narrow the caught exception type and propagate unexpected failures loudly.",
                    )
                    .with_impact(60.0),
            );
        }
    }

    fn check_type_escapes(
        &self,
        node: Node<'_>,
        txt: &str,
        (line, end_line): (usize, usize),
        out: &mut Vec<Finding>,
    ) {
        match self.file.language {
            Language::TypeScript | Language::JavaScript => {
                self.check_ts_type_escapes(node.kind(), txt, (line, end_line), out);
            }
            Language::Rust => self.check_rust_escapes(node, (line, end_line), out),
            _ => {}
        }
    }

    fn check_ts_type_escapes(
        &self,
        kind: &str,
        txt: &str,
        (line, end_line): (usize, usize),
        out: &mut Vec<Finding>,
    ) {
        if kind == "as_expression" && (txt.ends_with("as any") || txt.contains("as unknown as")) {
            let head = txt.lines().next().unwrap_or("");
            out.push(
                Finding::new(
                    "CK_SLOP_TYPE_ESCAPE",
                    Blade::Slop,
                    Severity::Warning,
                    Span::lines(&self.file.path, line, end_line),
                )
                .with_advice(
                    format!("TypeScript type-safety escape (`{head}`)"),
                    "Parse/validate external data at the boundary instead of casting through `any` or `unknown`.",
                )
                .with_impact(55.0),
            );
        } else if kind == "non_null_expression" {
            out.push(
                Finding::new(
                    "CK_SLOP_TYPE_ESCAPE",
                    Blade::Slop,
                    Severity::Warning,
                    Span::lines(&self.file.path, line, line),
                )
                .with_advice(
                    "non-null assertion `!` bypasses TypeScript null checks",
                    "Narrow the type explicitly or fail with a clear domain error.",
                )
                .with_impact(45.0),
            );
        }
    }

    fn check_rust_escapes(
        &self,
        node: Node<'_>,
        (line, end_line): (usize, usize),
        out: &mut Vec<Finding>,
    ) {
        if node.kind() == "call_expression" {
            self.check_rust_unwrap(node, line, out);
        } else if node.kind() == "unsafe_block" && !self.has_safety_comment(line) {
            out.push(
                Finding::new(
                    "CK_SLOP_TYPE_ESCAPE",
                    Blade::Slop,
                    Severity::Error,
                    Span::lines(&self.file.path, line, end_line),
                )
                .with_advice(
                    "`unsafe` block missing `// SAFETY:` invariant justification",
                    "Document why invariants hold in a `// SAFETY: ...` comment above the `unsafe` block.",
                )
                .with_impact(75.0),
            );
        }
    }

    fn check_rust_unwrap(&self, node: Node<'_>, line: usize, out: &mut Vec<Finding>) {
        if let Some(func) = node.child_by_field_name("function")
            && let Ok(ftxt) = func.utf8_text(self.bytes)
            && (ftxt.ends_with(".unwrap") || ftxt.ends_with(".expect"))
        {
            let tail = ftxt.rsplit('.').next().unwrap_or("unwrap");
            out.push(
                Finding::new(
                    "CK_SLOP_TYPE_ESCAPE",
                    Blade::Slop,
                    Severity::Warning,
                    Span::lines(&self.file.path, line, line),
                )
                .with_advice(
                    format!("panic-prone `{tail}` in production code"),
                    "Propagate `Result`/`Option` cleanly with `?` or `.ok_or(...)` instead of panicking.",
                )
                .with_impact(55.0),
            );
        }
    }

    fn has_safety_comment(&self, line: usize) -> bool {
        self.file.comments.iter().any(|c| {
            (c.end_line == line || c.end_line + 1 == line)
                && c.text.to_ascii_uppercase().contains("SAFETY:")
        })
    }

    fn check_async_and_leaks(
        &self,
        kind: &str,
        txt: &str,
        (line, end_line, in_loop): (usize, usize, bool),
        out: &mut Vec<Finding>,
    ) {
        if !matches!(kind, "call_expression" | "call") {
            return;
        }
        self.check_unbounded_http(txt, (line, end_line), out);
        self.check_blocking_in_async(txt, line, out);
        if in_loop && (txt.starts_with("tokio::spawn(") || txt.starts_with("Promise.all(")) {
            out.push(
                Finding::new(
                    "CK_SLOP_UNBOUNDED_SPAWN",
                    Blade::Slop,
                    Severity::Warning,
                    Span::lines(&self.file.path, line, end_line),
                )
                .with_advice(
                    "unbounded concurrent task spawn inside loop",
                    "Bound concurrency with a semaphore, worker pool, or `JoinSet`.",
                )
                .with_impact(55.0),
            );
        }
        self.check_use_effect_leak(txt, (line, end_line), out);
    }

    fn check_unbounded_http(
        &self,
        txt: &str,
        (line, end_line): (usize, usize),
        out: &mut Vec<Finding>,
    ) {
        let missing_timeout = txt.starts_with("reqwest::get(")
            || txt.starts_with("reqwest::blocking::get(")
            || txt.starts_with("http.Get(")
            || txt.starts_with("http.Post(")
            || ((txt.starts_with("requests.get(") || txt.starts_with("requests.post("))
                && !txt.contains("timeout="))
            || (txt.starts_with("fetch(")
                && !txt.contains("signal")
                && !txt.contains("AbortSignal"));
        if missing_timeout {
            out.push(
                Finding::new(
                    "CK_SLOP_NO_TIMEOUT",
                    Blade::Slop,
                    Severity::Warning,
                    Span::lines(&self.file.path, line, end_line),
                )
                .with_advice(
                    "outbound HTTP request made without an explicit timeout",
                    "Use a client configured with explicit connect/request timeouts or `AbortSignal.timeout(...)`.",
                )
                .with_impact(60.0),
            );
        }
    }

    fn check_blocking_in_async(&self, txt: &str, line: usize, out: &mut Vec<Finding>) {
        let Some((_, _, fn_sym)) = self
            .async_ranges
            .iter()
            .find(|(s, e, _)| line >= *s && line <= *e)
        else {
            return;
        };
        let is_blocking = txt.starts_with("std::fs::")
            || txt.starts_with("std::thread::sleep(")
            || txt.starts_with("fs.readFileSync(")
            || txt.starts_with("fs.writeFileSync(")
            || txt.starts_with("time.sleep(");
        if is_blocking {
            out.push(
                Finding::new(
                    "CK_SLOP_BLOCKING_IN_ASYNC",
                    Blade::Slop,
                    Severity::Error,
                    Span::lines(&self.file.path, line, line).with_symbol((*fn_sym).to_string()),
                )
                .with_advice(
                    format!(
                        "blocking call inside async function `{fn_sym}` stalls the async executor"
                    ),
                    "Replace with async I/O / async sleep or offload via `spawn_blocking`.",
                )
                .with_impact(75.0),
            );
        }
    }

    fn check_use_effect_leak(
        &self,
        txt: &str,
        (line, end_line): (usize, usize),
        out: &mut Vec<Finding>,
    ) {
        if matches!(
            self.file.language,
            Language::TypeScript | Language::JavaScript
        ) && txt.starts_with("useEffect(")
            && (txt.contains("addEventListener(") || txt.contains("setInterval("))
            && !txt.contains("removeEventListener(")
            && !txt.contains("clearInterval(")
        {
            out.push(
                Finding::new(
                    "CK_SLOP_RESOURCE_LEAK",
                    Blade::Slop,
                    Severity::Warning,
                    Span::lines(&self.file.path, line, end_line),
                )
                .with_advice(
                    "`useEffect` registers listener/interval without cleanup return",
                    "Return a cleanup closure calling `removeEventListener` or `clearInterval`.",
                )
                .with_impact(60.0),
            );
        }
    }
}

fn is_loop_kind(kind: &str) -> bool {
    matches!(
        kind,
        "for_expression"
            | "for_statement"
            | "for_in_statement"
            | "while_expression"
            | "while_statement"
            | "loop_expression"
    )
}

fn contains_rethrow(body_txt: &str) -> bool {
    body_txt.contains("throw") || body_txt.contains("raise") || body_txt.contains("return Err")
}

fn returns_fallback_literal(body_txt: &str) -> bool {
    body_txt.contains("return null")
        || body_txt.contains("return None")
        || body_txt.contains("return []")
        || body_txt.contains("return {}")
        || body_txt.contains("return false")
}
