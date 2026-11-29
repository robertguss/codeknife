//! Blade 5: AI Behavioral Slop, Error Masking, Type Escapes, Async Footguns & Hygiene.

use std::collections::{BTreeSet, HashMap};

use anyhow::Result;
use codeknife_core::config::{Config, Strictness};
use codeknife_core::finding::{Blade, Finding, Severity, Span};
use codeknife_core::graph::Graph;
use codeknife_core::model::{BoundaryKind, CodeModel, Language, SourceFile};
use codeknife_lang::parse_source;
use tree_sitter::{Node, Tree};

/// Runs all behavioral slop, escape-hatch, boundary-scatter, async-leak, and hygiene checks.
pub fn analyze(
    model: &CodeModel,
    graph: &Graph,
    cfg: &Config,
    changed_files: Option<&BTreeSet<String>>,
) -> Result<Vec<Finding>> {
    let mut findings = Vec::new();

    for file in &model.files {
        if let Some(filter) = changed_files
            && !filter.contains(&file.path)
        {
            continue;
        }
        if file.is_test_file {
            continue;
        }
        if let Some(tree) = parse_source(file.language, &file.path, &file.source) {
            scan_file_ast(model, file, &tree, cfg, &mut findings);
        }
    }

    check_guard_scatter(model, graph, changed_files, &mut findings);
    check_unwired_env(model, changed_files, &mut findings);

    Ok(findings)
}

fn scan_file_ast(
    model: &CodeModel,
    file: &SourceFile,
    tree: &Tree,
    cfg: &Config,
    out: &mut Vec<Finding>,
) {
    let bytes = file.source.as_bytes();
    let test_ranges: Vec<(usize, usize)> = model
        .items
        .iter()
        .filter(|i| i.file == file.id && i.is_test)
        .map(|i| (i.start_line, i.end_line))
        .collect();
    let async_ranges: Vec<(usize, usize, &str)> = model
        .items
        .iter()
        .filter(|i| i.file == file.id && i.is_async && !i.is_test)
        .map(|i| (i.start_line, i.end_line, i.qual_name.as_str()))
        .collect();
    let prod_comments = &file.comments;

    let mut stack = vec![(tree.root_node(), false)];
    while let Some((node, in_loop)) = stack.pop() {
        let kind = node.kind();
        let line = node.start_position().row + 1;
        let end_line = node.end_position().row + 1;

        if test_ranges.iter().any(|(s, e)| line >= *s && line <= *e) {
            continue;
        }

        let next_in_loop = in_loop
            || matches!(
                kind,
                "for_expression"
                    | "for_statement"
                    | "for_in_statement"
                    | "while_expression"
                    | "while_statement"
                    | "loop_expression"
            );

        let txt = node.utf8_text(bytes).unwrap_or("");
        let first_line = txt.lines().next().unwrap_or(txt).trim();

        // 1. Empty / Broad Error Swallowing
        if matches!(kind, "catch_clause" | "except_clause") {
            let body = node.child_by_field_name("body").unwrap_or(node);
            let body_txt = body.utf8_text(bytes).unwrap_or("").trim();
            let inner = body_txt
                .trim_matches(|c| c == '{' || c == '}' || c == ':')
                .trim();
            if inner.is_empty() || inner == "pass" || inner == "..." {
                out.push(
                    Finding::new(
                        "CK_SLOP_EMPTY_CATCH",
                        Blade::Slop,
                        Severity::Error,
                        Span::lines(&file.path, line, end_line),
                        "empty catch/except block silently swallows errors",
                        "Propagate the error, log with context, or explicitly handle known recoverable variants.",
                    )
                    .with_impact(75.0),
                );
            } else if (first_line.contains("Exception") || first_line.starts_with("catch"))
                && !body_txt.contains("throw")
                && !body_txt.contains("raise")
                && !body_txt.contains("return Err")
                && (body_txt.contains("return null")
                    || body_txt.contains("return None")
                    || body_txt.contains("return []")
                    || body_txt.contains("return {}")
                    || body_txt.contains("return false"))
            {
                out.push(
                    Finding::new(
                        "CK_SLOP_BROAD_SWALLOW",
                        Blade::Slop,
                        Severity::Warning,
                        Span::lines(&file.path, line, end_line),
                        "broad exception catch returns fallback default without propagating or handling error",
                        "Narrow the caught exception type and propagate unexpected failures loudly.",
                    )
                    .with_impact(60.0),
                );
            }
        }

        // Rust `let _ = fallible_call();`
        if file.language == Language::Rust
            && kind == "let_declaration"
            && first_line.starts_with("let _ =")
            && (first_line.contains('(') || first_line.contains('.'))
            && !first_line.contains("std::mem::drop")
        {
            out.push(
                Finding::new(
                    "CK_SLOP_EMPTY_CATCH",
                    Blade::Slop,
                    Severity::Warning,
                    Span::lines(&file.path, line, line),
                    "discarding expression result with `let _ = ...` can hide real errors",
                    "Handle the `Result`, propagate with `?`, or drop explicitly if intentional.",
                )
                .with_impact(55.0),
            );
        }

        // 2. Type Safety Escape Hatches & Undocumented unsafe
        check_type_escapes(file, node, txt, line, end_line, prod_comments, out);

        // 3. Async & Resource-Leak Footguns
        let async_ctx = AsyncScanCtx {
            file,
            kind,
            txt,
            line,
            end_line,
            in_loop: next_in_loop,
            async_ranges: &async_ranges,
        };
        check_async_and_leaks(&async_ctx, out);

        // 4. Stubs, debug leftovers & placeholders
        check_hygiene(file, kind, txt, line, cfg, out);

        let mut cursor = node.walk();
        for c in node.children(&mut cursor) {
            stack.push((c, next_in_loop));
        }
    }
}

fn check_type_escapes(
    file: &SourceFile,
    node: Node<'_>,
    txt: &str,
    line: usize,
    end_line: usize,
    comments: &[codeknife_core::model::RawComment],
    out: &mut Vec<Finding>,
) {
    let kind = node.kind();
    match file.language {
        Language::TypeScript | Language::JavaScript => {
            if kind == "as_expression" && (txt.ends_with("as any") || txt.contains("as unknown as"))
            {
                out.push(
                    Finding::new(
                        "CK_SLOP_TYPE_ESCAPE",
                        Blade::Slop,
                        Severity::Warning,
                        Span::lines(&file.path, line, end_line),
                        format!("TypeScript type-safety escape (`{}`)", txt.lines().next().unwrap_or("")),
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
                        Span::lines(&file.path, line, line),
                        "non-null assertion `!` bypasses TypeScript null checks",
                        "Narrow the type explicitly or fail with a clear domain error.",
                    )
                    .with_impact(45.0),
                );
            }
        }
        Language::Rust => {
            if kind == "call_expression"
                && let Some(func) = node.child_by_field_name("function")
                && let Ok(ftxt) = func.utf8_text(file.source.as_bytes())
                && (ftxt.ends_with(".unwrap") || ftxt.ends_with(".expect"))
            {
                out.push(
                    Finding::new(
                        "CK_SLOP_TYPE_ESCAPE",
                        Blade::Slop,
                        Severity::Warning,
                        Span::lines(&file.path, line, line),
                        format!("panic-prone `{}` in production code", ftxt.rsplit('.').next().unwrap_or("unwrap")),
                        "Propagate `Result`/`Option` cleanly with `?` or `.ok_or(...)` instead of panicking.",
                    )
                    .with_impact(55.0),
                );
            }
            if kind == "unsafe_block" {
                let has_safety = comments.iter().any(|c| {
                    (c.end_line == line || c.end_line + 1 == line)
                        && c.text.to_ascii_uppercase().contains("SAFETY:")
                });
                if !has_safety {
                    out.push(
                        Finding::new(
                            "CK_SLOP_TYPE_ESCAPE",
                            Blade::Slop,
                            Severity::Error,
                            Span::lines(&file.path, line, end_line),
                            "`unsafe` block missing `// SAFETY:` invariant justification",
                            "Document why invariants hold in a `// SAFETY: ...` comment above the `unsafe` block.",
                        )
                        .with_impact(75.0),
                    );
                }
            }
        }
        _ => {}
    }
}

struct AsyncScanCtx<'a> {
    file: &'a SourceFile,
    kind: &'a str,
    txt: &'a str,
    line: usize,
    end_line: usize,
    in_loop: bool,
    async_ranges: &'a [(usize, usize, &'a str)],
}

fn check_async_and_leaks(ctx: &AsyncScanCtx<'_>, out: &mut Vec<Finding>) {
    let AsyncScanCtx {
        file,
        kind,
        txt,
        line,
        end_line,
        in_loop,
        async_ranges,
    } = *ctx;
    let is_call = matches!(kind, "call_expression" | "call");
    if !is_call {
        return;
    }

    // HTTP client without timeout
    let no_timeout_hit = (txt.starts_with("reqwest::get(")
        || txt.starts_with("reqwest::blocking::get("))
        || (txt.starts_with("http.Get(") || txt.starts_with("http.Post("))
        || ((txt.starts_with("requests.get(") || txt.starts_with("requests.post("))
            && !txt.contains("timeout="))
        || (txt.starts_with("fetch(") && !txt.contains("signal") && !txt.contains("AbortSignal"));

    if no_timeout_hit {
        out.push(
            Finding::new(
                "CK_SLOP_NO_TIMEOUT",
                Blade::Slop,
                Severity::Warning,
                Span::lines(&file.path, line, end_line),
                "outbound HTTP request made without an explicit timeout",
                "Use a client configured with explicit connect/request timeouts or `AbortSignal.timeout(...)`.",
            )
            .with_impact(60.0),
        );
    }

    // Blocking call inside async function
    if let Some((_, _, fn_sym)) = async_ranges
        .iter()
        .find(|(s, e, _)| line >= *s && line <= *e)
        && (txt.starts_with("std::fs::")
            || txt.starts_with("std::thread::sleep(")
            || txt.starts_with("fs.readFileSync(")
            || txt.starts_with("fs.writeFileSync(")
            || txt.starts_with("time.sleep("))
    {
        out.push(
            Finding::new(
                "CK_SLOP_BLOCKING_IN_ASYNC",
                Blade::Slop,
                Severity::Error,
                Span::lines(&file.path, line, line).with_symbol((*fn_sym).to_string()),
                format!("blocking call inside async function `{fn_sym}` stalls the async executor"),
                "Replace with async I/O / async sleep or offload via `spawn_blocking`.",
            )
            .with_impact(75.0),
        );
    }

    // Unbounded spawn inside loop
    if in_loop && (txt.starts_with("tokio::spawn(") || txt.starts_with("Promise.all(")) {
        out.push(
            Finding::new(
                "CK_SLOP_UNBOUNDED_SPAWN",
                Blade::Slop,
                Severity::Warning,
                Span::lines(&file.path, line, end_line),
                "unbounded concurrent task spawn inside loop",
                "Bound concurrency with a semaphore, worker pool, or `JoinSet`.",
            )
            .with_impact(55.0),
        );
    }

    // React useEffect listener/timer without cleanup
    if matches!(file.language, Language::TypeScript | Language::JavaScript)
        && txt.starts_with("useEffect(")
        && (txt.contains("addEventListener(") || txt.contains("setInterval("))
        && !txt.contains("removeEventListener(")
        && !txt.contains("clearInterval(")
    {
        out.push(
            Finding::new(
                "CK_SLOP_RESOURCE_LEAK",
                Blade::Slop,
                Severity::Warning,
                Span::lines(&file.path, line, end_line),
                "`useEffect` registers listener/interval without cleanup return",
                "Return a cleanup closure calling `removeEventListener` or `clearInterval`.",
            )
            .with_impact(60.0),
        );
    }
}

fn check_hygiene(
    file: &SourceFile,
    kind: &str,
    txt: &str,
    line: usize,
    cfg: &Config,
    out: &mut Vec<Finding>,
) {
    if kind == "macro_invocation" && (txt.starts_with("todo!") || txt.starts_with("unimplemented!"))
    {
        out.push(
            Finding::new(
                "CK_SLOP_STUB_HANDLER",
                Blade::Slop,
                Severity::Error,
                Span::lines(&file.path, line, line),
                "unfinished `todo!()` / `unimplemented!()` stub in production code",
                "Implement the branch or return an explicit typed error.",
            )
            .with_impact(75.0),
        );
    }
    if (kind == "macro_invocation" && txt.starts_with("dbg!"))
        || (matches!(kind, "call_expression" | "call")
            && (txt.starts_with("breakpoint(") || txt.starts_with("pdb.set_trace(")))
    {
        out.push(
            Finding::new(
                "CK_SLOP_DEBUG_LEFTOVER",
                Blade::Slop,
                Severity::Warning,
                Span::lines(&file.path, line, line),
                "leftover debug macro/breakpoint in production code",
                "Remove debugging calls before committing.",
            )
            .with_impact(45.0),
        );
    }
    if matches!(
        kind,
        "string_literal" | "string" | "interpreted_string_literal" | "raw_string_literal"
    ) {
        let lower = txt.to_ascii_lowercase();
        if lower.contains("your-api-key")
            || lower.contains("lorem ipsum")
            || lower.contains("changeme")
            || (cfg.strictness == Strictness::Strict && lower.contains("placeholder"))
        {
            out.push(
                Finding::new(
                    "CK_SLOP_PLACEHOLDER",
                    Blade::Slop,
                    Severity::Warning,
                    Span::lines(&file.path, line, line),
                    "placeholder string literal left in production code",
                    "Replace placeholder text with real configuration or fixture data.",
                )
                .with_impact(50.0),
            );
        }
    }
}

fn check_guard_scatter(
    model: &CodeModel,
    graph: &Graph,
    changed_files: Option<&BTreeSet<String>>,
    out: &mut Vec<Finding>,
) {
    for item in &model.items {
        if item.guarded_params.is_empty() || item.is_test {
            continue;
        }
        let file = model.file(item.file);
        if let Some(filter) = changed_files
            && !filter.contains(&file.path)
        {
            continue;
        }
        // Check if >= 2 levels of callers also guard parameters (redundant defensive validation)
        let Some(callers) = graph.inbound_calls.get(&item.id) else {
            continue;
        };
        let guarded_callers = callers
            .iter()
            .filter(|&&cid| !model.item(cid).guarded_params.is_empty())
            .count();
        if guarded_callers >= 2 {
            out.push(
                Finding::new(
                    "CK_SLOP_GUARD_SCATTER",
                    Blade::Slop,
                    Severity::Info,
                    Span::lines(&file.path, item.start_line, item.end_line)
                        .with_symbol(item.qual_name.clone()),
                    format!(
                        "`{}` re-validates parameter(s) [{}] already guarded by {guarded_callers} callers",
                        item.name,
                        item.guarded_params.join(", ")
                    ),
                    "Parse and validate once at the system boundary (`boundary-discipline`), then trust internal types.",
                )
                .with_impact(35.0),
            );
        }
    }
}

fn check_unwired_env(
    model: &CodeModel,
    changed_files: Option<&BTreeSet<String>>,
    out: &mut Vec<Finding>,
) {
    let example_path = model.root.join(".env.example");
    let Ok(raw) = std::fs::read_to_string(example_path) else {
        return;
    };
    let declared: BTreeSet<String> = raw
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .filter_map(|l| l.split_once('=').map(|(k, _)| k.trim().to_string()))
        .collect();

    let mut seen = HashMap::new();
    for tok in &model.contracts {
        if tok.kind != BoundaryKind::EnvVar {
            continue;
        }
        let file = model.file(tok.file);
        if file.is_test_file {
            continue;
        }
        if let Some(filter) = changed_files
            && !filter.contains(&file.path)
        {
            continue;
        }
        if !declared.contains(&tok.token) && seen.insert(tok.token.clone(), ()).is_none() {
            out.push(
                Finding::new(
                    "CK_SLOP_UNWIRED_ENV",
                    Blade::Slop,
                    Severity::Info,
                    Span::lines(&file.path, tok.line, tok.line).with_symbol(tok.token.clone()),
                    format!(
                        "env var `{}` read in code is missing from `.env.example`",
                        tok.token
                    ),
                    "Document the required/optional env variable in `.env.example`.",
                )
                .with_impact(25.0),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use codeknife_lang::build_code_model;
    use tempfile::TempDir;

    #[test]
    fn catches_slop_patterns_cleanly() {
        let dir = TempDir::new().unwrap();
        std::fs::create_dir_all(dir.path().join("src")).unwrap();
        std::fs::write(
            dir.path().join("Cargo.toml"),
            "[package]\nname=\"s\"\nversion=\"0.1.0\"\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("src/lib.rs"),
            r#"
pub async fn fetch_it(url: &str) -> String {
    std::thread::sleep(std::time::Duration::from_secs(1));
    let _ = std::fs::read_to_string(url);
    todo!()
}
pub fn bad_unsafe() {
    unsafe { let _x = 1; }
}
"#,
        )
        .unwrap();
        std::fs::write(
            dir.path().join("src/ui.ts"),
            "export function load(x: any) {\n  try { return (x as any).val!; } catch (e) {}\n}\n",
        )
        .unwrap();

        let cfg = Config::default();
        let model = build_code_model(dir.path(), &cfg).unwrap();
        let graph = Graph::build(&model);
        let findings = analyze(&model, &graph, &cfg, None).unwrap();

        assert!(
            findings
                .iter()
                .any(|f| f.rule == "CK_SLOP_BLOCKING_IN_ASYNC")
        );
        assert!(findings.iter().any(|f| f.rule == "CK_SLOP_EMPTY_CATCH"));
        assert!(findings.iter().any(|f| f.rule == "CK_SLOP_STUB_HANDLER"));
        assert!(findings.iter().any(|f| f.rule == "CK_SLOP_TYPE_ESCAPE"));
    }
}
