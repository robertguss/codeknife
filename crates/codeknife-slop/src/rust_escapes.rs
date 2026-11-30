//! Rust unsafe-block documentation and panic-prone escape scanning.

use codeknife_core::finding::{Blade, Finding, Severity, Span};
use codeknife_core::model::SourceFile;
use tree_sitter::Node;

pub(crate) struct RustEscapeCtx<'a> {
    pub file: &'a SourceFile,
    pub bytes: &'a [u8],
}

pub(crate) fn check_rust_escapes(
    ctx: &RustEscapeCtx<'_>,
    node: Node<'_>,
    (line, end_line): (usize, usize),
    out: &mut Vec<Finding>,
) {
    if node.kind() == "call_expression" {
        check_rust_unwrap(ctx.bytes, node, (ctx.file, line), out);
    } else if node.kind() == "unsafe_block" && !has_safety_comment(ctx.file, line, end_line) {
        out.push(
            Finding::new(
                "CK_SLOP_TYPE_ESCAPE",
                Blade::Slop,
                Severity::Error,
                Span::lines(&ctx.file.path, line, end_line),
            )
            .with_advice(
                "`unsafe` block missing `// SAFETY:` invariant justification",
                "Document why invariants hold in a `// SAFETY: ...` comment above the `unsafe` block.",
            )
            .with_impact(75.0),
        );
    }
}

fn check_rust_unwrap(
    bytes: &[u8],
    node: Node<'_>,
    (file, line): (&SourceFile, usize),
    out: &mut Vec<Finding>,
) {
    if let Some(func) = node.child_by_field_name("function")
        && let Ok(ftxt) = func.utf8_text(bytes)
        && (ftxt.ends_with(".unwrap") || ftxt.ends_with(".expect"))
    {
        let tail = ftxt.rsplit('.').next().unwrap_or("unwrap");
        out.push(
            Finding::new(
                "CK_SLOP_TYPE_ESCAPE",
                Blade::Slop,
                Severity::Warning,
                Span::lines(&file.path, line, line),
            )
            .with_advice(
                format!("panic-prone `{tail}` in production code"),
                "Propagate `Result`/`Option` cleanly with `?` or `.ok_or(...)` instead of panicking.",
            )
            .with_impact(55.0),
        );
    }
}

fn has_safety_comment(file: &SourceFile, line: usize, end_line: usize) -> bool {
    let lines: Vec<&str> = file.source.lines().collect();
    if (line..=end_line).any(|ln| line_has_safety_marker(&lines, ln)) {
        return true;
    }
    let mut cur = line.saturating_sub(1);
    while cur > 0 && is_contiguous_comment_line(&lines, cur) {
        if line_has_safety_marker(&lines, cur) {
            return true;
        }
        cur -= 1;
    }
    false
}

fn line_has_safety_marker(lines: &[&str], line_1: usize) -> bool {
    lines
        .get(line_1.saturating_sub(1))
        .is_some_and(|l| l.to_ascii_uppercase().contains("SAFETY:"))
}

fn is_contiguous_comment_line(lines: &[&str], line_1: usize) -> bool {
    let Some(line) = lines.get(line_1.saturating_sub(1)).map(|l| l.trim_start()) else {
        return false;
    };
    line.starts_with("//") || line.starts_with("/*") || line.starts_with('*')
}
