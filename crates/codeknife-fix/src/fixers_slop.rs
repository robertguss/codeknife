//! Slop & hygiene auto-fixers: debug leftovers, expired suppressions, and missing HTTP timeouts.

use chrono::{Local, NaiveDate};
use codeknife_core::finding::TextEdit;
use codeknife_core::guard::parse_until_date;
use codeknife_core::model::{CodeModel, Language, SourceFile};
use codeknife_lang::parse_source;

use crate::patch::{FixPatch, FixSafety};

/// Plans safe slop/suppression patches and aggressive missing-timeout injections.
#[must_use]
pub fn plan_slop_fixes(model: &CodeModel, aggressive: bool) -> Vec<FixPatch> {
    let today = Local::now().date_naive();
    let mut patches = Vec::new();
    for file in &model.files {
        if file.is_test_file {
            continue;
        }
        collect_expired_suppressions(file, today, &mut patches);
        collect_ast_slop_patches(file, aggressive, &mut patches);
    }
    patches
}

fn collect_expired_suppressions(file: &SourceFile, today: NaiveDate, out: &mut Vec<FixPatch>) {
    let offsets = collect_line_spans(&file.source);
    for sup in &file.suppressions {
        if let Some(patch) = expired_suppression_patch(file, &offsets, sup, today) {
            out.push(patch);
        }
    }
}

fn collect_line_spans(src: &str) -> Vec<(usize, usize, &str)> {
    let mut offsets = Vec::new();
    let mut pos = 0usize;
    for chunk in src.split_inclusive('\n') {
        offsets.push((pos, pos + chunk.len(), chunk));
        pos += chunk.len();
    }
    offsets
}

fn expired_suppression_patch(
    file: &SourceFile,
    offsets: &[(usize, usize, &str)],
    sup: &codeknife_core::model::Suppression,
    today: NaiveDate,
) -> Option<FixPatch> {
    let until = parse_until_date(&sup.full_line)?;
    if until >= today {
        return None;
    }
    let &(s, e, raw) = offsets.get(sup.line.saturating_sub(1))?;
    let t = raw.trim();
    if !(t.starts_with("//") || t.starts_with('#') || (t.starts_with("/*") && t.ends_with("*/"))) {
        return None;
    }
    Some(FixPatch {
        id: format!("sup_exp:{}:{}", file.path, sup.line),
        rule: "CK_GUARD_SUPPRESSION_EXPIRED".into(),
        description: format!(
            "Remove expired suppression (`until: {until}`) at {}:{}",
            file.path, sup.line
        ),
        safety: FixSafety::Safe,
        edits: vec![TextEdit {
            file: file.path.clone(),
            start_byte: s,
            end_byte: e,
            replacement: String::new(),
        }],
    })
}

fn collect_ast_slop_patches(file: &SourceFile, aggressive: bool, out: &mut Vec<FixPatch>) {
    let Some(tree) = parse_source(file.language, &file.path, &file.source) else {
        return;
    };
    let bytes = file.source.as_bytes();
    let mut stack = vec![tree.root_node()];
    while let Some(node) = stack.pop() {
        let line = node.start_position().row + 1;
        let kind = node.kind();
        if let Some(patch) = try_build_debug_patch(file, node, bytes, line) {
            out.push(patch);
        } else if aggressive
            && matches!(kind, "call_expression" | "call")
            && let Some(patch) = try_build_timeout_patch(file, node, bytes, line)
        {
            out.push(patch);
        }
        let mut cursor = node.walk();
        for c in node.children(&mut cursor) {
            stack.push(c);
        }
    }
}

fn try_build_debug_patch(
    file: &SourceFile,
    node: tree_sitter::Node<'_>,
    bytes: &[u8],
    line: usize,
) -> Option<FixPatch> {
    let kind = node.kind();
    let txt = node.utf8_text(bytes).ok()?;
    let is_dbg_macro =
        file.language == Language::Rust && kind == "macro_invocation" && txt.starts_with("dbg!(");
    let is_call_dbg = matches!(kind, "call_expression" | "call")
        && (txt.starts_with("breakpoint(") || txt.starts_with("pdb.set_trace("));
    let is_debugger_stmt = matches!(file.language, Language::TypeScript | Language::JavaScript)
        && kind == "debugger_statement";
    if !(is_dbg_macro || is_call_dbg || is_debugger_stmt) {
        return None;
    }
    let edit = if is_dbg_macro {
        build_rust_dbg_edit(file, node, txt)?
    } else {
        standalone_line_removal(&file.path, &file.source, node.start_byte(), node.end_byte())?
    };
    Some(FixPatch {
        id: format!("dbg:{}:{}", file.path, line),
        rule: "CK_SLOP_DEBUG_LEFTOVER".into(),
        description: format!("Remove debug leftover at {}:{}", file.path, line),
        safety: FixSafety::Safe,
        edits: vec![edit],
    })
}

fn build_rust_dbg_edit(
    file: &SourceFile,
    node: tree_sitter::Node<'_>,
    txt: &str,
) -> Option<TextEdit> {
    if let Some(full_line) = standalone_dbg_line_edit(file, node) {
        return Some(full_line);
    }
    let inner = txt.strip_prefix("dbg!(")?.strip_suffix(')')?;
    (!inner.trim().is_empty()).then(|| TextEdit {
        file: file.path.clone(),
        start_byte: node.start_byte(),
        end_byte: node.end_byte(),
        replacement: inner.to_string(),
    })
}

fn standalone_dbg_line_edit(file: &SourceFile, node: tree_sitter::Node<'_>) -> Option<TextEdit> {
    let parent = node.parent()?;
    if parent.kind() != "expression_statement" {
        return None;
    }
    standalone_line_removal(
        &file.path,
        &file.source,
        parent.start_byte(),
        parent.end_byte(),
    )
}

fn standalone_line_removal(
    path: &str,
    src: &str,
    start_b: usize,
    end_b: usize,
) -> Option<TextEdit> {
    let ln_start = src[..start_b.min(src.len())]
        .rfind('\n')
        .map_or(0, |i| i + 1);
    if !src[ln_start..start_b].trim().is_empty() {
        return None;
    }
    let after = &src[end_b.min(src.len())..];
    let after_len = after.find('\n').map_or(after.len(), |i| i + 1);
    let tail = after[..after_len].trim_end_matches(['\r', '\n']).trim();
    if !tail.is_empty() && tail != ";" {
        return None;
    }
    Some(TextEdit {
        file: path.to_string(),
        start_byte: ln_start,
        end_byte: end_b + after_len,
        replacement: String::new(),
    })
}

fn try_build_timeout_patch(
    file: &SourceFile,
    node: tree_sitter::Node<'_>,
    bytes: &[u8],
    line: usize,
) -> Option<FixPatch> {
    let txt = node.utf8_text(bytes).ok()?;
    let args = node.child_by_field_name("arguments")?;
    let injection = timeout_injection_text(file.language, txt, args.named_child_count())?;
    let close_pos = node.end_byte().checked_sub(1)?;
    if bytes.get(close_pos) != Some(&b')') {
        return None;
    }
    Some(FixPatch {
        id: format!("timeout:{}:{}", file.path, line),
        rule: "CK_SLOP_NO_TIMEOUT".into(),
        description: format!("Inject explicit HTTP timeout at {}:{}", file.path, line),
        safety: FixSafety::Aggressive,
        edits: vec![TextEdit {
            file: file.path.clone(),
            start_byte: close_pos,
            end_byte: node.end_byte(),
            replacement: injection.into(),
        }],
    })
}

fn timeout_injection_text(lang: Language, txt: &str, arg_count: usize) -> Option<&'static str> {
    if arg_count == 0
        || txt.contains('\n')
        || txt.contains("timeout")
        || txt.contains("AbortSignal")
        || txt.contains("signal")
    {
        return None;
    }
    if lang == Language::Python
        && (txt.starts_with("requests.get(") || txt.starts_with("requests.post("))
    {
        return Some(", timeout=30)");
    }
    if matches!(lang, Language::TypeScript | Language::JavaScript)
        && arg_count == 1
        && txt.starts_with("fetch(")
    {
        return Some(", { signal: AbortSignal.timeout(30000) })");
    }
    None
}
