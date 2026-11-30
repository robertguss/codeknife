//! Safe byte-span comment stripper with tree-sitter syntax-preservation checks.

use codeknife_core::finding::TextEdit;
use codeknife_core::model::{Language, RawComment};
use codeknife_lang::common::parse_source;

/// Builds exact whitespace-clean `TextEdit` removals for a file's strippable comments.
#[must_use]
pub fn plan_strip_edits(file_path: &str, source: &str, comments: &[&RawComment]) -> Vec<TextEdit> {
    let bytes = source.as_bytes();
    let mut edits: Vec<TextEdit> = comments
        .iter()
        .filter(|c| c.start_byte < c.end_byte && c.end_byte <= bytes.len())
        .map(|c| build_comment_edit(file_path, source, c))
        .collect();
    edits.sort_by_key(|e| (e.start_byte, e.end_byte));
    merge_overlapping_edits(edits)
}

fn build_comment_edit(file_path: &str, source: &str, c: &RawComment) -> TextEdit {
    let (start_byte, end_byte) = if c.is_inline_trailing {
        trailing_span(source.as_bytes(), c.start_byte, c.end_byte)
    } else {
        standalone_span(source, c.start_byte, c.end_byte)
    };
    TextEdit {
        file: file_path.to_string(),
        start_byte,
        end_byte,
        replacement: String::new(),
    }
}

fn trailing_span(bytes: &[u8], start: usize, end: usize) -> (usize, usize) {
    let mut s = start;
    while s > 0 && matches!(bytes[s - 1], b' ' | b'\t') {
        s -= 1;
    }
    (s, end)
}

fn standalone_span(source: &str, start: usize, end: usize) -> (usize, usize) {
    let line_start = source[..start].rfind('\n').map_or(0, |i| i + 1);
    let only_ws_before = source[line_start..start]
        .chars()
        .all(|ch| ch == ' ' || ch == '\t');
    let after = &source[end..];
    let line_end_offset = after.find('\n').map_or(after.len(), |i| i + 1);
    let only_ws_after = after[..line_end_offset]
        .trim_end_matches(['\r', '\n'])
        .chars()
        .all(|ch| ch == ' ' || ch == '\t');
    if only_ws_before && only_ws_after {
        (line_start, end + line_end_offset)
    } else {
        (start, end)
    }
}

fn merge_overlapping_edits(edits: Vec<TextEdit>) -> Vec<TextEdit> {
    let mut merged: Vec<TextEdit> = Vec::new();
    for e in edits {
        if let Some(last) = merged.last_mut()
            && e.start_byte <= last.end_byte
        {
            last.end_byte = last.end_byte.max(e.end_byte);
        } else {
            merged.push(e);
        }
    }
    merged
}

/// Applies `edits` in memory and re-parses with `tree-sitter` to prove zero syntax breakage.
pub fn apply_edits_verified(
    lang: Language,
    path: &str,
    source: &str,
    edits: &[TextEdit],
) -> Result<String, String> {
    let mut out = source.to_string();
    for edit in edits.iter().rev() {
        if edit.end_byte <= out.len() && edit.start_byte <= edit.end_byte {
            out.replace_range(edit.start_byte..edit.end_byte, &edit.replacement);
        }
    }
    let Some(tree) = parse_source(lang, path, &out) else {
        return Err(format!(
            "{path}: failed to re-parse after comment stripping"
        ));
    };
    if tree.root_node().has_error() {
        return Err(format!(
            "{path}: stripping comments produced syntax errors; aborted write"
        ));
    }
    Ok(out)
}
