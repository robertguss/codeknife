//! Safe byte-span comment stripper with tree-sitter syntax-preservation checks.

use codeknife_core::finding::TextEdit;
use codeknife_core::model::{Language, RawComment};
use codeknife_lang::common::parse_source;

/// Builds exact whitespace-clean `TextEdit` removals for a file's strippable comments.
#[must_use]
pub fn plan_strip_edits(file_path: &str, source: &str, comments: &[&RawComment]) -> Vec<TextEdit> {
    let mut edits = Vec::new();
    let bytes = source.as_bytes();

    for c in comments {
        if c.start_byte >= c.end_byte || c.end_byte > bytes.len() {
            continue;
        }
        if c.is_inline_trailing {
            // Trim horizontal spaces before trailing comment up to comment end.
            let mut s = c.start_byte;
            while s > 0 && (bytes[s - 1] == b' ' || bytes[s - 1] == b'\t') {
                s -= 1;
            }
            edits.push(TextEdit {
                file: file_path.to_string(),
                start_byte: s,
                end_byte: c.end_byte,
                replacement: String::new(),
            });
        } else {
            // Standalone comment: remove entire line(s) including indentation and trailing newline if alone on line.
            let line_start = source[..c.start_byte]
                .rfind('\n')
                .map(|i| i + 1)
                .unwrap_or(0);
            let only_ws_before = source[line_start..c.start_byte]
                .chars()
                .all(|ch| ch == ' ' || ch == '\t');
            let after = &source[c.end_byte..];
            let line_end_offset = after.find('\n').map(|i| i + 1).unwrap_or(after.len());
            let only_ws_after = after[..line_end_offset]
                .trim_end_matches(['\r', '\n'])
                .chars()
                .all(|ch| ch == ' ' || ch == '\t');

            if only_ws_before && only_ws_after {
                edits.push(TextEdit {
                    file: file_path.to_string(),
                    start_byte: line_start,
                    end_byte: c.end_byte + line_end_offset,
                    replacement: String::new(),
                });
            } else {
                edits.push(TextEdit {
                    file: file_path.to_string(),
                    start_byte: c.start_byte,
                    end_byte: c.end_byte,
                    replacement: String::new(),
                });
            }
        }
    }

    // Deduplicate/merge overlapping edits cleanly sorted from start to end.
    edits.sort_by_key(|e| (e.start_byte, e.end_byte));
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
    // Apply bottom-up so earlier byte offsets remain valid.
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
