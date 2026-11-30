//! Safe deletion spans and attribute/entrypoint awareness for `codeknife-dead`.

use codeknife_core::model::{Item, Language, SourceFile};

const ENTRYPOINT_ATTRS: &[&str] = &[
    "#[no_mangle]",
    "#[unsafe(no_mangle)]",
    "#[export_name",
    "#[unsafe(export_name",
    "#[cfg(",
    "#[pyfunction]",
    "#[pymethods]",
    "#[wasm_bindgen]",
    "#[tokio::main]",
    "#[tauri::command]",
    "@app.",
    "@router.",
    "@pytest.fixture",
];

/// Returns `true` when `item` is preceded by an FFI, conditional, or framework entry attribute.
#[must_use]
pub(crate) fn has_entrypoint_attribute(file: &SourceFile, item: &Item) -> bool {
    if item.start_line <= 1 {
        return false;
    }
    let lines: Vec<&str> = file.source.lines().collect();
    let start_idx = item.start_line.saturating_sub(1).min(lines.len());
    let mut idx = start_idx;
    while idx > 0 {
        idx -= 1;
        let t = lines[idx].trim();
        if t.is_empty() {
            break;
        }
        if ENTRYPOINT_ATTRS.iter().any(|pat| t.contains(pat)) {
            return true;
        }
        if !is_attached_header_line(t, file.language) {
            break;
        }
    }
    false
}

/// Expands `[item.start_byte, item.end_byte)` to include attached attributes, decorators, doc comments, and trailing newline.
#[must_use]
pub(crate) fn expand_item_deletion_span(file: &SourceFile, item: &Item) -> (usize, usize) {
    let src = file.source.as_str();
    let bytes = src.as_bytes();
    let item_start = item.start_byte.min(bytes.len());
    let item_end = item.end_byte.min(bytes.len());

    let line_start = find_line_start(bytes, item_start);
    let expanded_start = walk_up_attached_lines(src, line_start, file.language);
    let expanded_end = extend_trailing_newline(bytes, item_end);
    (expanded_start, expanded_end)
}

fn find_line_start(bytes: &[u8], pos: usize) -> usize {
    let mut i = pos;
    while i > 0 && bytes[i - 1] != b'\n' {
        i -= 1;
    }
    i
}

fn walk_up_attached_lines(src: &str, mut cur_line_start: usize, lang: Language) -> usize {
    let mut in_block_doc = false;
    while cur_line_start > 0 {
        let Some((prev_start, line)) = prev_trimmed_line(src, cur_line_start) else {
            break;
        };
        if in_block_doc || is_block_doc_end(line) {
            cur_line_start = prev_start;
            in_block_doc = !line.contains("/*");
        } else if is_attached_header_line(line, lang) {
            cur_line_start = prev_start;
        } else {
            break;
        }
    }
    cur_line_start
}

fn prev_trimmed_line(src: &str, cur_line_start: usize) -> Option<(usize, &str)> {
    let prev_end = cur_line_start.checked_sub(1)?;
    let prev_start = find_line_start(src.as_bytes(), prev_end);
    let line = src[prev_start..prev_end].trim_end_matches('\r').trim();
    (!line.is_empty()).then_some((prev_start, line))
}

fn is_block_doc_end(line: &str) -> bool {
    line.ends_with("*/")
        && (line.starts_with("/**") || line.starts_with('*') || !line.starts_with("/*"))
}

fn is_attached_header_line(trimmed: &str, lang: Language) -> bool {
    if trimmed.starts_with("///")
        || trimmed.starts_with("/**")
        || trimmed.starts_with("* ")
        || trimmed == "*"
    {
        return true;
    }
    match lang {
        Language::Rust => trimmed.starts_with("#["),
        Language::Python => trimmed.starts_with('@') || trimmed.starts_with("# "),
        Language::TypeScript | Language::JavaScript => trimmed.starts_with('@'),
        Language::Go => trimmed.starts_with("//"),
    }
}

fn extend_trailing_newline(bytes: &[u8], mut end: usize) -> usize {
    while matches!(bytes.get(end), Some(b' ' | b'\t')) {
        end += 1;
    }
    end = consume_newline(bytes, end);
    consume_newline(bytes, end)
}

fn consume_newline(bytes: &[u8], pos: usize) -> usize {
    if bytes.get(pos) == Some(&b'\r') && bytes.get(pos + 1) == Some(&b'\n') {
        return pos + 2;
    }
    if matches!(bytes.get(pos), Some(b'\r' | b'\n')) {
        return pos + 1;
    }
    pos
}
