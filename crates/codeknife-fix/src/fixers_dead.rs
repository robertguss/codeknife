//! Dead function removal, unused single-symbol import cleanup, and 1-caller wrapper inlining.

use codeknife_core::finding::TextEdit;
use codeknife_core::graph::Graph;
use codeknife_core::model::{
    CodeModel, Item, ItemKind, Language, RefKind, SourceFile, Visibility, WrapperKind,
};
use codeknife_dead::plan_dead_edits;

use crate::patch::{FixPatch, FixSafety, line_byte_offset};

/// Plans safe dead-function/import patches and aggressive 1-caller wrapper inline patches.
#[must_use]
pub fn plan_dead_fixes(model: &CodeModel, graph: &Graph, aggressive: bool) -> Vec<FixPatch> {
    let mut patches = Vec::new();
    for (idx, edit) in plan_dead_edits(model, graph, None).into_iter().enumerate() {
        patches.push(FixPatch {
            id: format!("dead_fn:{idx}:{}", edit.file),
            rule: "CK_DEAD_SYMBOL".into(),
            description: format!("Remove unreachable private function in {}", edit.file),
            safety: FixSafety::Safe,
            edits: vec![edit],
        });
    }
    collect_unused_import_patches(model, aggressive, &mut patches);
    if aggressive {
        collect_one_caller_wrapper_patches(model, &mut patches);
    }
    patches
}

fn collect_unused_import_patches(model: &CodeModel, aggressive: bool, out: &mut Vec<FixPatch>) {
    for file in &model.files {
        if file.is_test_file || is_reexport_barrel(&file.path) {
            continue;
        }
        let scanner = UnusedImportScanner { file, aggressive };
        let mut offset = 0usize;
        for (idx, raw_line) in file.source.split_inclusive('\n').enumerate() {
            let span = (offset, offset + raw_line.len());
            offset += raw_line.len();
            if let Some(patch) = scanner.scan_line(raw_line, idx + 1, span) {
                out.push(patch);
            }
        }
    }
}

struct UnusedImportScanner<'a> {
    file: &'a SourceFile,
    aggressive: bool,
}

impl UnusedImportScanner<'_> {
    fn scan_line(&self, raw_line: &str, line: usize, span: (usize, usize)) -> Option<FixPatch> {
        let sym = parse_unused_single_import(self.file.language, raw_line.trim())?;
        if !self.can_remove_import(&sym, line, span) {
            return None;
        }
        Some(self.import_patch(&sym, line, span))
    }

    fn can_remove_import(&self, sym: &str, line: usize, span: (usize, usize)) -> bool {
        count_ident_outside_span(&self.file.source, sym, span) == 0
            && !is_suppressed_import_line(&self.file.source, line)
            && rust_import_patch_allowed(self.file.language, sym, self.aggressive)
    }

    fn import_patch(&self, sym: &str, line: usize, span: (usize, usize)) -> FixPatch {
        let safety = if self.file.language == Language::Rust {
            FixSafety::Aggressive
        } else {
            FixSafety::Safe
        };
        FixPatch {
            id: format!("dead_imp:{}:{line}", self.file.path),
            rule: "CK_DEAD_UNUSED_IMPORT".into(),
            description: format!("Remove unused import `{sym}` in {}:{line}", self.file.path),
            safety,
            edits: vec![TextEdit {
                file: self.file.path.clone(),
                start_byte: span.0,
                end_byte: span.1,
                replacement: String::new(),
            }],
        }
    }
}

fn is_reexport_barrel(path: &str) -> bool {
    path.ends_with("/__init__.py")
        || path == "__init__.py"
        || path.ends_with("/index.ts")
        || path.ends_with("/index.js")
        || path == "index.ts"
        || path == "index.js"
}

fn is_suppressed_import_line(src: &str, line_1: usize) -> bool {
    if line_1 <= 1 {
        return false;
    }
    let lines: Vec<&str> = src.lines().collect();
    let mut idx = line_1.saturating_sub(2);
    loop {
        let Some(text) = lines.get(idx).map(|l| l.trim()) else {
            return false;
        };
        if text.is_empty() {
            if idx == 0 {
                return false;
            }
            idx = idx.saturating_sub(1);
            continue;
        }
        return text.starts_with("#[")
            || text.starts_with('@')
            || text.starts_with("# noqa")
            || text.starts_with("# type: ignore")
            || text.starts_with("// @ts-")
            || text.starts_with("/* eslint");
    }
}

fn rust_import_patch_allowed(lang: Language, sym: &str, aggressive: bool) -> bool {
    if lang != Language::Rust {
        return true;
    }
    aggressive && !is_rust_trait_import_name(sym)
}

fn is_rust_trait_import_name(sym: &str) -> bool {
    const TRAIT_NAMES: &[&str] = &[
        "Read",
        "Write",
        "BufRead",
        "Seek",
        "Display",
        "Debug",
        "From",
        "Into",
        "TryFrom",
        "TryInto",
        "FromStr",
        "Iterator",
        "IntoIterator",
        "ExactSizeIterator",
        "Ord",
        "PartialOrd",
        "Eq",
        "PartialEq",
        "Hash",
        "Serialize",
        "Deserialize",
        "Future",
        "Stream",
        "AsRef",
        "AsMut",
        "Deref",
        "DerefMut",
        "Borrow",
        "Parser",
        "Subcommand",
    ];
    sym.ends_with("Ext") || TRAIT_NAMES.contains(&sym)
}

fn parse_unused_single_import(lang: Language, line: &str) -> Option<String> {
    match lang {
        Language::Rust => parse_rust_single_use(line),
        Language::Python => parse_py_single_import(line),
        Language::TypeScript | Language::JavaScript => parse_ts_single_import(line),
        Language::Go => None,
    }
}

fn parse_rust_single_use(line: &str) -> Option<String> {
    let path = line.strip_prefix("use ")?.strip_suffix(';')?.trim();
    if path.contains(['{', '*', ',']) || path.contains(" as ") {
        return None;
    }
    let sym = path.rsplit("::").next()?.trim();
    valid_import_ident(sym).filter(|s| s != "self" && s != "super" && s != "crate")
}

fn parse_py_single_import(line: &str) -> Option<String> {
    if line.contains([',', '*', '(']) || line.contains(" as ") {
        return None;
    }
    if let Some((mod_path, sym)) = line
        .strip_prefix("from ")
        .and_then(|r| r.split_once(" import "))
    {
        if mod_path.trim() == "__future__" {
            return None;
        }
        return valid_import_ident(sym.trim());
    }
    let sym = line.strip_prefix("import ")?.trim();
    (!sym.contains('.'))
        .then(|| valid_import_ident(sym))
        .flatten()
}

fn parse_ts_single_import(line: &str) -> Option<String> {
    let body = line
        .strip_prefix("import type ")
        .or_else(|| line.strip_prefix("import "))?
        .trim();
    let (clause, _) = body.split_once(" from ")?;
    let c = clause.trim();
    if c.contains(',') || c.contains('*') || c.contains(" as ") {
        return None;
    }
    let sym = c
        .strip_prefix('{')
        .and_then(|r| r.strip_suffix('}'))
        .unwrap_or(c)
        .trim();
    valid_import_ident(sym)
}

fn valid_import_ident(s: &str) -> Option<String> {
    (!s.is_empty()
        && s.chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'))
    .then(|| s.to_string())
}

fn count_ident_outside_span(
    src: &str,
    ident: &str,
    (skip_start, skip_end): (usize, usize),
) -> usize {
    let before = count_whole_word(&src[..skip_start], ident);
    let after = count_whole_word(&src[skip_end..], ident);
    before + after
}

fn count_whole_word(haystack: &str, word: &str) -> usize {
    let bytes = haystack.as_bytes();
    let wlen = word.len();
    let mut pos = 0usize;
    let mut count = 0usize;
    while let Some(rel) = haystack[pos..].find(word) {
        let start = pos + rel;
        let end = start + wlen;
        let prev_ok = start == 0 || !is_ident_byte(bytes[start - 1]);
        let next_ok = end >= bytes.len() || !is_ident_byte(bytes[end]);
        if prev_ok && next_ok {
            count += 1;
        }
        pos = start + wlen;
    }
    count
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn collect_one_caller_wrapper_patches(model: &CodeModel, out: &mut Vec<FixPatch>) {
    for (&wid, &kind) in &model.wrappers {
        let WrapperKind::Forwarder { target } = kind else {
            continue;
        };
        let item = model.item(wid);
        let file = model.file(item.file);
        if item.is_test
            || item.trait_impl
            || item.visibility != Visibility::Private
            || item.kind != ItemKind::Function
        {
            continue;
        }
        let target_item = model.item(target);
        if target_item.file != item.file {
            continue;
        }
        if let Some(patch) = build_inline_wrapper_patch(model, file, item, target_item) {
            out.push(patch);
        }
    }
}

fn build_inline_wrapper_patch(
    model: &CodeModel,
    file: &SourceFile,
    wrapper: &Item,
    target: &Item,
) -> Option<FixPatch> {
    let callers: Vec<_> = model
        .references
        .iter()
        .filter(|r| !r.in_test && r.kind == RefKind::Call && r.target_item == Some(wrapper.id))
        .collect();
    if callers.len() != 1 || callers[0].from_file != wrapper.file {
        return None;
    }
    if wrapper.params.len() != target.params.len()
        || !wrapper_is_direct_forward(file, wrapper, target)
    {
        return None;
    }
    let call_edit = rewrite_call_site_line(file, callers[0].line, &wrapper.name, &target.name)?;
    let del_edit = wrapper_del_edit(file, wrapper);
    if call_edit.start_byte < del_edit.end_byte && del_edit.start_byte < call_edit.end_byte {
        return None;
    }
    let desc = format!(
        "Inline 1-caller wrapper `{}` -> `{}`",
        wrapper.name, target.name
    );
    Some(FixPatch {
        id: format!("wrap_inline:{}:{}", file.path, wrapper.name),
        rule: "CK_DEAD_ONE_CALLER_WRAPPER".into(),
        description: desc,
        safety: FixSafety::Aggressive,
        edits: vec![call_edit, del_edit],
    })
}

fn wrapper_del_edit(file: &SourceFile, wrapper: &Item) -> TextEdit {
    let (start_byte, end_byte) = expand_wrapper_del_span(&file.source, wrapper);
    TextEdit {
        file: file.path.clone(),
        start_byte,
        end_byte,
        replacement: String::new(),
    }
}

fn wrapper_is_direct_forward(file: &SourceFile, wrapper: &Item, target: &Item) -> bool {
    let slice = file
        .source
        .get(wrapper.start_byte..wrapper.end_byte)
        .unwrap_or("");
    let Some(open) = slice.find('{') else {
        return false;
    };
    let Some(close) = slice.rfind('}') else {
        return false;
    };
    let body = slice[open + 1..close]
        .trim()
        .trim_start_matches("return ")
        .trim()
        .trim_end_matches(';')
        .trim();
    let param_list: Vec<&str> = wrapper.params.iter().map(|p| p.name.as_str()).collect();
    let expected = format!("{}({})", target.name, param_list.join(", "));
    body.replace(" ,", ",")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        == expected
}

fn rewrite_call_site_line(
    file: &SourceFile,
    call_line: usize,
    old_fn: &str,
    new_fn: &str,
) -> Option<TextEdit> {
    let line_start = line_byte_offset(&file.source, call_line)?;
    let line_len = file.source[line_start..]
        .find('\n')
        .unwrap_or(file.source.len() - line_start);
    let line = &file.source[line_start..line_start + line_len];
    let pat = format!("{old_fn}(");
    let rel = line.find(&pat)?;
    if count_whole_word(line, old_fn) != 1 {
        return None;
    }
    let start = line_start + rel;
    Some(TextEdit {
        file: file.path.clone(),
        start_byte: start,
        end_byte: start + old_fn.len(),
        replacement: new_fn.to_string(),
    })
}

fn expand_wrapper_del_span(src: &str, item: &Item) -> (usize, usize) {
    let s = src[..item.start_byte.min(src.len())]
        .rfind('\n')
        .map_or(0, |i| i + 1);
    let mut e = item.end_byte.min(src.len());
    while matches!(src.as_bytes().get(e), Some(b' ' | b'\t')) {
        e += 1;
    }
    if src[e..].starts_with("\r\n") {
        e += 2;
    } else if src[e..].starts_with('\n') {
        e += 1;
    }
    (s, e)
}
