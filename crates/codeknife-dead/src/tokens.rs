//! Token-level value reference scanning outside declarations, comments, and inline tests.

use codeknife_core::model::{CodeModel, FileId, Item, RawComment, SourceFile};

pub(crate) fn is_referenced_as_value_token(model: &CodeModel, item: &Item) -> bool {
    let decl_file = model.file(item.file);
    let name = item.name.as_str();
    if name.len() < 2 {
        return false;
    }
    let self_tests = test_spans_for_file(model, decl_file.id);
    let self_scan = WordScan {
        src: &decl_file.source,
        needle: name,
        skip_decl: (item.start_byte, item.end_byte),
        comments: &decl_file.comments,
        test_ranges: &self_tests,
    };
    if self_scan.matches_outside() {
        return true;
    }
    referenced_in_related_files(model, decl_file, name)
}

fn referenced_in_related_files(model: &CodeModel, decl_file: &SourceFile, name: &str) -> bool {
    let decl_qual = model.module_qual_name(decl_file.module);
    let sep = decl_file.language.separator();
    let decl_prefix = format!("{decl_qual}{sep}");
    for f in &model.files {
        if f.id == decl_file.id || f.is_test_file || f.language != decl_file.language {
            continue;
        }
        if !is_related_module(model, f, decl_file, (&decl_qual, &decl_prefix, sep)) {
            continue;
        }
        let tests = test_spans_for_file(model, f.id);
        let scan = WordScan {
            src: &f.source,
            needle: name,
            skip_decl: (usize::MAX, usize::MAX),
            comments: &f.comments,
            test_ranges: &tests,
        };
        if scan.matches_outside() {
            return true;
        }
    }
    false
}

fn is_related_module(
    model: &CodeModel,
    candidate: &SourceFile,
    decl_file: &SourceFile,
    (decl_qual, decl_prefix, sep): (&str, &str, &str),
) -> bool {
    if candidate.module == decl_file.module {
        return true;
    }
    let imports_decl = model
        .imports
        .iter()
        .any(|imp| imp.from_file == candidate.id && imp.to_module == decl_file.module);
    if imports_decl {
        return true;
    }
    let f_qual = model.module_qual_name(candidate.module);
    let f_prefix = format!("{f_qual}{sep}");
    f_qual.starts_with(decl_prefix) || decl_qual.starts_with(&f_prefix)
}

fn test_spans_for_file(model: &CodeModel, fid: FileId) -> Vec<(usize, usize)> {
    model
        .items
        .iter()
        .filter(|i| i.file == fid && i.is_test)
        .map(|i| (i.start_byte, i.end_byte))
        .collect()
}

struct WordScan<'a> {
    src: &'a str,
    needle: &'a str,
    skip_decl: (usize, usize),
    comments: &'a [RawComment],
    test_ranges: &'a [(usize, usize)],
}

impl WordScan<'_> {
    fn matches_outside(&self) -> bool {
        let bytes = self.src.as_bytes();
        let mut start = 0usize;
        while let Some(rel) = self.src[start..].find(self.needle) {
            let idx = start + rel;
            let end = idx + self.needle.len();
            start = end;
            if self.is_skipped_span(idx, end) {
                continue;
            }
            let left_ok = idx == 0 || !is_word_byte(bytes[idx - 1]);
            let right_ok = end == bytes.len() || !is_word_byte(bytes[end]);
            if left_ok && right_ok {
                return true;
            }
        }
        false
    }

    fn is_skipped_span(&self, idx: usize, end: usize) -> bool {
        (idx >= self.skip_decl.0 && end <= self.skip_decl.1)
            || self
                .comments
                .iter()
                .any(|c| idx >= c.start_byte && end <= c.end_byte)
            || self.test_ranges.iter().any(|&(s, e)| idx >= s && end <= e)
    }
}

fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}
