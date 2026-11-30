//! Blade 1: Deterministic Comment & Suppression Reaper (`codeknife comments`).

pub mod classify;
mod heuristics;
pub mod strip;

use std::collections::BTreeSet;

use anyhow::Result;
use codeknife_core::config::Config;
use codeknife_core::finding::{Blade, Finding, Severity, Span};
use codeknife_core::model::{CodeModel, RawComment, SourceFile, SuppressionKind};
use rayon::prelude::*;

use crate::classify::{CommentClass, FileClassifyRequest, classify_file_comments};
use crate::strip::{apply_edits_verified, plan_strip_edits};

#[derive(Debug, Clone, Copy, Default)]
pub struct CommentsOptions {
    pub strip: bool,
    pub write: bool,
    pub strip_pub_docs: bool,
}

#[derive(Debug, Clone, Default)]
pub struct CommentsResult {
    pub findings: Vec<Finding>,
    pub strippable_count: usize,
    pub files_modified: usize,
    pub notes: Vec<String>,
}

/// Analyzes comments and suppressions across `model` (optionally scoping to `changed_files`).
pub fn analyze(
    model: &CodeModel,
    cfg: &Config,
    changed_files: Option<&BTreeSet<String>>,
    opts: CommentsOptions,
) -> Result<CommentsResult> {
    let per_file: Vec<FileCommentOutcome> = model
        .files
        .par_iter()
        .filter(|f| changed_files.is_none_or(|s| s.contains(&f.path)))
        .map(|file| process_file(model, file, cfg, opts))
        .collect();
    Ok(aggregate_outcomes(per_file, opts))
}

struct FileCommentOutcome {
    findings: Vec<Finding>,
    strippable_count: usize,
    modified: usize,
    note: Option<String>,
}

fn process_file(
    model: &CodeModel,
    file: &SourceFile,
    cfg: &Config,
    opts: CommentsOptions,
) -> FileCommentOutcome {
    let mut scanner = FileCommentScanner {
        file,
        strippable: Vec::new(),
        findings: Vec::new(),
    };
    let classes = classify_file_comments(&FileClassifyRequest {
        comments: &file.comments,
        lang: file.language,
        path: &file.path,
        cfg,
        strip_pub_docs: opts.strip_pub_docs,
    });
    for (c, classified) in file.comments.iter().zip(classes.iter()) {
        scanner.inspect(c, classified);
    }
    push_suppression_findings(file, &mut scanner.findings);
    let strip_count = scanner.strippable.len();
    let (modified, note) = maybe_strip_file(model, file, &scanner.strippable, opts);
    FileCommentOutcome {
        findings: scanner.findings,
        strippable_count: strip_count,
        modified,
        note,
    }
}

struct FileCommentScanner<'a> {
    file: &'a SourceFile,
    strippable: Vec<&'a RawComment>,
    findings: Vec<Finding>,
}

impl<'a> FileCommentScanner<'a> {
    fn inspect(&mut self, c: &'a RawComment, classified: &crate::classify::ClassifiedComment) {
        let mut span = Span::lines(&self.file.path, c.start_line, c.end_line);
        if let Some(sym) = &c.enclosing_symbol {
            span = span.with_symbol(sym.clone());
        }
        match classified.class {
            CommentClass::Keep => {}
            CommentClass::ApologySermon => {
                let msg = "MUST-RESHAPE: workaround/apology comment found";
                let hint = "Refactor the underlying function/type or encode this constraint as a type/test, then delete the comment.";
                self.findings.push(
                    Finding::new("CK_CMT_APOLOGY", Blade::Comments, Severity::Warning, span)
                        .with_advice(msg, hint)
                        .with_impact(65.0),
                );
            }
            CommentClass::Narration
            | CommentClass::Banner
            | CommentClass::Corpse
            | CommentClass::AiResidue => {
                self.strippable.push(c);
                let f = strippable_comment_finding(
                    classified.class,
                    &classified.reason,
                    span.with_bytes(c.start_byte, c.end_byte),
                );
                self.findings.push(f);
            }
        }
    }
}

fn strippable_comment_finding(class: CommentClass, reason: &str, span: Span) -> Finding {
    let rule = match class {
        CommentClass::Narration => "CK_CMT_NARRATION",
        CommentClass::Banner => "CK_CMT_BANNER",
        CommentClass::Corpse => "CK_CMT_CORPSE",
        CommentClass::AiResidue => "CK_CMT_AI_RESIDUE",
        _ => "CK_CMT_SLOP",
    };
    let sev = if class == CommentClass::Corpse {
        Severity::Warning
    } else {
        Severity::Info
    };
    Finding::new(rule, Blade::Comments, sev, span)
        .with_advice(
            format!("strippable comment: {reason}"),
            "Run `codeknife comments --strip --write` to remove safely.",
        )
        .with_impact(25.0)
}

fn push_suppression_findings(file: &SourceFile, findings: &mut Vec<Finding>) {
    for sup in file
        .suppressions
        .iter()
        .filter(|sup| !(file.is_test_file && sup.marker == "@ts-expect-error"))
    {
        let sev = if sup.kind == SuppressionKind::Safety {
            Severity::Warning
        } else {
            Severity::Info
        };
        let mut span = Span::lines(&file.path, sup.line, sup.line);
        if let Some(sym) = &sup.enclosing_symbol {
            span = span.with_symbol(sym.clone());
        }
        findings.push(
            Finding::new("CK_CMT_SUPPRESSION", Blade::Comments, sev, span)
                .with_advice(
                    format!("MUST-RESHAPE: `{}` lint/type suppression", sup.marker),
                    "Fix the underlying type or lint warning instead of suppressing it.",
                )
                .with_impact(if sup.kind == SuppressionKind::Safety {
                    70.0
                } else {
                    35.0
                }),
        );
    }
}

fn maybe_strip_file(
    model: &CodeModel,
    file: &SourceFile,
    strippable: &[&RawComment],
    opts: CommentsOptions,
) -> (usize, Option<String>) {
    if !opts.strip || !opts.write || strippable.is_empty() {
        return (0, None);
    }
    let edits = plan_strip_edits(&file.path, &file.source, strippable);
    match apply_edits_verified(file.language, &file.path, &file.source, &edits) {
        Ok(updated) => {
            if std::fs::write(model.root.join(&file.path), updated).is_ok() {
                (1, None)
            } else {
                (0, None)
            }
        }
        Err(err) => (0, Some(err)),
    }
}

fn aggregate_outcomes(per_file: Vec<FileCommentOutcome>, opts: CommentsOptions) -> CommentsResult {
    let mut res = CommentsResult::default();
    for out in per_file {
        res.findings.extend(out.findings);
        res.strippable_count += out.strippable_count;
        res.files_modified += out.modified;
        if let Some(note) = out.note {
            res.notes.push(note);
        }
    }
    if opts.strip && !opts.write && res.strippable_count > 0 {
        res.notes.push(format!(
            "dry-run: {} strippable comment(s) detected; pass `--write` to apply edits",
            res.strippable_count
        ));
    } else if opts.strip && opts.write {
        res.notes.push(format!(
            "applied verified comment stripping to {} file(s)",
            res.files_modified
        ));
    }
    res
}

#[cfg(test)]
mod tests {
    use super::*;
    use codeknife_lang::build_code_model;
    use tempfile::TempDir;

    #[test]
    fn strips_slop_and_preserves_keep_list_with_valid_ast() {
        let dir = TempDir::new().unwrap();
        let src = r#"// SPDX-License-Identifier: MIT
// ========= HELPERS =========
// Step 1: Added as requested
// fn old_dead() { let x = 1; }
pub fn add(a: i32, b: i32) -> i32 {
    // increment and return
    let sum = a + b;
    // workaround: keep this for now
    sum
}
"#;
        std::fs::create_dir_all(dir.path().join("src")).unwrap();
        std::fs::write(
            dir.path().join("Cargo.toml"),
            "[package]\nname=\"t\"\nversion=\"0.1.0\"\n",
        )
        .unwrap();
        std::fs::write(dir.path().join("src/lib.rs"), src).unwrap();

        let cfg = Config::default();
        let model = build_code_model(dir.path(), &cfg).unwrap();

        let dry = analyze(
            &model,
            &cfg,
            None,
            CommentsOptions {
                strip: true,
                write: false,
                strip_pub_docs: false,
            },
        )
        .unwrap();
        assert_eq!(dry.files_modified, 0);
        assert!(dry.findings.iter().any(|f| f.rule == "CK_CMT_BANNER"));
        assert!(dry.findings.iter().any(|f| f.rule == "CK_CMT_CORPSE"));
        assert!(dry.findings.iter().any(|f| f.rule == "CK_CMT_APOLOGY"));

        let applied = analyze(
            &model,
            &cfg,
            None,
            CommentsOptions {
                strip: true,
                write: true,
                strip_pub_docs: false,
            },
        )
        .unwrap();
        assert_eq!(applied.files_modified, 1);

        let after = std::fs::read_to_string(dir.path().join("src/lib.rs")).unwrap();
        assert!(after.contains("SPDX-License-Identifier: MIT"));
        assert!(
            after.contains("workaround: keep this for now"),
            "apology sermons must NOT be silently deleted"
        );
        assert!(!after.contains("HELPERS"));
        assert!(!after.contains("old_dead"));
        assert!(!after.contains("Added as requested"));
        let reparsed = codeknife_lang::parse_source(
            codeknife_core::model::Language::Rust,
            "src/lib.rs",
            &after,
        )
        .unwrap();
        assert!(!reparsed.root_node().has_error());
    }

    #[test]
    fn preserves_regular_inline_comments_and_prose_examples() {
        let dir = TempDir::new().unwrap();
        std::fs::create_dir_all(dir.path().join("pkg")).unwrap();
        std::fs::write(dir.path().join("go.mod"), "module example.com/c\ngo 1.22\n").unwrap();
        std::fs::write(
            dir.path().join("pkg/main.go"),
            r#"package main
func main() {
    // The HTTP Server
    _ = 1
    // e.g. Server{Addr: "localhost:8080"} or fn()
    _ = 2
}
"#,
        )
        .unwrap();

        let cfg = Config::default();
        let model = build_code_model(dir.path(), &cfg).unwrap();
        let res = analyze(&model, &cfg, None, CommentsOptions::default()).unwrap();
        assert!(
            !res.findings
                .iter()
                .any(|f| f.rule == "CK_CMT_AI_RESIDUE" || f.rule == "CK_CMT_CORPSE"),
            "unexpected false slop findings: {:?}",
            res.findings
        );
    }
    #[test]
    fn protects_ai_residue_final_line_inside_prose_block() {
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("py")).unwrap();
        std::fs::write(
            root.join("py/mock.py"),
            "# Allow handler...\n# If it is, then ... to actually\n# return the result.\ndef handler():\n    return 1\n",
        )
        .unwrap();
        let model = build_code_model(root, &Config::default()).unwrap();
        let res = analyze(&model, &Config::default(), None, CommentsOptions::default()).unwrap();
        assert!(
            !res.findings.iter().any(|f| f.location.file == "py/mock.py"),
            "prose block must stay intact: {:?}",
            res.findings
        );
    }

    #[test]
    fn protects_doctests_prose_blocks_and_test_ts_expect_error() {
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("py")).unwrap();
        std::fs::write(
            root.join("py/client.py"),
            "# Lazily import 'netrc'.\n# There's no need to import it eagerly.\n# >>> client.base_url\ndef client():\n    return 1\n",
        )
        .unwrap();
        std::fs::create_dir_all(root.join("ts")).unwrap();
        std::fs::write(
            root.join("ts/types.test.ts"),
            "test('types', () => {\n  // @ts-expect-error intentionally invalid\n  const x: number = 'no';\n});\n",
        )
        .unwrap();
        std::fs::write(
            root.join("ts/prod.ts"),
            "export const x = 1;\n// @ts-expect-error intentionally invalid\nexport const y: number = 'no';\n",
        )
        .unwrap();

        let cfg = Config::default();
        let model = build_code_model(root, &cfg).unwrap();
        let res = analyze(&model, &cfg, None, CommentsOptions::default()).unwrap();
        assert!(
            !res.findings
                .iter()
                .any(|f| f.location.file == "py/client.py"),
            "prose/doctest block must stay intact: {:?}",
            res.findings
        );
        assert!(
            !res.findings.iter().any(|f| {
                f.rule == "CK_CMT_SUPPRESSION" && f.location.file == "ts/types.test.ts"
            }),
            "test @ts-expect-error must be accepted: {:?}",
            res.findings
        );
        assert!(
            res.findings
                .iter()
                .any(|f| { f.rule == "CK_CMT_SUPPRESSION" && f.location.file == "ts/prod.ts" })
        );
    }
}
