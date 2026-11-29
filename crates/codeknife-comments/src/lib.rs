//! Blade 1: Deterministic Comment & Suppression Reaper (`codeknife comments`).

pub mod classify;
pub mod strip;

use std::collections::BTreeSet;

use anyhow::Result;
use codeknife_core::config::Config;
use codeknife_core::finding::{Blade, Finding, Severity, Span};
use codeknife_core::model::{CodeModel, SuppressionKind};
use rayon::prelude::*;

use crate::classify::{CommentClass, classify_comment};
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
    let per_file: Vec<(Vec<Finding>, usize, usize, Option<String>)> = model
        .files
        .par_iter()
        .filter(|f| changed_files.is_none_or(|s| s.contains(&f.path)))
        .map(|file| {
            let mut findings = Vec::new();
            let mut strippable_comments = Vec::new();

            for c in &file.comments {
                let classified = classify_comment(c, file.language, &file.path, cfg, opts.strip_pub_docs);
                match classified.class {
                    CommentClass::Keep => {}
                    CommentClass::ApologySermon => {
                        let mut span = Span::lines(&file.path, c.start_line, c.end_line);
                        if let Some(sym) = &c.enclosing_symbol {
                            span = span.with_symbol(sym.clone());
                        }
                        findings.push(
                            Finding::new(
                                "CK_CMT_APOLOGY",
                                Blade::Comments,
                                Severity::Warning,
                                span,
                                "MUST-RESHAPE: workaround/apology comment found",
                                "Refactor the underlying function/type or encode this constraint as a type/test, then delete the comment.",
                            )
                            .with_impact(65.0),
                        );
                    }
                    CommentClass::Narration
                    | CommentClass::Banner
                    | CommentClass::Corpse
                    | CommentClass::AiResidue => {
                        let rule = match classified.class {
                            CommentClass::Narration => "CK_CMT_NARRATION",
                            CommentClass::Banner => "CK_CMT_BANNER",
                            CommentClass::Corpse => "CK_CMT_CORPSE",
                            CommentClass::AiResidue => "CK_CMT_AI_RESIDUE",
                            _ => "CK_CMT_SLOP",
                        };
                        let sev = if classified.class == CommentClass::Corpse {
                            Severity::Warning
                        } else {
                            Severity::Info
                        };
                        let mut span = Span::lines(&file.path, c.start_line, c.end_line)
                            .with_bytes(c.start_byte, c.end_byte);
                        if let Some(sym) = &c.enclosing_symbol {
                            span = span.with_symbol(sym.clone());
                        }
                        strippable_comments.push(c);
                        findings.push(
                            Finding::new(
                                rule,
                                Blade::Comments,
                                sev,
                                span,
                                format!("strippable comment: {}", classified.reason),
                                "Run `codeknife comments --strip --write` to remove safely.",
                            )
                            .with_impact(25.0),
                        );
                    }
                }
            }

            // Escalate inline lint/type suppressions into MUST-RESHAPE triage dossier.
            for sup in &file.suppressions {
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
                    Finding::new(
                        "CK_CMT_SUPPRESSION",
                        Blade::Comments,
                        sev,
                        span,
                        format!("MUST-RESHAPE: `{}` lint/type suppression", sup.marker),
                        "Fix the underlying type or lint warning instead of suppressing it.",
                    )
                    .with_impact(if sup.kind == SuppressionKind::Safety { 70.0 } else { 35.0 }),
                );
            }

            let strip_count = strippable_comments.len();
            let mut modified = 0usize;
            let mut note = None;

            if opts.strip && !strippable_comments.is_empty() {
                let edits = plan_strip_edits(&file.path, &file.source, &strippable_comments);
                if opts.write {
                    match apply_edits_verified(file.language, &file.path, &file.source, &edits) {
                        Ok(updated) => {
                            let abs = model.root.join(&file.path);
                            if std::fs::write(&abs, updated).is_ok() {
                                modified = 1;
                            }
                        }
                        Err(err) => {
                            note = Some(err);
                        }
                    }
                }
            }

            (findings, strip_count, modified, note)
        })
        .collect();

    let mut res = CommentsResult::default();
    for (f, sc, m, n) in per_file {
        res.findings.extend(f);
        res.strippable_count += sc;
        res.files_modified += m;
        if let Some(note) = n {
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

    Ok(res)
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
}
