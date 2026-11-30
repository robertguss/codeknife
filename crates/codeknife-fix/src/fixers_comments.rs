//! Safe noise comment and residue stripping fixer via `codeknife-comments`.

use codeknife_comments::classify::{CommentClass, FileClassifyRequest, classify_file_comments};
use codeknife_comments::strip::plan_strip_edits;
use codeknife_core::config::Config;
use codeknife_core::model::{CodeModel, RawComment};

use crate::patch::{FixPatch, FixSafety};

/// Plans safe comment-stripping patches for noise comments across `model`.
#[must_use]
pub fn plan_comment_fixes(model: &CodeModel, cfg: &Config) -> Vec<FixPatch> {
    let mut patches = Vec::new();
    for file in &model.files {
        let classes = classify_file_comments(&FileClassifyRequest {
            comments: &file.comments,
            lang: file.language,
            path: &file.path,
            cfg,
            strip_pub_docs: false,
        });
        let strippable: Vec<&RawComment> = file
            .comments
            .iter()
            .zip(classes.iter())
            .filter(|(_, class)| is_safe_strippable(class.class))
            .map(|(c, _)| c)
            .collect();
        if strippable.is_empty() {
            continue;
        }
        let edits = plan_strip_edits(&file.path, &file.source, &strippable);
        if edits.is_empty() {
            continue;
        }
        patches.push(FixPatch {
            id: format!("cmt:{}", file.path),
            rule: "CK_CMT_STRIP".into(),
            description: format!(
                "Remove {} strippable comment(s) in {}",
                strippable.len(),
                file.path
            ),
            safety: FixSafety::Safe,
            edits,
        });
    }
    patches
}

fn is_safe_strippable(class: CommentClass) -> bool {
    matches!(
        class,
        CommentClass::Narration
            | CommentClass::Banner
            | CommentClass::Corpse
            | CommentClass::AiResidue
    )
}
