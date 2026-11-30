//! AST-diff clone parameterization recipes for `CK_CLONE_BLOCK` and `CK_CLONE_REINVENTED_HELPER`.

use std::collections::HashSet;

use codeknife_core::finding::{Finding, RelatedSpan};
use codeknife_core::model::{CodeModel, Item};

use crate::recipe_types::{CloneDiffParam, CloneRefactorRecipe};
use crate::recipes_clone_ast::diff_ast_copies;

struct CopySpan {
    file: String,
    start_line: usize,
    end_line: usize,
    label: String,
    fn_name: Option<String>,
    params: HashSet<String>,
}

/// Computes an AST-diff parameterization recipe for a clone finding when peer copies exist.
pub(crate) fn build_clone_recipe(
    model: &CodeModel,
    finding: &Finding,
) -> Option<CloneRefactorRecipe> {
    if !matches!(
        finding.rule.as_str(),
        "CK_CLONE_BLOCK" | "CK_CLONE_REINVENTED_HELPER"
    ) || finding.evidence.is_empty()
    {
        return None;
    }
    let primary = resolve_primary_copy(model, finding);
    let peers = resolve_peer_copies(model, finding, &primary);
    let mut param_names = primary.params.clone();
    param_names.extend(peers[0].params.iter().cloned());
    let decl_pair = (primary.fn_name.as_deref(), peers[0].fn_name.as_deref());
    let (shared_pct, diverging_params, renamed_locals) = diff_ast_copies(
        model,
        (&primary.file, (primary.start_line, primary.end_line)),
        (&peers[0].file, (peers[0].start_line, peers[0].end_line)),
        (&param_names, decl_pair),
    )?;
    let suggested_signature = build_signature(&diverging_params);
    let copies = std::iter::once(primary.label)
        .chain(peers.into_iter().map(|p| p.label))
        .collect();
    Some(CloneRefactorRecipe {
        copies,
        shared_structure_pct: shared_pct,
        diverging_params,
        renamed_locals,
        suggested_signature,
    })
}

fn resolve_peer_copies(model: &CodeModel, finding: &Finding, primary: &CopySpan) -> Vec<CopySpan> {
    let primary_len = primary.end_line.saturating_sub(primary.start_line) + 1;
    finding
        .evidence
        .iter()
        .take(3)
        .map(|ev| resolve_peer_copy(model, ev, primary_len))
        .collect()
}

fn resolve_primary_copy(model: &CodeModel, finding: &Finding) -> CopySpan {
    let loc = &finding.location;
    let item = find_matching_item(model, &loc.file, loc.start_line, loc.symbol.as_deref());
    let sym = loc
        .symbol
        .as_deref()
        .or_else(|| item.map(|i| i.qual_name.as_str()))
        .unwrap_or("block");
    CopySpan {
        file: loc.file.clone(),
        start_line: loc.start_line,
        end_line: loc.end_line.max(loc.start_line),
        label: format!("{}:{}-{} ({sym})", loc.file, loc.start_line, loc.end_line),
        fn_name: item.map(|i| i.name.clone()),
        params: item_param_names(item),
    }
}

fn resolve_peer_copy(model: &CodeModel, ev: &RelatedSpan, fallback_len: usize) -> CopySpan {
    let item = find_matching_item(model, &ev.file, ev.line, None);
    let (start_line, end_line, sym) = match item {
        Some(it) => (it.start_line, it.end_line, it.qual_name.as_str()),
        None => {
            let lines = parse_line_count(&ev.label).unwrap_or(fallback_len).max(1);
            (
                ev.line,
                ev.line + lines.saturating_sub(1),
                ev.label.as_str(),
            )
        }
    };
    CopySpan {
        file: ev.file.clone(),
        start_line,
        end_line,
        label: format!("{}:{start_line}-{end_line} ({sym})", ev.file),
        fn_name: item.map(|i| i.name.clone()),
        params: item_param_names(item),
    }
}

fn find_matching_item<'a>(
    model: &'a CodeModel,
    file: &str,
    line: usize,
    sym: Option<&str>,
) -> Option<&'a Item> {
    let &fid = model.files_by_path.get(file)?;
    if let Some(name) = sym
        && let Some(it) = model
            .items
            .iter()
            .find(|i| i.file == fid && (i.qual_name == name || i.name == name))
    {
        return Some(it);
    }
    model
        .items
        .iter()
        .find(|i| i.file == fid && i.start_line == line)
        .or_else(|| {
            model
                .items
                .iter()
                .find(|i| i.file == fid && line >= i.start_line && line <= i.end_line)
        })
}

fn item_param_names(item: Option<&Item>) -> HashSet<String> {
    item.map(|i| i.params.iter().map(|p| p.name.clone()).collect())
        .unwrap_or_default()
}

fn parse_line_count(label: &str) -> Option<usize> {
    let (_, rest) = label.split_once('(')?;
    let num = rest.split_whitespace().next()?;
    num.parse().ok()
}

fn build_signature(params: &[CloneDiffParam]) -> String {
    if params.is_empty() {
        return "Unify into one shared helper (identical logic after renaming locals); no extra parameters needed.".into();
    }
    let list = params
        .iter()
        .map(|p| format!("{} ({})", p.suggested_name, p.values.join(" | ")))
        .collect::<Vec<_>>()
        .join(", ");
    format!("Extract shared helper taking extra parameter(s): {list}")
}
