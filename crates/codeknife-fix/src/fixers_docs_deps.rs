//! Broken relative Markdown link auto-fix and aggressive unused-dependency pruning.

use std::collections::HashMap;
use std::path::{Component, Path, PathBuf};

use codeknife_core::finding::{Finding, TextEdit};
use codeknife_core::model::CodeModel;
use codeknife_deps::{DepsOptions, analyze as analyze_deps};
use codeknife_docs::{DocsOptions, analyze as analyze_docs};

use crate::patch::{FixPatch, FixSafety, line_byte_offset};

/// Plans safe Markdown link fixes and aggressive unused-dependency removals.
#[must_use]
pub fn plan_doc_and_dep_fixes(model: &CodeModel, aggressive: bool) -> Vec<FixPatch> {
    let mut patches = Vec::new();
    collect_markdown_link_fixes(model, &mut patches);
    if aggressive {
        collect_unused_dep_fixes(model, &mut patches);
    }
    patches
}

fn collect_markdown_link_fixes(model: &CodeModel, out: &mut Vec<FixPatch>) {
    let Ok(findings) = analyze_docs(model, None, &DocsOptions::default()) else {
        return;
    };
    let index = index_repo_basenames(model);
    let mut cache: HashMap<String, String> = HashMap::new();
    for f in findings
        .into_iter()
        .filter(|f| f.rule == "CK_DOC_DEAD_PATH")
    {
        let Some(target) = f.location.symbol.as_deref() else {
            continue;
        };
        if let Some(patch) = build_md_link_patch((&model.root, &index), &mut cache, &f, target) {
            out.push(patch);
        }
    }
}

fn index_repo_basenames(model: &CodeModel) -> HashMap<String, Vec<PathBuf>> {
    let mut by_name: HashMap<String, Vec<PathBuf>> = HashMap::new();
    for file in &model.files {
        let abs = model.root.join(&file.path);
        if let Some(bn) = abs.file_name().and_then(|s| s.to_str()) {
            by_name.entry(bn.to_string()).or_default().push(abs);
        }
    }
    by_name
}

fn build_md_link_patch(
    (root, index): (&Path, &HashMap<String, Vec<PathBuf>>),
    cache: &mut HashMap<String, String>,
    finding: &Finding,
    target: &str,
) -> Option<FixPatch> {
    let clean = target.split('#').next().unwrap_or(target);
    let bn = Path::new(clean).file_name()?.to_str()?;
    let matches = index.get(bn)?;
    if matches.len() != 1 {
        return None;
    }
    let md_rel = &finding.location.file;
    if !cache.contains_key(md_rel) {
        cache.insert(
            md_rel.clone(),
            std::fs::read_to_string(root.join(md_rel)).ok()?,
        );
    }
    let md_src = cache.get(md_rel)?;
    let new_rel = relative_path(root.join(md_rel).parent()?, &matches[0]);
    let (start_byte, end_byte) = find_link_byte_span(md_src, finding.location.start_line, target)?;
    Some(FixPatch {
        id: format!("doc:{}:{}:{target}", md_rel, finding.location.start_line),
        rule: "CK_DOC_DEAD_PATH".into(),
        description: format!("Rewrite broken link `{target}` -> `{new_rel}` in {md_rel}"),
        safety: FixSafety::Safe,
        edits: vec![TextEdit {
            file: md_rel.clone(),
            start_byte,
            end_byte,
            replacement: new_rel,
        }],
    })
}

fn find_link_byte_span(src: &str, line_1: usize, target: &str) -> Option<(usize, usize)> {
    let ln_start = line_byte_offset(src, line_1)?;
    let line_len = src[ln_start..].find('\n').unwrap_or(src.len() - ln_start);
    let rel_pos = src[ln_start..ln_start + line_len].find(&format!("({target})"))?;
    let start_byte = ln_start + rel_pos + 1;
    Some((start_byte, start_byte + target.len()))
}

fn relative_path(from_dir: &Path, to_file: &Path) -> String {
    let from_c: Vec<Component<'_>> = from_dir.components().collect();
    let to_c: Vec<Component<'_>> = to_file.components().collect();
    let common = from_c
        .iter()
        .zip(to_c.iter())
        .take_while(|(a, b)| a == b)
        .count();
    let mut parts: Vec<String> = vec!["..".into(); from_c.len() - common];
    for comp in &to_c[common..] {
        parts.push(comp.as_os_str().to_string_lossy().into_owned());
    }
    if parts.is_empty() {
        ".".into()
    } else {
        parts.join("/")
    }
}

fn collect_unused_dep_fixes(model: &CodeModel, out: &mut Vec<FixPatch>) {
    let Ok(res) = analyze_deps(model, None, &DepsOptions::default()) else {
        return;
    };
    let mut cache: HashMap<String, String> = HashMap::new();
    for f in res
        .findings
        .into_iter()
        .filter(|f| f.rule == "CK_DEP_UNUSED")
    {
        let Some(pkg) = f.location.symbol.as_deref() else {
            continue;
        };
        let rel = &f.location.file;
        if !cache.contains_key(rel)
            && let Ok(txt) = std::fs::read_to_string(model.root.join(rel))
        {
            cache.insert(rel.clone(), txt);
        }
        let Some(raw) = cache.get(rel) else {
            continue;
        };
        if let Some(edits) = build_dep_removal_edits(rel, raw, f.location.start_line, pkg) {
            out.push(FixPatch {
                id: format!("dep:{rel}:{pkg}"),
                rule: "CK_DEP_UNUSED".into(),
                description: format!("Remove unused dependency `{pkg}` from {rel}"),
                safety: FixSafety::Aggressive,
                edits,
            });
        }
    }
}

fn build_dep_removal_edits(
    rel: &str,
    raw: &str,
    line_1: usize,
    pkg: &str,
) -> Option<Vec<TextEdit>> {
    if rel.ends_with("Cargo.toml") {
        return cargo_dep_removal_edit(rel, raw, line_1, pkg).map(|e| vec![e]);
    }
    if rel.ends_with("package.json") {
        return pkg_json_dep_removal_edits(rel, raw, line_1, pkg);
    }
    None
}

fn cargo_dep_removal_edit(rel: &str, raw: &str, line_1: usize, pkg: &str) -> Option<TextEdit> {
    let lines = line_spans(raw);
    let idx = line_1.checked_sub(1)?;
    let &(start_b, end_b, line) = lines.get(idx)?;
    let section = lines[..=idx]
        .iter()
        .rev()
        .find_map(|&(_, _, l)| l.trim().strip_prefix('[').and_then(|r| r.strip_suffix(']')))
        .unwrap_or("");
    if section != "dependencies" {
        return None;
    }
    let key = line.split_once('=')?.0.trim().trim_matches('"');
    let opens = line.matches('{').count();
    let closes = line.matches('}').count();
    (key == pkg && opens == closes).then(|| TextEdit {
        file: rel.to_string(),
        start_byte: start_b,
        end_byte: end_b,
        replacement: String::new(),
    })
}

fn pkg_json_dep_removal_edits(
    rel: &str,
    raw: &str,
    line_1: usize,
    pkg: &str,
) -> Option<Vec<TextEdit>> {
    let lines = line_spans(raw);
    let idx = line_1.checked_sub(1)?;
    let &(start_b, end_b, line) = lines.get(idx)?;
    if !line.trim().starts_with(&format!("\"{pkg}\"")) {
        return None;
    }
    let mut edits = vec![TextEdit {
        file: rel.to_string(),
        start_byte: start_b,
        end_byte: end_b,
        replacement: String::new(),
    }];
    let removed_had_comma = line.trim_end().ends_with(',');
    if !removed_had_comma && idx > 0 {
        let (prev_s, prev_e, prev_line) = lines[idx - 1];
        if let Some(comma_rel) = prev_line.rfind(',')
            && !prev_line[..comma_rel].trim().ends_with(['{', '['])
        {
            edits.insert(
                0,
                TextEdit {
                    file: rel.to_string(),
                    start_byte: prev_s + comma_rel,
                    end_byte: prev_s + comma_rel + 1,
                    replacement: String::new(),
                },
            );
            let _ = prev_e;
        }
    }
    Some(edits)
}

fn line_spans(raw: &str) -> Vec<(usize, usize, &str)> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    for chunk in raw.split_inclusive('\n') {
        out.push((pos, pos + chunk.len(), chunk));
        pos += chunk.len();
    }
    out
}
