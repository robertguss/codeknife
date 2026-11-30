//! Transactional multi-file PatchSet engine with syntax validation and bisect-and-rollback verification.

use std::collections::{BTreeSet, HashMap};
use std::path::Path;
use std::process::Command;

use anyhow::{Context, Result};
use codeknife_core::finding::TextEdit;
use codeknife_core::walker::detect_language;
use codeknife_lang::parse_source;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FixSafety {
    Safe,
    Aggressive,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FixPatch {
    pub id: String,
    pub rule: String,
    pub description: String,
    pub safety: FixSafety,
    pub edits: Vec<TextEdit>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RevertedPatch {
    pub id: String,
    pub rule: String,
    pub description: String,
    pub reason: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ApplyOutcome {
    pub applied: Vec<FixPatch>,
    pub skipped_conflicts: usize,
    pub reverted: Vec<RevertedPatch>,
    pub files_modified: Vec<String>,
}

/// Auto-detects the fastest native compilation or test verification command for `root`.
#[must_use]
pub fn detect_verify_command(root: &Path) -> Option<String> {
    if root.join("Cargo.toml").is_file() {
        return Some("cargo check --workspace --all-targets".into());
    }
    if root.join("tsconfig.json").is_file() {
        return Some("npx tsc --noEmit".into());
    }
    if root.join("package.json").is_file() {
        return Some("npm test".into());
    }
    if root.join("go.mod").is_file() {
        return Some("go test ./...".into());
    }
    if root.join("pyproject.toml").is_file() || root.join("pytest.ini").is_file() {
        return Some("pytest -q".into());
    }
    None
}

/// Applies non-conflicting patches with AST/JSON syntax guards and optional verify bisect-rollback.
pub fn apply_patches_transactional(
    root: &Path,
    patches: Vec<FixPatch>,
    write: bool,
    verify_cmd: Option<&str>,
) -> Result<ApplyOutcome> {
    let (selected, skipped_conflicts) = select_non_conflicting(patches);
    let originals = load_originals(root, &selected)?;
    let mut reverted = Vec::new();
    let valid = filter_syntax_valid(&originals, selected, &mut reverted);

    if !write {
        let files_modified = collect_patch_files(&valid);
        return Ok(ApplyOutcome {
            applied: valid,
            skipped_conflicts,
            reverted,
            files_modified,
        });
    }

    let kept = commit_with_optional_verify(root, &originals, (valid, verify_cmd), &mut reverted)?;
    let files_modified = collect_patch_files(&kept);
    Ok(ApplyOutcome {
        applied: kept,
        skipped_conflicts,
        reverted,
        files_modified,
    })
}

fn select_non_conflicting(patches: Vec<FixPatch>) -> (Vec<FixPatch>, usize) {
    let mut occupied: HashMap<String, Vec<(usize, usize)>> = HashMap::new();
    let mut chosen = Vec::new();
    let mut skipped = 0usize;
    for patch in patches {
        if patch.edits.is_empty() || patch_overlaps(&patch.edits, &occupied) {
            if !patch.edits.is_empty() {
                skipped += 1;
            }
            continue;
        }
        for e in &patch.edits {
            occupied
                .entry(e.file.clone())
                .or_default()
                .push((e.start_byte, e.end_byte));
        }
        chosen.push(patch);
    }
    (chosen, skipped)
}

fn patch_overlaps(edits: &[TextEdit], occupied: &HashMap<String, Vec<(usize, usize)>>) -> bool {
    edits.iter().any(|e| {
        occupied.get(&e.file).is_some_and(|spans| {
            spans
                .iter()
                .any(|&(s, end)| spans_overlap((e.start_byte, e.end_byte), (s, end)))
        })
    })
}

fn spans_overlap((a0, a1): (usize, usize), (b0, b1): (usize, usize)) -> bool {
    if a0 == a1 && b0 == b1 {
        a0 == b0
    } else {
        a0 < b1 && b0 < a1
    }
}

fn load_originals(root: &Path, patches: &[FixPatch]) -> Result<HashMap<String, String>> {
    let mut map = HashMap::new();
    for file in collect_patch_files(patches) {
        let abs = root.join(&file);
        if abs.is_file() {
            let content = std::fs::read_to_string(&abs)
                .with_context(|| format!("reading {}", abs.display()))?;
            map.insert(file, content);
        }
    }
    Ok(map)
}

fn filter_syntax_valid(
    originals: &HashMap<String, String>,
    patches: Vec<FixPatch>,
    reverted: &mut Vec<RevertedPatch>,
) -> Vec<FixPatch> {
    let mut kept = Vec::new();
    for patch in patches {
        if let Some(reason) = validate_patch_syntax(originals, &kept, &patch) {
            reverted.push(RevertedPatch {
                id: patch.id,
                rule: patch.rule,
                description: patch.description,
                reason,
            });
        } else {
            kept.push(patch);
        }
    }
    kept
}

fn validate_patch_syntax(
    originals: &HashMap<String, String>,
    prior: &[FixPatch],
    candidate: &FixPatch,
) -> Option<String> {
    let touched: BTreeSet<&str> = candidate.edits.iter().map(|e| e.file.as_str()).collect();
    for rel in touched {
        let orig = originals.get(rel)?;
        let mut combined: Vec<&TextEdit> = prior
            .iter()
            .chain(std::iter::once(candidate))
            .flat_map(|p| p.edits.iter())
            .filter(|e| e.file == rel)
            .collect();
        combined.sort_by_key(|e| (e.start_byte, e.end_byte));
        let updated = apply_edits_in_memory(orig, &combined);
        if introduced_syntax_error(rel, orig, &updated) {
            return Some(format!("syntax error detected in {rel} after edit"));
        }
    }
    None
}

fn introduced_syntax_error(rel_path: &str, orig: &str, updated: &str) -> bool {
    if rel_path.ends_with(".json") {
        let orig_ok = serde_json::from_str::<serde_json::Value>(orig).is_ok();
        let new_ok = serde_json::from_str::<serde_json::Value>(updated).is_ok();
        return orig_ok && !new_ok;
    }
    let Some(lang) = detect_language(Path::new(rel_path)) else {
        return false;
    };
    let orig_had_err = parse_source(lang, rel_path, orig).is_none_or(|t| t.root_node().has_error());
    let new_has_err =
        parse_source(lang, rel_path, updated).is_none_or(|t| t.root_node().has_error());
    !orig_had_err && new_has_err
}

fn commit_with_optional_verify(
    root: &Path,
    originals: &HashMap<String, String>,
    (valid, verify_cmd): (Vec<FixPatch>, Option<&str>),
    reverted: &mut Vec<RevertedPatch>,
) -> Result<Vec<FixPatch>> {
    if valid.is_empty() {
        return Ok(valid);
    }
    write_patch_subset(root, originals, &valid)?;
    let Some(cmd) = verify_cmd else {
        return Ok(valid);
    };
    if run_verify_cmd(root, cmd).is_ok() {
        return Ok(valid);
    }
    let mut kept = Vec::new();
    bisect_subset(root, originals, (&valid, cmd), (&mut kept, reverted))?;
    write_patch_subset(root, originals, &kept)?;
    Ok(kept)
}

fn bisect_subset(
    root: &Path,
    originals: &HashMap<String, String>,
    (slice, cmd): (&[FixPatch], &str),
    (kept, reverted): (&mut Vec<FixPatch>, &mut Vec<RevertedPatch>),
) -> Result<()> {
    if slice.is_empty() {
        return Ok(());
    }
    if slice.len() == 1 {
        return test_single_patch(root, originals, (&slice[0], cmd), (kept, reverted));
    }
    if !kept.is_empty() {
        let mut candidate = kept.clone();
        candidate.extend_from_slice(slice);
        write_patch_subset(root, originals, &candidate)?;
        if run_verify_cmd(root, cmd).is_ok() {
            kept.extend_from_slice(slice);
            return Ok(());
        }
    }
    let mid = slice.len() / 2;
    bisect_subset(root, originals, (&slice[..mid], cmd), (kept, reverted))?;
    bisect_subset(root, originals, (&slice[mid..], cmd), (kept, reverted))
}

fn test_single_patch(
    root: &Path,
    originals: &HashMap<String, String>,
    (patch, cmd): (&FixPatch, &str),
    (kept, reverted): (&mut Vec<FixPatch>, &mut Vec<RevertedPatch>),
) -> Result<()> {
    let mut candidate = kept.clone();
    candidate.push(patch.clone());
    write_patch_subset(root, originals, &candidate)?;
    match run_verify_cmd(root, cmd) {
        Ok(()) => kept.push(patch.clone()),
        Err(reason) => reverted.push(RevertedPatch {
            id: patch.id.clone(),
            rule: patch.rule.clone(),
            description: patch.description.clone(),
            reason,
        }),
    }
    Ok(())
}

fn write_patch_subset(
    root: &Path,
    originals: &HashMap<String, String>,
    patches: &[FixPatch],
) -> Result<()> {
    for (rel, orig) in originals {
        let mut edits: Vec<&TextEdit> = patches
            .iter()
            .flat_map(|p| p.edits.iter())
            .filter(|e| e.file == *rel)
            .collect();
        edits.sort_by_key(|e| (e.start_byte, e.end_byte));
        let text = if edits.is_empty() {
            orig.clone()
        } else {
            apply_edits_in_memory(orig, &edits)
        };
        let abs = root.join(rel);
        std::fs::write(&abs, text).with_context(|| format!("writing {}", abs.display()))?;
    }
    Ok(())
}

pub(crate) fn apply_edits_in_memory(orig: &str, sorted_edits: &[&TextEdit]) -> String {
    let mut out = orig.to_string();
    for e in sorted_edits.iter().rev() {
        if e.end_byte <= out.len() && e.start_byte <= e.end_byte {
            out.replace_range(e.start_byte..e.end_byte, &e.replacement);
        }
    }
    out
}

pub(crate) fn line_byte_offset(src: &str, line_1: usize) -> Option<usize> {
    if line_1 <= 1 {
        return Some(0);
    }
    let mut cur = 1usize;
    for (idx, b) in src.bytes().enumerate() {
        if b == b'\n' {
            cur += 1;
            if cur == line_1 {
                return Some(idx + 1);
            }
        }
    }
    None
}

pub(crate) fn run_shell_cmd(root: &Path, cmd: &str) -> std::io::Result<std::process::Output> {
    let mut proc_cmd = Command::new("sh");
    proc_cmd.arg("-c").arg(cmd).current_dir(root);
    proc_cmd.output()
}

fn run_verify_cmd(root: &Path, cmd: &str) -> std::result::Result<(), String> {
    let out = run_shell_cmd(root, cmd)
        .map_err(|e| format!("failed to launch verify command `{cmd}`: {e}"))?;
    if out.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&out.stderr);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let detail = if stderr.trim().is_empty() {
        stdout.trim()
    } else {
        stderr.trim()
    };
    let tail: String = detail
        .lines()
        .rev()
        .take(3)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect::<Vec<_>>()
        .join(" | ");
    Err(format!(
        "verify `{cmd}` failed: {}",
        tail.chars().take(200).collect::<String>()
    ))
}

fn collect_patch_files(patches: &[FixPatch]) -> Vec<String> {
    let set: BTreeSet<String> = patches
        .iter()
        .flat_map(|p| p.edits.iter().map(|e| e.file.clone()))
        .collect();
    set.into_iter().collect()
}
