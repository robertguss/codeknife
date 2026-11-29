//! Pure-Rust git inspection via `gix` (`--changed`, `--since <ref>`, blob reads, and line-diff ranges).

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use anyhow::Result;
use gix::bstr::BString;

#[derive(Debug, Clone)]
pub struct ChangedFile {
    pub path: String,
    pub added_or_modified_lines: Vec<(usize, usize)>,
}

/// Discovers the git repository containing `path`, if any.
pub struct GitContext {
    pub workdir: PathBuf,
    repo: gix::Repository,
}

impl GitContext {
    /// Opens git repo at or above `path`, returning `Ok(None)` when outside a git repo.
    pub fn discover(path: &Path) -> Result<Option<Self>> {
        let Ok(repo) = gix::discover(path) else {
            return Ok(None);
        };
        let workdir = repo
            .workdir()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| path.to_path_buf());
        Ok(Some(Self { workdir, repo }))
    }

    #[must_use]
    pub fn repo(&self) -> &gix::Repository {
        &self.repo
    }

    /// Reads UTF-8 text of `rel_path` from `rev` (e.g., `"HEAD"` or `"main"`), returning `None` if absent or binary.
    pub fn read_file_at_rev(&self, rev: &str, rel_path: &str) -> Result<Option<String>> {
        let Ok(id) = self.repo.rev_parse_single(rev) else {
            return Ok(None);
        };
        let Ok(obj) = id.object() else {
            return Ok(None);
        };
        let Ok(tree) = obj.peel_to_tree() else {
            return Ok(None);
        };
        let Ok(Some(entry)) = tree.lookup_entry_by_path(rel_path) else {
            return Ok(None);
        };
        let Ok(blob) = entry.object() else {
            return Ok(None);
        };
        if blob.data.contains(&0) {
            return Ok(None);
        }
        Ok(Some(String::from_utf8_lossy(&blob.data).into_owned()))
    }

    /// Resolves a sensible base ref (`--since` value, or `HEAD`, or `main`, or `origin/main`).
    #[must_use]
    pub fn resolve_base_ref(&self, requested: Option<&str>) -> Option<String> {
        if let Some(r) = requested {
            if self.repo.rev_parse_single(r).is_ok() {
                return Some(r.to_string());
            }
            return None;
        }
        for candidate in ["HEAD", "main", "master", "origin/main"] {
            if self.repo.rev_parse_single(candidate).is_ok() {
                return Some(candidate.to_string());
            }
        }
        None
    }

    /// Collects changed working-tree files + files differing from `since_ref` (if provided).
    pub fn changed_files(&self, since_ref: Option<&str>) -> Result<BTreeMap<String, ChangedFile>> {
        let mut paths = BTreeSet::new();

        // 1. Working tree, index, and HEAD->index changes via gix status.
        if let Ok(platform) = self.repo.status(gix::progress::Discard)
            && let Ok(iter) = platform
                .untracked_files(gix::status::UntrackedFiles::Files)
                .into_iter(Vec::<BString>::new())
        {
            for item in iter.flatten() {
                let rel = String::from_utf8_lossy(item.location().as_ref()).replace('\\', "/");
                if !rel.is_empty() {
                    paths.insert(rel);
                }
            }
        }

        // 2. If comparing against an explicit base ref (e.g. `origin/main`), include committed branch changes.
        let compare_rev = since_ref.map(str::to_string);

        if let Some(ref rev) = compare_rev
            && let (Ok(base_id), Ok(head_tree)) = (
                self.repo.rev_parse_single(rev.as_str()),
                self.repo.head_tree(),
            )
            && let Ok(base_tree) = base_id.object().and_then(|o| o.peel_to_tree())
            && let Ok(mut changes) = base_tree.changes()
        {
            let _ = changes.for_each_to_obtain_tree(&head_tree, |change| {
                let rel = String::from_utf8_lossy(change.location().as_ref()).replace('\\', "/");
                if !rel.is_empty() {
                    paths.insert(rel);
                }
                Ok::<_, gix::Error>(std::ops::ControlFlow::Continue(()))
            });
        }

        let base_rev = compare_rev.or_else(|| self.resolve_base_ref(None));
        let mut out = BTreeMap::new();
        for path in paths {
            let full = self.workdir.join(&path);
            if !full.is_file() {
                continue;
            }
            let Ok(new_text) = std::fs::read_to_string(&full) else {
                continue;
            };
            let old_text = match &base_rev {
                Some(rev) => self.read_file_at_rev(rev, &path)?.unwrap_or_default(),
                None => String::new(),
            };
            let ranges = diff_changed_line_ranges(&old_text, &new_text);
            out.insert(
                path.clone(),
                ChangedFile {
                    path,
                    added_or_modified_lines: ranges,
                },
            );
        }
        Ok(out)
    }
}

/// Computes 1-based inclusive `(start_line, end_line)` ranges of added/modified lines in `new_text`.
#[must_use]
pub fn diff_changed_line_ranges(old_text: &str, new_text: &str) -> Vec<(usize, usize)> {
    let new_lines: Vec<&str> = new_text.lines().collect();
    if new_lines.is_empty() {
        return Vec::new();
    }
    if old_text.is_empty() {
        return vec![(1, new_lines.len())];
    }
    let old_lines: Vec<&str> = old_text.lines().collect();

    // Trim common prefix & suffix for O(1) handling of unchanged regions on large files.
    let mut prefix = 0usize;
    while prefix < old_lines.len()
        && prefix < new_lines.len()
        && old_lines[prefix] == new_lines[prefix]
    {
        prefix += 1;
    }
    let mut suffix = 0usize;
    while prefix + suffix < old_lines.len()
        && prefix + suffix < new_lines.len()
        && old_lines[old_lines.len() - 1 - suffix] == new_lines[new_lines.len() - 1 - suffix]
    {
        suffix += 1;
    }

    let old_mid = &old_lines[prefix..old_lines.len() - suffix];
    let new_mid = &new_lines[prefix..new_lines.len() - suffix];
    if new_mid.is_empty() {
        return Vec::new();
    }

    // For huge middle diffs (>4000x4000 DP), mark the entire middle hunk safely without quadratic blowup.
    if old_mid.len().saturating_mul(new_mid.len()) > 4_000_000 {
        return vec![(prefix + 1, new_lines.len() - suffix)];
    }

    let m = old_mid.len();
    let n = new_mid.len();
    let mut dp = vec![0u32; (m + 1) * (n + 1)];
    let stride = n + 1;
    for i in (0..m).rev() {
        for j in (0..n).rev() {
            dp[i * stride + j] = if old_mid[i] == new_mid[j] {
                dp[(i + 1) * stride + (j + 1)] + 1
            } else {
                dp[(i + 1) * stride + j].max(dp[i * stride + (j + 1)])
            };
        }
    }

    let mut changed_lines = Vec::new();
    let (mut i, mut j) = (0usize, 0usize);
    while i < m && j < n {
        if old_mid[i] == new_mid[j] {
            i += 1;
            j += 1;
        } else if dp[(i + 1) * stride + j] >= dp[i * stride + (j + 1)] {
            i += 1;
        } else {
            changed_lines.push(prefix + j + 1);
            j += 1;
        }
    }
    while j < n {
        changed_lines.push(prefix + j + 1);
        j += 1;
    }

    collapse_ranges(&changed_lines)
}

fn collapse_ranges(lines: &[usize]) -> Vec<(usize, usize)> {
    let mut ranges: Vec<(usize, usize)> = Vec::new();
    for &line in lines {
        match ranges.last_mut() {
            Some((_, end)) if *end + 1 == line => *end = line,
            _ => ranges.push((line, line)),
        }
    }
    ranges
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn line_diff_identifies_modified_hunk() {
        let old = "a\nb\nc\nd\ne\n";
        let new = "a\nb\nX\nY\nd\ne\n";
        assert_eq!(diff_changed_line_ranges(old, new), vec![(3, 4)]);
    }

    #[test]
    fn line_diff_handles_new_file() {
        assert_eq!(diff_changed_line_ranges("", "one\ntwo\n"), vec![(1, 2)]);
    }
}
