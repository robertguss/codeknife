//! Pure-Rust git inspection via `gix` (`--changed`, `--since <ref>`, blob reads, and line-diff ranges).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};

use anyhow::Result;
use gix::bstr::BString;
use gix::revision::walk::{CommitTimeOrder, Sorting};

#[derive(Debug, Clone)]
pub struct ChangedFile {
    pub path: String,
    pub added_or_modified_lines: Vec<(usize, usize)>,
}

/// Time cutoff parameters controlling how much commit history `scan_history` walks.
#[derive(Debug, Clone, Copy)]
pub struct HistoryWindow {
    pub cutoff_secs: i64,
    pub recent_7d_secs: i64,
    pub max_commits: usize,
}

/// Model files touched by a single non-merge commit.
#[derive(Debug, Clone)]
pub struct CommitTouch {
    pub touched: BTreeSet<String>,
    pub is_recent_7d: bool,
}

/// Summary of git commit touches and oldest in-window blob line counts.
#[derive(Debug, Clone, Default)]
pub struct GitHistory {
    pub commits_scanned: usize,
    pub hit_cap: bool,
    pub commits: Vec<CommitTouch>,
    pub earliest_blob_lines: HashMap<String, usize>,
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

    /// Walks non-merge commit history within `window`, returning touched known paths and earliest line counts.
    pub fn scan_history(
        &self,
        known_paths: &HashSet<&str>,
        window: HistoryWindow,
    ) -> Result<Option<GitHistory>> {
        let Ok(head_id) = self.repo.head_id() else {
            return Ok(None);
        };
        let walk = self
            .repo
            .rev_walk([head_id.detach()])
            .sorting(Sorting::ByCommitTimeCutoff {
                order: CommitTimeOrder::NewestFirst,
                seconds: window.cutoff_secs,
            })
            .all()?;
        let mut hist = GitHistory::default();
        for entry in walk {
            let Some(secs) = self.commit_secs_if_valid(&entry, window.cutoff_secs) else {
                continue;
            };
            if hist.commits_scanned >= window.max_commits {
                hist.hit_cap = true;
                break;
            }
            let Ok(info) = entry else { continue };
            let Ok(commit) = info.object() else { continue };
            hist.commits_scanned += 1;
            if let Some(touched) =
                self.collect_commit_touch(&commit, known_paths, &mut hist.earliest_blob_lines)
            {
                hist.commits.push(CommitTouch {
                    touched,
                    is_recent_7d: secs >= window.recent_7d_secs,
                });
            }
        }
        Ok(Some(hist))
    }

    fn commit_secs_if_valid<E>(
        &self,
        entry: &std::result::Result<gix::revision::walk::Info<'_>, E>,
        cutoff_secs: i64,
    ) -> Option<i64> {
        let info = entry.as_ref().ok()?;
        let commit = info.object().ok()?;
        let time = commit.time().ok()?;
        (time.seconds >= cutoff_secs && commit.parent_ids().count() <= 1).then_some(time.seconds)
    }

    fn collect_commit_touch(
        &self,
        commit: &gix::Commit<'_>,
        known_paths: &HashSet<&str>,
        earliest_blob_lines: &mut HashMap<String, usize>,
    ) -> Option<BTreeSet<String>> {
        let commit_tree = commit.tree().ok()?;
        let base_tree = match commit.parent_ids().next() {
            Some(pid) => pid.object().ok()?.into_commit().tree().ok()?,
            None => self.repo.empty_tree(),
        };
        let mut changes = base_tree.changes().ok()?;
        let mut touched = BTreeSet::new();
        let _ = changes.for_each_to_obtain_tree(&commit_tree, |change| {
            let rel = String::from_utf8_lossy(change.location().as_ref()).replace('\\', "/");
            if known_paths.contains(rel.as_str()) {
                record_blob_lines(&commit_tree, &rel, earliest_blob_lines);
                touched.insert(rel);
            }
            Ok::<_, gix::Error>(std::ops::ControlFlow::Continue(()))
        });
        Some(touched)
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
        Ok((!blob.data.contains(&0)).then(|| String::from_utf8_lossy(&blob.data).into_owned()))
    }

    /// Reads `rel_path` (relative to `root`) at `rev`, scoping sub-directories inside `self.workdir`.
    pub fn read_file_in_scope(
        &self,
        root: &Path,
        rev: &str,
        rel_path: &str,
    ) -> Result<Option<String>> {
        let wd = self
            .workdir
            .canonicalize()
            .unwrap_or_else(|_| self.workdir.clone());
        let target = root.canonicalize().unwrap_or_else(|_| root.to_path_buf());
        let scoped = match target.strip_prefix(&wd) {
            Ok(pfx) if !pfx.as_os_str().is_empty() => format!(
                "{}/{}",
                pfx.to_string_lossy()
                    .replace('\\', "/")
                    .trim_end_matches('/'),
                rel_path
            ),
            _ => rel_path.to_string(),
        };
        self.read_file_at_rev(rev, &scoped)
    }

    /// Resolves a sensible base ref (`--since` value, or `HEAD`, or `main`, or `origin/main`).
    #[must_use]
    pub fn resolve_base_ref(&self, requested: Option<&str>) -> Option<String> {
        if let Some(r) = requested {
            return self.repo.rev_parse_single(r).is_ok().then(|| r.to_string());
        }
        ["HEAD", "main", "master", "origin/main"]
            .into_iter()
            .find(|c| self.repo.rev_parse_single(*c).is_ok())
            .map(str::to_string)
    }

    /// Returns the abbreviated 12-char SHA for `HEAD`, or `None` on an unborn repo.
    #[must_use]
    pub fn head_sha(&self) -> Option<String> {
        let id = self.repo.rev_parse_single("HEAD").ok()?;
        Some(id.to_string().chars().take(12).collect())
    }

    /// Collects changed working-tree files + files differing from `since_ref` (if provided).
    pub fn changed_files(&self, since_ref: Option<&str>) -> Result<BTreeMap<String, ChangedFile>> {
        let mut paths = self.collect_worktree_paths();
        if let Some(rev) = since_ref {
            self.collect_rev_diff_paths(rev, &mut paths);
        }
        let base_rev = since_ref
            .map(str::to_string)
            .or_else(|| self.resolve_base_ref(None));
        self.build_changed_map(paths, base_rev.as_deref())
    }

    fn collect_worktree_paths(&self) -> BTreeSet<String> {
        let mut paths = BTreeSet::new();
        let Ok(platform) = self.repo.status(gix::progress::Discard) else {
            return paths;
        };
        let Ok(iter) = platform
            .untracked_files(gix::status::UntrackedFiles::Files)
            .into_iter(Vec::<BString>::new())
        else {
            return paths;
        };
        for item in iter.flatten() {
            let rel = String::from_utf8_lossy(item.location().as_ref()).replace('\\', "/");
            if !rel.is_empty() {
                paths.insert(rel);
            }
        }
        paths
    }

    fn collect_rev_diff_paths(&self, rev: &str, paths: &mut BTreeSet<String>) {
        let (Ok(base_id), Ok(head_tree)) = (self.repo.rev_parse_single(rev), self.repo.head_tree())
        else {
            return;
        };
        let Ok(base_tree) = base_id.object().and_then(|o| o.peel_to_tree()) else {
            return;
        };
        let Ok(mut changes) = base_tree.changes() else {
            return;
        };
        let _ = changes.for_each_to_obtain_tree(&head_tree, |change| {
            let rel = String::from_utf8_lossy(change.location().as_ref()).replace('\\', "/");
            if !rel.is_empty() {
                paths.insert(rel);
            }
            Ok::<_, gix::Error>(std::ops::ControlFlow::Continue(()))
        });
    }

    fn build_changed_map(
        &self,
        paths: BTreeSet<String>,
        base_rev: Option<&str>,
    ) -> Result<BTreeMap<String, ChangedFile>> {
        let mut out = BTreeMap::new();
        for path in paths {
            let full = self.workdir.join(&path);
            if !full.is_file() {
                continue;
            }
            let Ok(new_text) = std::fs::read_to_string(&full) else {
                continue;
            };
            let old_text = match base_rev {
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

fn record_blob_lines(
    tree: &gix::Tree<'_>,
    rel: &str,
    earliest_blob_lines: &mut HashMap<String, usize>,
) {
    if let Ok(Some(entry)) = tree.lookup_entry_by_path(rel)
        && let Ok(blob) = entry.object()
        && !blob.data.contains(&0)
    {
        let lines = String::from_utf8_lossy(&blob.data).lines().count();
        earliest_blob_lines.insert(rel.to_string(), lines);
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
    let (prefix, suffix) = common_affixes(&old_lines, &new_lines);
    let old_mid = &old_lines[prefix..old_lines.len() - suffix];
    let new_mid = &new_lines[prefix..new_lines.len() - suffix];
    if new_mid.is_empty() {
        return Vec::new();
    }
    if old_mid.len().saturating_mul(new_mid.len()) > 4_000_000 {
        return vec![(prefix + 1, new_lines.len() - suffix)];
    }
    let changed = trace_lcs_changed_lines(old_mid, new_mid, prefix);
    collapse_ranges(&changed)
}

fn common_affixes(old_lines: &[&str], new_lines: &[&str]) -> (usize, usize) {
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
    (prefix, suffix)
}

fn trace_lcs_changed_lines(old_mid: &[&str], new_mid: &[&str], prefix: usize) -> Vec<usize> {
    let (m, n) = (old_mid.len(), new_mid.len());
    let stride = n + 1;
    let mut dp = vec![0u32; (m + 1) * stride];
    for i in (0..m).rev() {
        for j in (0..n).rev() {
            dp[i * stride + j] = if old_mid[i] == new_mid[j] {
                dp[(i + 1) * stride + (j + 1)] + 1
            } else {
                dp[(i + 1) * stride + j].max(dp[i * stride + (j + 1)])
            };
        }
    }
    extract_diff_indices(old_mid, new_mid, &dp, prefix)
}

fn extract_diff_indices(
    old_mid: &[&str],
    new_mid: &[&str],
    dp: &[u32],
    prefix: usize,
) -> Vec<usize> {
    let (m, n) = (old_mid.len(), new_mid.len());
    let stride = n + 1;
    let mut changed = Vec::new();
    let (mut i, mut j) = (0usize, 0usize);
    while i < m && j < n {
        if old_mid[i] == new_mid[j] {
            i += 1;
            j += 1;
        } else if dp[(i + 1) * stride + j] >= dp[i * stride + (j + 1)] {
            i += 1;
        } else {
            changed.push(prefix + j + 1);
            j += 1;
        }
    }
    while j < n {
        changed.push(prefix + j + 1);
        j += 1;
    }
    changed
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
