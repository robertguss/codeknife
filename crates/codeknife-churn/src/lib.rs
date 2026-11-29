//! Blade 9: Pure-Rust git forensics via `gix` (hotspots, temporal coupling, thrash, bloat velocity).

use std::collections::{BTreeMap, BTreeSet, HashMap};

use anyhow::Result;
use chrono::Utc;
use codeknife_core::config::{Config, Strictness};
use codeknife_core::finding::{AsciiPicture, Blade, Finding, RelatedSpan, Severity, Span};
use codeknife_core::git::GitContext;
use codeknife_core::model::{CodeModel, ItemKind};
use gix::revision::walk::{CommitTimeOrder, Sorting};

const MAX_COMMITS_SCANNED: usize = 2_000;
const MAX_COUPLE_COMMIT_FILES: usize = 35;

#[derive(Debug, Clone)]
pub struct ChurnOptions {
    pub days: u32,
}

impl Default for ChurnOptions {
    fn default() -> Self {
        Self { days: 90 }
    }
}

#[derive(Debug, Clone)]
pub struct FileChurn {
    pub path: String,
    pub commits: usize,
    pub recent_7d_commits: usize,
    pub complexity_sum: usize,
    pub hotspot_score: f64,
    pub growth_lines: isize,
}

#[derive(Debug, Clone, Default)]
pub struct ChurnResult {
    pub findings: Vec<Finding>,
    pub file_stats: Vec<FileChurn>,
    pub commit_counts: BTreeMap<String, usize>,
    pub notes: Vec<String>,
}

/// Runs pure-Rust git churn, hotspot, temporal coupling, and thrash analysis.
pub fn analyze(
    model: &CodeModel,
    cfg: &Config,
    changed_files: Option<&BTreeSet<String>>,
    opts: &ChurnOptions,
) -> Result<ChurnResult> {
    let mut res = ChurnResult::default();
    let Some(git) = GitContext::discover(&model.root)? else {
        res.notes
            .push("no git repository found; skipping churn forensics".into());
        return Ok(res);
    };

    let repo = git.repo();
    let Ok(head_id) = repo.head_id() else {
        res.notes
            .push("git HEAD has no commits yet; skipping churn forensics".into());
        return Ok(res);
    };
    let head_id = head_id.detach();

    let days = opts.days.max(1);
    let now_secs = Utc::now().timestamp();
    let cutoff_secs = now_secs - i64::from(days) * 86_400;
    let recent_7d_secs = now_secs - 7 * 86_400;

    let mut file_commits: HashMap<String, usize> = HashMap::new();
    let mut file_recent_7d: HashMap<String, usize> = HashMap::new();
    let mut earliest_blob_lines: HashMap<String, usize> = HashMap::new();
    let mut pair_counts: HashMap<(String, String), usize> = HashMap::new();

    let walk = repo
        .rev_walk([head_id])
        .sorting(Sorting::ByCommitTimeCutoff {
            order: CommitTimeOrder::NewestFirst,
            seconds: cutoff_secs,
        })
        .all()?;

    let mut commits_scanned = 0usize;
    let mut hit_cap = false;
    for entry in walk {
        let Ok(info) = entry else {
            continue;
        };
        if commits_scanned >= MAX_COMMITS_SCANNED {
            hit_cap = true;
            break;
        }
        let Ok(commit) = info.object() else {
            continue;
        };
        let Ok(time) = commit.time() else {
            continue;
        };
        if time.seconds < cutoff_secs {
            continue;
        }
        commits_scanned += 1;

        let parent_ids: Vec<_> = commit.parent_ids().collect();
        // Skip multi-parent merge commits so feature-branch commits are not double-counted.
        if parent_ids.len() > 1 {
            continue;
        }

        let Ok(commit_tree) = commit.tree() else {
            continue;
        };
        let base_tree = if let Some(pid) = parent_ids.first() {
            let Ok(pobj) = pid.object() else {
                continue;
            };
            let Ok(pcommit) = pobj.into_commit().tree() else {
                continue;
            };
            pcommit
        } else {
            repo.empty_tree()
        };

        let touched =
            collect_commit_model_paths(model, &base_tree, &commit_tree, &mut earliest_blob_lines);
        let is_recent_7d = time.seconds >= recent_7d_secs;
        for path in &touched {
            *file_commits.entry(path.clone()).or_insert(0) += 1;
            if is_recent_7d {
                *file_recent_7d.entry(path.clone()).or_insert(0) += 1;
            }
        }

        if touched.len() >= 2 && touched.len() <= MAX_COUPLE_COMMIT_FILES {
            record_pairs(model, &touched, &mut pair_counts);
        }
    }

    if hit_cap {
        res.notes.push(format!(
            "churn walk capped at {MAX_COMMITS_SCANNED} commits within {days}d window"
        ));
    }
    res.notes.push(format!(
        "analyzed {commits_scanned} commit(s) over the last {days} day(s)"
    ));

    let complexity_by_file = compute_file_complexity(model);
    for file in &model.files {
        let commits = file_commits.get(&file.path).copied().unwrap_or(0);
        if commits > 0 {
            res.commit_counts.insert(file.path.clone(), commits);
        }
        let recent_7d = file_recent_7d.get(&file.path).copied().unwrap_or(0);
        let (comp_sum, max_fn_cog) = complexity_by_file
            .get(&file.path)
            .copied()
            .unwrap_or((1, 0));
        let score = (commits as f64) * (comp_sum as f64);
        let growth = earliest_blob_lines
            .get(&file.path)
            .map(|old| file.total_lines as isize - *old as isize)
            .unwrap_or(0);

        res.file_stats.push(FileChurn {
            path: file.path.clone(),
            commits,
            recent_7d_commits: recent_7d,
            complexity_sum: comp_sum,
            hotspot_score: score,
            growth_lines: growth,
        });

        if file.is_test_file {
            continue;
        }
        if let Some(filter) = changed_files
            && !filter.contains(&file.path)
        {
            continue;
        }

        emit_hotspot_and_thrash(
            FileChurnCtx {
                cfg,
                file,
                commits,
                recent_7d,
                comp_sum,
                max_fn_cog,
                score,
                growth,
                days,
            },
            &mut res.findings,
        );
    }

    emit_temporal_coupling(
        model,
        cfg,
        changed_files,
        &file_commits,
        &pair_counts,
        days,
        &mut res.findings,
    );

    res.file_stats.sort_by(|a, b| {
        b.hotspot_score
            .partial_cmp(&a.hotspot_score)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.path.cmp(&b.path))
    });

    Ok(res)
}

fn collect_commit_model_paths(
    model: &CodeModel,
    base_tree: &gix::Tree<'_>,
    commit_tree: &gix::Tree<'_>,
    earliest_blob_lines: &mut HashMap<String, usize>,
) -> BTreeSet<String> {
    let mut touched = BTreeSet::new();
    let Ok(mut changes) = base_tree.changes() else {
        return touched;
    };
    let _ = changes.for_each_to_obtain_tree(commit_tree, |change| {
        let rel = String::from_utf8_lossy(change.location().as_ref()).replace('\\', "/");
        if model.files_by_path.contains_key(&rel) {
            // Walk runs newest -> oldest, so overwriting captures the oldest seen line count in window.
            if let Ok(Some(entry)) = commit_tree.lookup_entry_by_path(&rel)
                && let Ok(blob) = entry.object()
                && !blob.data.contains(&0)
            {
                let lines = String::from_utf8_lossy(&blob.data).lines().count();
                earliest_blob_lines.insert(rel.clone(), lines);
            }
            touched.insert(rel);
        }
        Ok::<_, gix::Error>(std::ops::ControlFlow::Continue(()))
    });
    touched
}

fn record_pairs(
    model: &CodeModel,
    touched: &BTreeSet<String>,
    pair_counts: &mut HashMap<(String, String), usize>,
) {
    let list: Vec<&String> = touched.iter().collect();
    for i in 0..list.len() {
        for j in (i + 1)..list.len() {
            let a = list[i];
            let b = list[j];
            if is_expected_pair(model, a, b) {
                continue;
            }
            *pair_counts.entry((a.clone(), b.clone())).or_insert(0) += 1;
        }
    }
}

/// Suppresses expected co-changes such as implementation <-> its own test file.
fn is_expected_pair(model: &CodeModel, a: &str, b: &str) -> bool {
    let Some(&fa) = model.files_by_path.get(a) else {
        return true;
    };
    let Some(&fb) = model.files_by_path.get(b) else {
        return true;
    };
    let file_a = model.file(fa);
    let file_b = model.file(fb);
    if file_a.is_test_file != file_b.is_test_file {
        return true;
    }
    false
}

fn compute_file_complexity(model: &CodeModel) -> HashMap<String, (usize, usize)> {
    let mut map: HashMap<String, (usize, usize)> = HashMap::new();
    for item in &model.items {
        if !matches!(
            item.kind,
            ItemKind::Function | ItemKind::Method | ItemKind::Test
        ) {
            continue;
        }
        let file = model.file(item.file);
        let entry = map.entry(file.path.clone()).or_insert((0, 0));
        let c = item.metrics.cognitive.max(item.metrics.cyclomatic);
        entry.0 += c;
        entry.1 = entry.1.max(item.metrics.cognitive);
    }
    for (sum, _) in map.values_mut() {
        if *sum == 0 {
            *sum = 1;
        }
    }
    map
}

struct FileChurnCtx<'a> {
    cfg: &'a Config,
    file: &'a codeknife_core::model::SourceFile,
    commits: usize,
    recent_7d: usize,
    comp_sum: usize,
    max_fn_cog: usize,
    score: f64,
    growth: isize,
    days: u32,
}

fn emit_hotspot_and_thrash(ctx: FileChurnCtx<'_>, findings: &mut Vec<Finding>) {
    let FileChurnCtx {
        cfg,
        file,
        commits,
        recent_7d,
        comp_sum,
        max_fn_cog,
        score,
        growth,
        days,
    } = ctx;
    let hotspot_min_commits = cfg.thresholds.thrash_min_edits.max(4);
    if commits >= hotspot_min_commits && comp_sum >= 20 && score >= 100.0 {
        let severity = if commits >= 6
            && (max_fn_cog > cfg.thresholds.max_cognitive_complexity || score >= 240.0)
        {
            Severity::Warning
        } else {
            Severity::Info
        };
        findings.push(
            Finding::new(
                "CK_CHURN_HOTSPOT",
                Blade::Churn,
                severity,
                Span::lines(&file.path, 1, file.total_lines.max(1)),
                format!(
                    "Complexity × Churn hotspot: {} touched {} times in {}d with complexity sum {} (score {:.0})",
                    file.path, commits, days, comp_sum, score
                ),
                "Decompose the most volatile functions and cover branches before further feature edits.",
            )
            .with_impact(if severity == Severity::Warning { 78.0 } else { 42.0 })
            .with_metric(score)
            .with_picture(AsciiPicture::Bar {
                label: "hotspot".into(),
                length: (score as usize / 10).clamp(1, 30),
                most: 30,
            }),
        );
    }

    let thrash_min = cfg.thresholds.thrash_min_edits.max(3);
    if recent_7d >= thrash_min {
        let severity = if recent_7d >= thrash_min + 2
            || (cfg.strictness == Strictness::Strict && recent_7d > thrash_min)
        {
            Severity::Warning
        } else {
            Severity::Info
        };
        findings.push(
            Finding::new(
                "CK_CHURN_THRASH",
                Blade::Churn,
                severity,
                Span::lines(&file.path, 1, file.total_lines.max(1)),
                format!(
                    "Commit thrash: {} modified {} times in the last 7 days (threshold {})",
                    file.path, recent_7d, thrash_min
                ),
                "Stabilize the module interface and verify behavior with focused tests before editing again.",
            )
            .with_impact(if severity == Severity::Warning { 72.0 } else { 35.0 })
            .with_metric(recent_7d as f64),
        );
    }

    if growth >= 200 && file.total_lines >= cfg.thresholds.warn_file_lines {
        findings.push(
            Finding::new(
                "CK_CHURN_BLOAT_VELOCITY",
                Blade::Churn,
                Severity::Warning,
                Span::lines(&file.path, 1, file.total_lines.max(1)),
                format!(
                    "Rapid file growth: {} grew by +{} lines in {}d (now {} lines)",
                    file.path, growth, days, file.total_lines
                ),
                "Split newly added responsibilities into cohesive submodules before reaching the hard file cap.",
            )
            .with_impact(68.0)
            .with_metric(growth as f64),
        );
    }
}

fn emit_temporal_coupling(
    model: &CodeModel,
    cfg: &Config,
    changed_files: Option<&BTreeSet<String>>,
    file_commits: &HashMap<String, usize>,
    pair_counts: &HashMap<(String, String), usize>,
    days: u32,
    findings: &mut Vec<Finding>,
) {
    let min_together = cfg.thresholds.temporal_coupling_min_commits.max(3);
    let min_ratio = cfg.thresholds.temporal_coupling_ratio;

    let mut coupled: Vec<(&String, &String, usize, f64)> = Vec::new();
    for ((a, b), &together) in pair_counts {
        if together < min_together {
            continue;
        }
        if let Some(filter) = changed_files
            && !filter.contains(a)
            && !filter.contains(b)
        {
            continue;
        }
        let ca = file_commits.get(a).copied().unwrap_or(together);
        let cb = file_commits.get(b).copied().unwrap_or(together);
        let denom = ca.max(cb).max(1) as f64;
        let ratio = (together as f64) / denom;
        if ratio >= min_ratio {
            coupled.push((a, b, together, ratio));
        }
    }

    coupled.sort_by(|x, y| {
        y.3.partial_cmp(&x.3)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| x.0.cmp(y.0))
    });

    for (a, b, together, ratio) in coupled.into_iter().take(15) {
        let same_dir = a.rsplit_once('/').map(|(d, _)| d) == b.rsplit_once('/').map(|(d, _)| d);
        let severity = if !same_dir && together >= min_together + 2 && ratio >= 0.75 {
            Severity::Warning
        } else {
            Severity::Info
        };
        let end_line = model
            .files_by_path
            .get(a)
            .map(|&fid| model.file(fid).total_lines.max(1))
            .unwrap_or(1);
        findings.push(
            Finding::new(
                "CK_CHURN_TEMPORAL_COUPLING",
                Blade::Churn,
                severity,
                Span::lines(a, 1, end_line),
                format!(
                    "Temporal coupling: {} and {} changed together in {} of commits ({:.0}% over {}d)",
                    a,
                    b,
                    together,
                    ratio * 100.0,
                    days
                ),
                "Consider co-locating shared logic behind one boundary so changes do not require synchronized edits.",
            )
            .with_impact(if severity == Severity::Warning { 66.0 } else { 38.0 })
            .with_metric(ratio * 100.0)
            .with_evidence(vec![RelatedSpan {
                file: b.clone(),
                line: 1,
                label: format!("co-changed {together} times"),
            }]),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use codeknife_lang::build_code_model;
    use std::process::Command;
    use tempfile::TempDir;

    fn git(root: &std::path::Path, args: &[&str]) {
        let out = Command::new("git")
            .args(args)
            .current_dir(root)
            .env("GIT_AUTHOR_NAME", "Test")
            .env("GIT_AUTHOR_EMAIL", "test@example.com")
            .env("GIT_COMMITTER_NAME", "Test")
            .env("GIT_COMMITTER_EMAIL", "test@example.com")
            .output()
            .expect("git must run");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    }

    #[test]
    fn detects_hotspot_thrash_and_temporal_coupling_in_git_history() {
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        git(root, &["init", "-b", "main"]);

        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(
            root.join("Cargo.toml"),
            "[package]\nname = \"churndemo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();

        for round in 1..=6 {
            std::fs::write(
                root.join("src/engine.rs"),
                format!(
                    "pub fn compute_{round}(x: i32, y: i32, z: i32) -> i32 {{\n\
                     \tif x > 0 {{\n\
                     \t\tif y > 0 {{\n\
                     \t\t\tif z > 0 {{\n\
                     \t\t\t\treturn x + y + z + {round};\n\
                     \t\t\t}} else if z < -10 {{\n\
                     \t\t\t\treturn x - y;\n\
                     \t\t\t}}\n\
                     \t\t}} else if y < -5 {{\n\
                     \t\t\treturn x * 2;\n\
                     \t\t}}\n\
                     \t}} else if x < -5 {{\n\
                     \t\tfor i in 0..10 {{\n\
                     \t\t\tif i % 2 == 0 {{ return i; }}\n\
                     \t\t}}\n\
                     \t}}\n\
                     \tlet mut acc = 0;\n\
                     \tfor j in 0..5 {{\n\
                     \t\tif j > 2 && x > 1 {{ acc += j; }}\n\
                     \t}}\n\
                     \tacc + {round}\n\
                     }}\n\
                     pub fn aux_{round}(a: i32) -> i32 {{\n\
                     \tif a > 1 {{ if a > 2 {{ return a + 1; }} }}\n\
                     \ta + {round}\n\
                     }}\n"
                ),
            )
            .unwrap();
            std::fs::write(
                root.join("src/partner.rs"),
                format!("pub fn schema_v{round}() -> usize {{ {round} }}\n"),
            )
            .unwrap();
            git(root, &["add", "."]);
            git(root, &["commit", "-m", &format!("round {round}")]);
        }

        let cfg = Config::default();
        let model = build_code_model(root, &cfg).unwrap();
        let res = analyze(&model, &cfg, None, &ChurnOptions { days: 30 }).unwrap();

        assert_eq!(res.commit_counts.get("src/engine.rs").copied(), Some(6));
        assert!(res.findings.iter().any(|f| f.rule == "CK_CHURN_THRASH"));
        assert!(
            res.findings
                .iter()
                .any(|f| f.rule == "CK_CHURN_TEMPORAL_COUPLING")
        );
        assert!(res.findings.iter().any(|f| f.rule == "CK_CHURN_HOTSPOT"));
    }
}
