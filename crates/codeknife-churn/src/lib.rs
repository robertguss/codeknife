//! Blade 9: Pure-Rust git forensics via `gix` (hotspots, temporal coupling, thrash, bloat velocity).

mod metrics;

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use anyhow::Result;
use chrono::Utc;
use codeknife_core::config::Config;
use codeknife_core::finding::Finding;
use codeknife_core::git::{CommitTouch, GitContext, GitHistory, HistoryWindow};
use codeknife_core::model::{CodeModel, ItemKind};

use self::metrics::{
    CouplingInputs, FileChurnCtx, emit_file_churn_findings, emit_temporal_coupling,
};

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

#[derive(Default)]
struct ChurnCounts {
    file_commits: HashMap<String, usize>,
    file_recent_7d: HashMap<String, usize>,
    pair_counts: HashMap<(String, String), usize>,
}

/// Runs pure-Rust git churn, hotspot, temporal coupling, and thrash analysis.
pub fn analyze(
    model: &CodeModel,
    cfg: &Config,
    changed_files: Option<&BTreeSet<String>>,
    opts: &ChurnOptions,
) -> Result<ChurnResult> {
    let mut res = ChurnResult::default();
    let Some(history) = load_git_history(model, opts.days.max(1), &mut res.notes)? else {
        return Ok(res);
    };
    let counts = tally_history(model, &history);
    let scope = ChurnScope {
        model,
        cfg,
        changed_files,
        days: opts.days.max(1),
    };
    populate_file_stats(&scope, (&history, &counts), &mut res);
    emit_temporal_coupling(
        &CouplingInputs {
            model,
            cfg,
            changed_files,
            file_commits: &counts.file_commits,
            pair_counts: &counts.pair_counts,
            days: scope.days,
        },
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

struct ChurnScope<'a> {
    model: &'a CodeModel,
    cfg: &'a Config,
    changed_files: Option<&'a BTreeSet<String>>,
    days: u32,
}

fn load_git_history(
    model: &CodeModel,
    days: u32,
    notes: &mut Vec<String>,
) -> Result<Option<GitHistory>> {
    let Some(git) = GitContext::discover(&model.root)? else {
        notes.push("no git repository found; skipping churn forensics".into());
        return Ok(None);
    };
    let known: HashSet<&str> = model.files_by_path.keys().map(String::as_str).collect();
    let Some(history) = git.scan_history(&known, build_window(days))? else {
        notes.push("git HEAD has no commits yet; skipping churn forensics".into());
        return Ok(None);
    };
    record_scan_notes(&history, days, notes);
    Ok(Some(history))
}

fn build_window(days: u32) -> HistoryWindow {
    let now_secs = Utc::now().timestamp();
    HistoryWindow {
        cutoff_secs: now_secs - i64::from(days) * 86_400,
        recent_7d_secs: now_secs - 7 * 86_400,
        max_commits: MAX_COMMITS_SCANNED,
    }
}

fn record_scan_notes(history: &GitHistory, days: u32, notes: &mut Vec<String>) {
    if history.hit_cap {
        notes.push(format!(
            "churn walk capped at {MAX_COMMITS_SCANNED} commits within {days}d window"
        ));
    }
    notes.push(format!(
        "analyzed {} commit(s) over the last {days} day(s)",
        history.commits_scanned
    ));
}

fn tally_history(model: &CodeModel, history: &GitHistory) -> ChurnCounts {
    let mut counts = ChurnCounts::default();
    for CommitTouch {
        touched,
        is_recent_7d,
    } in &history.commits
    {
        for path in touched {
            *counts.file_commits.entry(path.clone()).or_insert(0) += 1;
            if *is_recent_7d {
                *counts.file_recent_7d.entry(path.clone()).or_insert(0) += 1;
            }
        }
        if touched.len() >= 2 && touched.len() <= MAX_COUPLE_COMMIT_FILES {
            record_pairs(model, touched, &mut counts.pair_counts);
        }
    }
    counts
}

struct HistoryLookup<'a> {
    complexity_by_file: &'a HashMap<String, (usize, usize)>,
    history: &'a GitHistory,
    counts: &'a ChurnCounts,
}

fn populate_file_stats(
    scope: &ChurnScope<'_>,
    (history, counts): (&GitHistory, &ChurnCounts),
    res: &mut ChurnResult,
) {
    let complexity_by_file = compute_file_complexity(scope.model);
    let lookup = HistoryLookup {
        complexity_by_file: &complexity_by_file,
        history,
        counts,
    };
    for file in &scope.model.files {
        record_file_churn(scope, file, &lookup, res);
    }
}

fn record_file_churn(
    scope: &ChurnScope<'_>,
    file: &codeknife_core::model::SourceFile,
    lookup: &HistoryLookup<'_>,
    res: &mut ChurnResult,
) {
    let (stat, max_fn_cog, earliest_old) = build_file_stat(file, lookup);
    if stat.commits > 0 {
        res.commit_counts.insert(file.path.clone(), stat.commits);
    }
    if !file.is_test_file && scope.changed_files.is_none_or(|f| f.contains(&file.path)) {
        let ctx = FileChurnCtx {
            cfg: scope.cfg,
            file,
            commits: stat.commits,
            recent_7d: stat.recent_7d_commits,
            comp_sum: stat.complexity_sum,
            max_fn_cog,
            score: stat.hotspot_score,
            growth: stat.growth_lines,
            earliest_old_lines: earliest_old.unwrap_or(0),
            commits_scanned: lookup.history.commits_scanned,
            days: scope.days,
        };
        emit_file_churn_findings(&ctx, &mut res.findings);
    }
    res.file_stats.push(stat);
}

fn build_file_stat(
    file: &codeknife_core::model::SourceFile,
    lookup: &HistoryLookup<'_>,
) -> (FileChurn, usize, Option<usize>) {
    let commits = lookup
        .counts
        .file_commits
        .get(&file.path)
        .copied()
        .unwrap_or(0);
    let recent_7d = lookup
        .counts
        .file_recent_7d
        .get(&file.path)
        .copied()
        .unwrap_or(0);
    let (comp_sum, max_fn_cog) = lookup
        .complexity_by_file
        .get(&file.path)
        .copied()
        .unwrap_or((1, 0));
    let score = (commits as f64) * (comp_sum as f64);
    let earliest_old = lookup.history.earliest_blob_lines.get(&file.path).copied();
    let growth = earliest_old.map_or(0, |old| file.total_lines as isize - old as isize);
    let stat = FileChurn {
        path: file.path.clone(),
        commits,
        recent_7d_commits: recent_7d,
        complexity_sum: comp_sum,
        hotspot_score: score,
        growth_lines: growth,
    };
    (stat, max_fn_cog, earliest_old)
}

fn record_pairs(
    model: &CodeModel,
    touched: &BTreeSet<String>,
    pair_counts: &mut HashMap<(String, String), usize>,
) {
    let list: Vec<&String> = touched.iter().collect();
    for i in 0..list.len() {
        for j in (i + 1)..list.len() {
            if !is_expected_pair(model, list[i], list[j]) {
                *pair_counts
                    .entry((list[i].clone(), list[j].clone()))
                    .or_insert(0) += 1;
            }
        }
    }
}

/// Suppresses expected co-changes such as implementation <-> its own test file.
fn is_expected_pair(model: &CodeModel, a: &str, b: &str) -> bool {
    let (Some(&fa), Some(&fb)) = (model.files_by_path.get(a), model.files_by_path.get(b)) else {
        return true;
    };
    model.file(fa).is_test_file != model.file(fb).is_test_file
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
