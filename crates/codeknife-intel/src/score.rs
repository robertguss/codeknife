//! 0–100 Repository Health Scorecard, letter grading, and `.codeknife/history.jsonl` trend tracking.

use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use codeknife_core::finding::{Blade, Finding, Severity};
use codeknife_core::ir::{IR_DIR, MetricsIr};
use serde::{Deserialize, Serialize};

pub const HISTORY_FILE: &str = ".codeknife/history.jsonl";

const PILLAR_SPECS: &[(&str, f32)] = &[
    ("Architecture", 0.25),
    ("Security", 0.25),
    ("Reliability", 0.15),
    ("Dead & Deps", 0.10),
    ("Testing", 0.15),
    ("Docs & Churn", 0.10),
];

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PillarScore {
    pub name: String,
    pub weight: f32,
    pub score: f32,
    pub findings: usize,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HistoryEntry {
    pub timestamp: String,
    pub git_sha: Option<String>,
    pub overall: f32,
    pub grade: String,
    pub files: usize,
    pub errors: usize,
    pub warnings: usize,
    pub infos: usize,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScoreReport {
    pub overall: f32,
    pub grade: String,
    pub delta: Option<f32>,
    pub sparkline: String,
    pub pillars: Vec<PillarScore>,
    pub files_scanned: usize,
    pub code_lines: usize,
    pub errors: usize,
    pub warnings: usize,
    pub infos: usize,
    pub history: Vec<HistoryEntry>,
    pub recorded: bool,
}

#[derive(Default, Clone, Copy)]
struct PillarAcc {
    findings: usize,
    errors: usize,
    points: f32,
}

/// Computes a deterministic 0–100 repository health scorecard weighted across 6 engineering pillars.
#[must_use]
pub fn compute_score(
    findings: &[Finding],
    loosenings: &[String],
    metrics: &MetricsIr,
) -> ScoreReport {
    let code_lines: usize = metrics.files.iter().map(|f| f.code_lines).sum();
    let kloc = (code_lines as f32 / 1000.0).max(1.0);
    let (acc, (errors, warnings, infos)) = tally_pillars(findings, loosenings);
    let pillars = build_pillars(&acc, kloc);
    let mut overall: f32 = pillars.iter().map(|p| p.score * p.weight).sum();
    if errors > 0 {
        overall = overall.min(89.9);
    }
    overall = round1(overall.clamp(0.0, 100.0));
    ScoreReport {
        overall,
        grade: grade_for(overall).to_string(),
        delta: None,
        sparkline: render_sparkline(&[overall]),
        pillars,
        files_scanned: metrics.files.len(),
        code_lines,
        errors,
        warnings,
        infos,
        history: Vec::new(),
        recorded: false,
    }
}

fn tally_pillars(
    findings: &[Finding],
    loosenings: &[String],
) -> ([PillarAcc; 6], (usize, usize, usize)) {
    let mut acc = [PillarAcc::default(); 6];
    let (mut errors, mut warnings, mut infos) = (0usize, 0usize, 0usize);
    for f in findings {
        let idx = blade_pillar_index(f.blade);
        acc[idx].findings += 1;
        acc[idx].points += severity_points(f.severity);
        match f.severity {
            Severity::Error => {
                acc[idx].errors += 1;
                errors += 1;
            }
            Severity::Warning => warnings += 1,
            Severity::Info => infos += 1,
        }
    }
    acc[1].points += (loosenings.len() as f32) * 30.0;
    acc[1].errors += loosenings.len();
    errors += loosenings.len();
    (acc, (errors, warnings, infos))
}

/// Attaches prior history snapshots, delta vs last snapshot, and a sparkline to `report`.
pub fn attach_history(report: &mut ScoreReport, history: Vec<HistoryEntry>) {
    report.delta = history
        .last()
        .map(|prev| round1(report.overall - prev.overall));
    let mut series: Vec<f32> = history.iter().map(|h| h.overall).collect();
    series.push(report.overall);
    report.sparkline = render_sparkline(&series);
    report.history = history;
}

/// Builds a compact history snapshot ready to append to `.codeknife/history.jsonl`.
#[must_use]
pub fn to_history_entry(report: &ScoreReport, git_sha: Option<String>) -> HistoryEntry {
    HistoryEntry {
        timestamp: utc_timestamp_iso8601(),
        git_sha,
        overall: report.overall,
        grade: report.grade.clone(),
        files: report.files_scanned,
        errors: report.errors,
        warnings: report.warnings,
        infos: report.infos,
    }
}

#[must_use]
pub fn history_path(root: &Path) -> PathBuf {
    root.join(HISTORY_FILE)
}

/// Reads the trailing `limit` entries from `.codeknife/history.jsonl`.
pub fn read_history(root: &Path, limit: usize) -> Result<Vec<HistoryEntry>> {
    let path = history_path(root);
    if !path.is_file() {
        return Ok(Vec::new());
    }
    let raw =
        std::fs::read_to_string(&path).with_context(|| format!("reading {}", path.display()))?;
    let entries: Vec<HistoryEntry> = raw
        .lines()
        .filter(|l| !l.trim().is_empty())
        .filter_map(|l| serde_json::from_str::<HistoryEntry>(l).ok())
        .collect();
    let keep = limit.max(1);
    let skip = entries.len().saturating_sub(keep);
    Ok(entries.into_iter().skip(skip).collect())
}

/// Appends one score snapshot to `.codeknife/history.jsonl`.
pub fn append_history(root: &Path, entry: &HistoryEntry) -> Result<()> {
    let dir = root.join(IR_DIR);
    std::fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
    let path = history_path(root);
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .with_context(|| format!("opening {}", path.display()))?;
    let line = serde_json::to_string(entry)?;
    writeln!(file, "{line}")?;
    Ok(())
}

/// Renders a compact Unicode block sparkline for 0–100 scores.
#[must_use]
pub fn render_sparkline(scores: &[f32]) -> String {
    const BLOCKS: [char; 8] = ['▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];
    scores
        .iter()
        .map(|&s| {
            let clamped = s.clamp(0.0, 100.0);
            let idx = ((clamped / 100.0) * 7.0).round() as usize;
            BLOCKS[idx.min(7)]
        })
        .collect()
}

fn build_pillars(acc: &[PillarAcc; 6], kloc: f32) -> Vec<PillarScore> {
    PILLAR_SPECS
        .iter()
        .enumerate()
        .map(|(idx, &(name, weight))| {
            let a = acc[idx];
            let penalty = (a.points / kloc) * 1.2 + ((a.errors as f32) / kloc.sqrt()) * 5.0;
            let score = round1((100.0 - penalty).clamp(0.0, 100.0));
            PillarScore {
                name: name.to_string(),
                weight,
                score,
                findings: a.findings,
            }
        })
        .collect()
}

fn blade_pillar_index(blade: Blade) -> usize {
    match blade {
        Blade::Arch => 0,
        Blade::Sec | Blade::Guard => 1,
        Blade::Slop | Blade::Clones => 2,
        Blade::Dead | Blade::Deps => 3,
        Blade::Tests | Blade::Mutate | Blade::Blast => 4,
        Blade::Docs | Blade::Comments | Blade::Churn | Blade::Map => 5,
    }
}

fn severity_points(sev: Severity) -> f32 {
    match sev {
        Severity::Error => 14.0,
        Severity::Warning => 4.5,
        Severity::Info => 0.4,
    }
}

fn grade_for(score: f32) -> &'static str {
    const TABLE: &[(f32, &str)] = &[
        (97.0, "A+"),
        (93.0, "A"),
        (90.0, "A-"),
        (87.0, "B+"),
        (83.0, "B"),
        (80.0, "B-"),
        (75.0, "C+"),
        (70.0, "C"),
        (60.0, "D"),
    ];
    TABLE
        .iter()
        .find(|&&(min, _)| score >= min)
        .map_or("F", |&(_, g)| g)
}

fn round1(v: f32) -> f32 {
    (v * 10.0).round() / 10.0
}

fn utc_timestamp_iso8601() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64);
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    (y, m, d)
}
