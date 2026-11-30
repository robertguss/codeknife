//! Zero-ANSI, token-budgeted agent output sorted worst-first.

use std::fmt::Write;

use codeknife_core::finding::{Finding, RunReport};

const DEFAULT_AGENT_MAX_ITEMS: usize = 60;

/// Renders a crisp, zero-ANSI, token-budgeted report optimized for AI coding agents.
#[must_use]
pub fn render_agent(report: &RunReport, max_items: Option<usize>) -> String {
    let cap = max_items.unwrap_or(DEFAULT_AGENT_MAX_ITEMS);
    let mut out = String::new();
    write_header(&mut out, report);
    write_pr_context(&mut out, report);

    let sorted = sort_findings_worst_first(&report.findings);
    let total = sorted.len();
    for (idx, f) in sorted.into_iter().take(cap).enumerate() {
        write_agent_finding(&mut out, idx + 1, f);
    }
    if total > cap {
        let _ = writeln!(
            out,
            "... truncated {} additional findings (rerun with --format json or narrow scope)",
            total - cap
        );
    }
    for note in &report.notes {
        let _ = writeln!(out, "NOTE {note}");
    }
    out
}

fn write_header(out: &mut String, report: &RunReport) {
    let _ = writeln!(
        out,
        "CODEKNIFE {} status={} files={} errors={} warnings={} infos={} elapsed_ms={}",
        report.command,
        if report.passed { "pass" } else { "fail" },
        report.files_scanned,
        report.errors,
        report.warnings,
        report.infos,
        report.elapsed_ms
    );
}

fn write_pr_context(out: &mut String, report: &RunReport) {
    if !report.loosenings.is_empty() {
        let _ = writeln!(out, "LOOSENINGS count={}", report.loosenings.len());
        for l in report.loosenings.iter().take(15) {
            let _ = writeln!(out, "  - {l}");
        }
    }
    if let Some(brief) = &report.pr_brief {
        let _ = writeln!(
            out,
            "PR_BRIEF risk={} changed_files={} dirs={} max_diff_crap={:.1} new_suppressions={} new_deps={}",
            brief.review_risk,
            brief.changed_files,
            brief.directories_touched,
            brief.diff_crap_max.unwrap_or(0.0),
            brief.new_suppressions,
            brief.new_dependencies
        );
        for h in &brief.hotspots {
            let _ = writeln!(out, "  HOTSPOT {h}");
        }
    }
}

fn sort_findings_worst_first(findings: &[Finding]) -> Vec<&Finding> {
    let mut sorted: Vec<&Finding> = findings.iter().collect();
    sorted.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| {
                b.impact_score
                    .partial_cmp(&a.impact_score)
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
            .then_with(|| a.location.file.cmp(&b.location.file))
            .then_with(|| a.location.start_line.cmp(&b.location.start_line))
    });
    sorted
}

fn write_agent_finding(out: &mut String, rank: usize, f: &Finding) {
    let sym = f.location.symbol.as_deref().unwrap_or("-");
    let _ = writeln!(
        out,
        "[{rank}] {} {} {}:{}-{} sym={} impact={:.0} | {} | fix: {}",
        f.severity.as_str().to_uppercase(),
        f.rule,
        f.location.file,
        f.location.start_line,
        f.location.end_line,
        sym,
        f.impact_score,
        f.message,
        f.fix_hint
    );
}
