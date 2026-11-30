//! Rich compiler-style TTY report formatter.

use std::fmt::Write;

use codeknife_core::finding::{Finding, PrRiskBrief, RunReport, Severity};
use owo_colors::OwoColorize;

use crate::picture::draw_picture;

#[must_use]
pub fn render_human(report: &RunReport, use_color: bool) -> String {
    let mut out = String::new();
    for f in &report.findings {
        render_finding(&mut out, f, use_color);
    }
    render_loosenings(&mut out, &report.loosenings, use_color);
    if let Some(brief) = &report.pr_brief {
        render_pr_brief(&mut out, brief);
    }
    for note in &report.notes {
        let _ = writeln!(out, "note: {note}");
    }
    render_summary(&mut out, report, use_color);
    out
}

fn render_finding(out: &mut String, f: &Finding, use_color: bool) {
    let badge = severity_badge(f.severity, &f.rule, use_color);
    let _ = writeln!(out, "{badge}: {}", f.message);
    let _ = writeln!(out, "  --> {}", format_location(f));

    for ev in &f.evidence {
        let _ = writeln!(out, "   = note: {}:{} — {}", ev.file, ev.line, ev.label);
    }
    if let Some(pic) = &f.picture {
        for line in draw_picture(pic, use_color) {
            let _ = writeln!(out, "{line}");
        }
    }
    let fix = paint_green("fix", use_color);
    let _ = writeln!(out, "   = {fix}: {}\n", f.fix_hint);
}

fn severity_badge(sev: Severity, rule: &str, use_color: bool) -> String {
    let label = format!("{}[{rule}]", sev.as_str());
    if !use_color {
        return label;
    }
    match sev {
        Severity::Error => label.red().bold().to_string(),
        Severity::Warning => label.yellow().bold().to_string(),
        Severity::Info => label.cyan().bold().to_string(),
    }
}

fn paint_green(s: &str, use_color: bool) -> String {
    if use_color {
        s.green().bold().to_string()
    } else {
        s.to_string()
    }
}

fn format_location(f: &Finding) -> String {
    let sym = f
        .location
        .symbol
        .as_ref()
        .map(|s| format!(" ({s})"))
        .unwrap_or_default();
    if f.location.end_line > f.location.start_line {
        format!(
            "{}:{}-{}{sym}",
            f.location.file, f.location.start_line, f.location.end_line
        )
    } else {
        format!("{}:{}{sym}", f.location.file, f.location.start_line)
    }
}

fn render_loosenings(out: &mut String, loosenings: &[String], use_color: bool) {
    if loosenings.is_empty() {
        return;
    }
    let hdr = if use_color {
        "loosening warnings:".yellow().bold().to_string()
    } else {
        "loosening warnings:".to_string()
    };
    let _ = writeln!(out, "{hdr}");
    for l in loosenings {
        let _ = writeln!(out, "  ! {l}");
    }
    out.push('\n');
}

fn render_pr_brief(out: &mut String, brief: &PrRiskBrief) {
    let _ = writeln!(
        out,
        "PR Risk Brief [{}]: {} files across {} dirs | diff_crap_max={:.1} | new_suppressions={} | new_deps={}",
        brief.review_risk,
        brief.changed_files,
        brief.directories_touched,
        brief.diff_crap_max.unwrap_or(0.0),
        brief.new_suppressions,
        brief.new_dependencies
    );
    for h in &brief.hotspots {
        let _ = writeln!(out, "  * inspect first: {h}");
    }
    out.push('\n');
}

fn render_summary(out: &mut String, report: &RunReport, use_color: bool) {
    let status = match (report.passed, use_color) {
        (true, true) => "PASS".green().bold().to_string(),
        (true, false) => "PASS".to_string(),
        (false, true) => "FAIL".red().bold().to_string(),
        (false, false) => "FAIL".to_string(),
    };
    let _ = writeln!(
        out,
        "codeknife {}: {} ({} files, {} errors, {} warnings, {} info, {}ms)",
        report.command,
        status,
        report.files_scanned,
        report.errors,
        report.warnings,
        report.infos,
        report.elapsed_ms
    );
}
