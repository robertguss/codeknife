//! Rich compiler-style TTY report formatter.

use std::fmt::Write;

use codeknife_core::finding::{RunReport, Severity};
use owo_colors::OwoColorize;

use crate::picture::draw_picture;

#[must_use]
pub fn render_human(report: &RunReport, use_color: bool) -> String {
    let mut out = String::new();

    for f in &report.findings {
        let badge = match f.severity {
            Severity::Error => {
                if use_color {
                    format!("error[{}]", f.rule).red().bold().to_string()
                } else {
                    format!("error[{}]", f.rule)
                }
            }
            Severity::Warning => {
                if use_color {
                    format!("warning[{}]", f.rule).yellow().bold().to_string()
                } else {
                    format!("warning[{}]", f.rule)
                }
            }
            Severity::Info => {
                if use_color {
                    format!("info[{}]", f.rule).cyan().bold().to_string()
                } else {
                    format!("info[{}]", f.rule)
                }
            }
        };

        let _ = writeln!(out, "{badge}: {}", f.message);
        let sym_suffix = f
            .location
            .symbol
            .as_ref()
            .map(|s| format!(" ({s})"))
            .unwrap_or_default();
        let loc = if f.location.end_line > f.location.start_line {
            format!(
                "{}:{}-{}",
                f.location.file, f.location.start_line, f.location.end_line
            )
        } else {
            format!("{}:{}", f.location.file, f.location.start_line)
        };
        let _ = writeln!(out, "  --> {loc}{sym_suffix}");

        for ev in &f.evidence {
            let _ = writeln!(out, "   = note: {}:{} — {}", ev.file, ev.line, ev.label);
        }
        if let Some(pic) = &f.picture {
            for line in draw_picture(pic, use_color) {
                let _ = writeln!(out, "{line}");
            }
        }
        let fix_prefix = if use_color {
            "fix".green().bold().to_string()
        } else {
            "fix".to_string()
        };
        let _ = writeln!(out, "   = {fix_prefix}: {}\n", f.fix_hint);
    }

    if !report.loosenings.is_empty() {
        let hdr = if use_color {
            "loosening warnings:".yellow().bold().to_string()
        } else {
            "loosening warnings:".to_string()
        };
        let _ = writeln!(out, "{hdr}");
        for l in &report.loosenings {
            let _ = writeln!(out, "  ! {l}");
        }
        out.push('\n');
    }

    if let Some(brief) = &report.pr_brief {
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

    for note in &report.notes {
        let _ = writeln!(out, "note: {note}");
    }

    let status = if report.passed {
        if use_color {
            "PASS".green().bold().to_string()
        } else {
            "PASS".to_string()
        }
    } else if use_color {
        "FAIL".red().bold().to_string()
    } else {
        "FAIL".to_string()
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

    out
}
