//! GitHub-Flavored Markdown PR summary formatter (`--format markdown`).

use std::fmt::Write;

use codeknife_core::finding::{Finding, PrRiskBrief, RunReport};

const TABLE_LIMIT: usize = 25;

/// Renders a PR-ready GitHub-Flavored Markdown summary table with collapsible overflow.
#[must_use]
pub fn render_markdown(report: &RunReport) -> String {
    let mut out = String::new();
    let badge = if report.passed { "PASS" } else { "FAIL" };
    let _ = writeln!(out, "## CodeKnife `{}` — {badge}\n", report.command);
    write_kpi_table(&mut out, report);
    if let Some(ref brief) = report.pr_brief {
        write_pr_brief_table(&mut out, brief);
    }
    write_loosenings(&mut out, &report.loosenings);
    write_findings_section(&mut out, &report.findings);
    for note in &report.notes {
        let _ = writeln!(out, "- _{}_", esc_md(note));
    }
    out
}

fn write_kpi_table(out: &mut String, report: &RunReport) {
    let _ = writeln!(out, "| Files | Errors | Warnings | Info | Elapsed |");
    let _ = writeln!(out, "| ---: | ---: | ---: | ---: | ---: |");
    let _ = writeln!(
        out,
        "| {} | {} | {} | {} | {}ms |\n",
        report.files_scanned, report.errors, report.warnings, report.infos, report.elapsed_ms
    );
}

fn write_pr_brief_table(out: &mut String, brief: &PrRiskBrief) {
    let hotspots = if brief.hotspots.is_empty() {
        "-".to_string()
    } else {
        esc_md(&brief.hotspots.join(", "))
    };
    let crap = brief
        .diff_crap_max
        .map_or_else(|| "-".into(), |v| format!("{v:.1}"));
    let _ = writeln!(
        out,
        "### PR Risk Brief\n\n| Risk | Changed Files | Dirs | Max Diff-CRAP | New Suppressions | New Deps | Hotspots |"
    );
    let _ = writeln!(out, "| --- | ---: | ---: | ---: | ---: | ---: | --- |");
    let _ = writeln!(
        out,
        "| **{}** | {} | {} | {} | {} | {} | {} |\n",
        esc_md(&brief.review_risk.to_uppercase()),
        brief.changed_files,
        brief.directories_touched,
        crap,
        brief.new_suppressions,
        brief.new_dependencies,
        hotspots
    );
}

fn write_loosenings(out: &mut String, loosenings: &[String]) {
    if loosenings.is_empty() {
        return;
    }
    let _ = writeln!(out, "> [!CAUTION]");
    let _ = writeln!(out, "> Config or gate loosening detected:");
    for l in loosenings {
        let _ = writeln!(out, "> - {}", esc_md(l));
    }
    out.push('\n');
}

fn write_findings_section(out: &mut String, findings: &[Finding]) {
    if findings.is_empty() {
        let _ = writeln!(out, "_No findings._\n");
        return;
    }
    let sorted = sort_findings(findings);
    let head = &sorted[..sorted.len().min(TABLE_LIMIT)];
    write_findings_table(out, head);
    if sorted.len() > TABLE_LIMIT {
        let rest = &sorted[TABLE_LIMIT..];
        let _ = writeln!(
            out,
            "<details>\n<summary>{} more findings</summary>\n",
            rest.len()
        );
        write_findings_table(out, rest);
        let _ = writeln!(out, "</details>\n");
    }
}

fn write_findings_table(out: &mut String, rows: &[&Finding]) {
    let _ = writeln!(out, "| Severity | Rule | Location | Message | Fix Hint |");
    let _ = writeln!(out, "| --- | --- | --- | --- | --- |");
    for f in rows {
        let _ = writeln!(
            out,
            "| {} | `{}` | `{}:{}` | {} | {} |",
            f.severity.as_str().to_uppercase(),
            esc_md(&f.rule),
            esc_md(&f.location.file),
            f.location.start_line,
            esc_md(&f.message),
            esc_md(&f.fix_hint)
        );
    }
    out.push('\n');
}

fn sort_findings(findings: &[Finding]) -> Vec<&Finding> {
    let mut sorted: Vec<&Finding> = findings.iter().collect();
    sorted.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| b.impact_score.total_cmp(&a.impact_score))
            .then_with(|| a.location.file.cmp(&b.location.file))
            .then_with(|| a.location.start_line.cmp(&b.location.start_line))
    });
    sorted
}

fn esc_md(s: &str) -> String {
    s.replace('|', "\\|").replace(['\r', '\n'], " ")
}

#[cfg(test)]
mod tests {
    use codeknife_core::finding::{Blade, Severity, Span};

    use super::*;

    #[test]
    fn renders_gfm_tables_pr_brief_pipe_escaping_and_details_overflow() {
        let mut findings = Vec::new();
        for i in 0..27 {
            findings.push(
                Finding::new(
                    "CK_SLOP_DEBUG",
                    Blade::Slop,
                    Severity::Warning,
                    Span::lines("src/lib.rs", i + 1, i + 1),
                )
                .with_advice("debug | print", "remove\ncall"),
            );
        }
        let mut rep = RunReport {
            command: "check".into(),
            root: ".".into(),
            files_scanned: 5,
            elapsed_ms: 12,
            passed: false,
            findings,
            pr_brief: Some(PrRiskBrief {
                changed_files: 2,
                directories_touched: 1,
                diff_crap_max: Some(14.2),
                new_suppressions: 0,
                new_dependencies: 0,
                review_risk: "medium".into(),
                hotspots: vec!["src/lib.rs".into()],
            }),
            ..Default::default()
        };
        rep.tally();

        let md = render_markdown(&rep);
        assert!(md.contains("## CodeKnife `check` — FAIL"));
        assert!(md.contains("### PR Risk Brief"));
        assert!(md.contains("debug \\| print"));
        assert!(md.contains("<details>"));
        assert!(md.contains("2 more findings"));
    }
}
