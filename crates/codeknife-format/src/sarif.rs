//! SARIF 2.1.0 formatter for GitHub Code Scanning and CI tooling.

use std::collections::BTreeMap;

use codeknife_core::finding::{Finding, RunReport, Severity};
use serde_json::{Value, json};

#[must_use]
pub fn render_sarif(report: &RunReport) -> String {
    let rules = build_sarif_rules(&report.findings);
    let results = build_sarif_results(&report.findings);

    let doc = json!({
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "codeknife",
                    "version": env!("CARGO_PKG_VERSION"),
                    "informationUri": "https://github.com/robertguss/codeknife",
                    "rules": rules
                }
            },
            "results": results
        }]
    });

    serde_json::to_string_pretty(&doc).unwrap_or_else(|_| "{}".to_string())
}

fn build_sarif_rules(findings: &[Finding]) -> Vec<Value> {
    let mut rule_map: BTreeMap<&str, (&str, Severity)> = BTreeMap::new();
    for f in findings {
        rule_map
            .entry(f.rule.as_str())
            .or_insert((f.fix_hint.as_str(), f.severity));
    }
    rule_map
        .into_iter()
        .map(|(id, (help, sev))| {
            json!({
                "id": id,
                "shortDescription": { "text": id },
                "help": { "text": help },
                "defaultConfiguration": { "level": sarif_level(sev) }
            })
        })
        .collect()
}

fn build_sarif_results(findings: &[Finding]) -> Vec<Value> {
    findings
        .iter()
        .map(|f| {
            let start = f.location.start_line.max(1);
            json!({
                "ruleId": f.rule,
                "level": sarif_level(f.severity),
                "message": { "text": format!("{} — fix: {}", f.message, f.fix_hint) },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": { "uri": f.location.file },
                        "region": {
                            "startLine": start,
                            "endLine": f.location.end_line.max(start)
                        }
                    }
                }]
            })
        })
        .collect()
}

fn sarif_level(sev: Severity) -> &'static str {
    match sev {
        Severity::Error => "error",
        Severity::Warning => "warning",
        Severity::Info => "note",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use codeknife_core::finding::{Blade, Finding, Span};

    #[test]
    fn sarif_output_has_valid_envelope_and_results() {
        let mut r = RunReport {
            command: "check".into(),
            root: ".".into(),
            files_scanned: 1,
            passed: false,
            ..Default::default()
        };
        r.findings.push(
            Finding::new(
                "CK_SLOP_EMPTY_CATCH",
                Blade::Slop,
                Severity::Error,
                Span::lines("src/a.ts", 4, 6),
            )
            .with_advice("empty catch block", "handle or propagate the error"),
        );
        r.tally();
        let parsed: Value = serde_json::from_str(&render_sarif(&r)).unwrap();
        assert_eq!(parsed["version"], "2.1.0");
        assert_eq!(
            parsed["runs"][0]["results"][0]["ruleId"],
            "CK_SLOP_EMPTY_CATCH"
        );
    }
}
