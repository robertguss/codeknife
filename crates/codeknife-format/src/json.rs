//! JSON formatter for machine integrations.

use codeknife_core::finding::RunReport;

#[must_use]
pub fn render_json(report: &RunReport) -> String {
    serde_json::to_string_pretty(report).unwrap_or_else(|_| "{}".to_string())
}
