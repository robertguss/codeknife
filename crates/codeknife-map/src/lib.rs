//! Blade 13: Offline self-contained interactive HTML Garden Map + `arch.toml` proposal simulator.

mod edges;
mod health;
mod payload;

use std::path::Path;

use anyhow::{Context, Result};
use codeknife_core::config::ArchConfig;
use codeknife_core::finding::Finding;
use codeknife_core::graph::Graph;
use codeknife_core::ir::MetricsIr;
use codeknife_core::model::CodeModel;

pub use self::edges::ProposalDelta;
use self::payload::build_payload;

const TEMPLATE_HTML: &str = include_str!("template.html");

pub struct MapInput<'a> {
    pub root: &'a Path,
    pub model: &'a CodeModel,
    pub graph: &'a Graph,
    pub metrics: &'a MetricsIr,
    pub findings: &'a [Finding],
    pub current_arch: Option<&'a ArchConfig>,
    pub proposal_arch: Option<&'a ArchConfig>,
    pub out_path: &'a Path,
}

#[derive(Debug, Clone)]
pub struct MapSummary {
    pub out_path: String,
    pub nodes: usize,
    pub edges: usize,
    pub red_arrows: usize,
    pub proposal_delta: Option<ProposalDelta>,
}

/// Renders an offline HTML interactive Garden Map (no external CDN dependencies).
pub fn generate_map(input: &MapInput<'_>) -> Result<MapSummary> {
    let payload = build_payload(input);
    let raw_json = serde_json::to_string(&payload)?;
    // Neutralize `</` inside embedded JSON so injected `<script>` tags in findings cannot close HTML script blocks.
    let safe_json = raw_json.replace("</", "<\\/");
    let html = TEMPLATE_HTML.replace("__CODEKNIFE_DATA__", &safe_json);

    if let Some(parent) = input.out_path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(input.out_path, html)
        .with_context(|| format!("writing Garden Map to {}", input.out_path.display()))?;

    let red_arrows = payload
        .edges
        .iter()
        .filter(|e| e.violated_rule.is_some() || e.in_cycle)
        .count();
    Ok(MapSummary {
        out_path: input.out_path.display().to_string(),
        nodes: payload.nodes.len(),
        edges: payload.edges.len(),
        red_arrows,
        proposal_delta: payload.proposal,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use codeknife_core::config::Config;
    use codeknife_core::finding::{Blade, Severity, Span};
    use codeknife_lang::build_code_model;
    use tempfile::TempDir;

    #[test]
    fn generates_offline_self_contained_html_map_with_proposal_delta() {
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("src/domain")).unwrap();
        std::fs::create_dir_all(root.join("src/infra")).unwrap();
        std::fs::write(
            root.join("Cargo.toml"),
            "[package]\nname=\"mapdemo\"\nversion=\"0.1.0\"\n",
        )
        .unwrap();
        std::fs::write(root.join("src/lib.rs"), "pub mod domain;\npub mod infra;\n").unwrap();
        std::fs::write(
            root.join("src/domain/mod.rs"),
            "use crate::infra::repo_call;\npub fn svc() -> usize { repo_call() }\n",
        )
        .unwrap();
        std::fs::write(
            root.join("src/infra/mod.rs"),
            "pub fn repo_call() -> usize { 1 }\n",
        )
        .unwrap();

        let cfg = Config::default();
        let current_arch = ArchConfig::parse_toml(
            "[[deny]]\nfrom = \"src/domain/**\"\nto = \"src/infra/**\"\nreason = \"no infra in domain\"\n",
        )
        .unwrap();
        let proposal_arch = ArchConfig::default();

        let model = build_code_model(root, &cfg).unwrap();
        let graph = Graph::build(&model);
        let findings = vec![
            Finding::new(
                "CK_ARCH_LAYER_VIOLATION",
                Blade::Arch,
                Severity::Error,
                Span::lines("src/domain/mod.rs", 1, 1),
            )
            .with_advice(
                "bad dependency </script><script>alert(1)</script>",
                "invert",
            ),
        ];
        let out_path = root.join("map.html");
        let summary = generate_map(&MapInput {
            root,
            model: &model,
            graph: &graph,
            metrics: &MetricsIr::default(),
            findings: &findings,
            current_arch: Some(&current_arch),
            proposal_arch: Some(&proposal_arch),
            out_path: &out_path,
        })
        .unwrap();

        assert!(summary.red_arrows >= 1);
        assert_eq!(
            summary.proposal_delta.as_ref().unwrap().resolved_violations,
            1
        );
        let html = std::fs::read_to_string(&out_path).unwrap();
        assert!(html.contains("CodeKnife Garden Map"));
        assert!(!html.contains("https://"));
        assert!(!html.contains("<script src="));
        assert!(!html.contains("</script><script>"));
    }
}
