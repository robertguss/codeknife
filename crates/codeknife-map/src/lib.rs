//! Blade 13: Offline self-contained interactive HTML Garden Map + `arch.toml` proposal simulator.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;

use anyhow::{Context, Result};
use codeknife_arch::layers::edge_violation;
use codeknife_core::config::ArchConfig;
use codeknife_core::finding::{Finding, Severity};
use codeknife_core::graph::Graph;
use codeknife_core::ir::MetricsIr;
use codeknife_core::model::{CodeModel, NodeId};
use serde::Serialize;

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

#[derive(Debug, Clone, Default, Serialize)]
pub struct ProposalDelta {
    pub resolved_violations: usize,
    pub new_violations: usize,
}

#[derive(Debug, Clone)]
pub struct MapSummary {
    pub out_path: String,
    pub nodes: usize,
    pub edges: usize,
    pub red_arrows: usize,
    pub proposal_delta: Option<ProposalDelta>,
}

#[derive(Serialize)]
struct MapPayload {
    repo_name: String,
    total_files: usize,
    total_functions: usize,
    errors: usize,
    warnings: usize,
    nodes: Vec<MapNode>,
    edges: Vec<MapEdge>,
    files: Vec<MapFileTile>,
    clones: Vec<MapCloneCluster>,
    proposal: Option<ProposalDelta>,
}

#[derive(Serialize)]
struct MapNode {
    id: String,
    label: String,
    dir_path: String,
    loc: usize,
    files: usize,
    findings: usize,
    max_crap: f64,
    churn_commits: usize,
    suppressions: usize,
    mutants_killed: usize,
    mutants_survived: usize,
    clone_hits: usize,
    depth_ratio: f64,
    total_items: usize,
    cycles: bool,
    top_findings: Vec<MapFinding>,
}

#[derive(Serialize)]
struct MapFinding {
    rule: String,
    severity: String,
    file: String,
    start_line: usize,
    message: String,
    fix_hint: String,
    impact_score: f32,
}

#[derive(Serialize)]
struct MapEdge {
    from: String,
    to: String,
    count: usize,
    violated_rule: Option<String>,
    in_cycle: bool,
    proposal_status: Option<String>,
}

#[derive(Serialize)]
struct MapFileTile {
    path: String,
    module: String,
    lines: usize,
    crap_max: f64,
    churn: usize,
    suppressions: usize,
    mutants_survived: usize,
    findings_count: usize,
}

#[derive(Serialize)]
struct MapCloneCluster {
    signature: String,
    similarity: f64,
    locations: Vec<String>,
}

/// Generates a self-contained single-file HTML Garden Map at `input.out_path`.
pub fn generate_map(input: &MapInput<'_>) -> Result<MapSummary> {
    let payload = build_payload(input);
    let raw_json = serde_json::to_string(&payload).context("serializing map payload")?;
    // Prevent `</script>` inside finding messages from breaking inline script blocks.
    let safe_json = raw_json.replace("</", "<\\/");
    let html = TEMPLATE_HTML.replace("__CODEKNIFE_PAYLOAD__", &safe_json);

    if let Some(parent) = input.out_path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("creating {}", parent.display()))?;
    }
    std::fs::write(input.out_path, html)
        .with_context(|| format!("writing {}", input.out_path.display()))?;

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

fn build_payload(input: &MapInput<'_>) -> MapPayload {
    let file_to_mod: HashMap<&str, String> = input
        .model
        .files
        .iter()
        .map(|f| {
            let m = module_name(input.model, f.module);
            (f.path.as_str(), m)
        })
        .collect();

    let mut findings_by_file: HashMap<&str, Vec<&Finding>> = HashMap::new();
    for f in input.findings {
        findings_by_file
            .entry(f.location.file.as_str())
            .or_default()
            .push(f);
    }

    let mut fn_crap_by_file: HashMap<&str, f64> = HashMap::new();
    let mut fn_mutants_by_file: HashMap<&str, (usize, usize)> = HashMap::new();
    for fm in &input.metrics.functions {
        if let Some(crap) = fm.crap {
            let e = fn_crap_by_file.entry(fm.file.as_str()).or_insert(0.0);
            if crap > *e {
                *e = crap;
            }
        }
        let m = fn_mutants_by_file.entry(fm.file.as_str()).or_insert((0, 0));
        m.0 += fm.mutants_killed;
        m.1 += fm.mutants_survived;
    }

    let churn_by_file: HashMap<&str, usize> = input
        .metrics
        .files
        .iter()
        .map(|f| (f.path.as_str(), f.churn_commits))
        .collect();

    let mut clone_hits_by_mod: HashMap<String, usize> = HashMap::new();
    for cc in &input.metrics.clone_clusters {
        for loc in &cc.locations {
            let file_only = loc.split(':').next().unwrap_or("");
            if let Some(m) = file_to_mod.get(file_only) {
                *clone_hits_by_mod.entry(m.clone()).or_insert(0) += 1;
            }
        }
    }

    let mut cycle_mods = BTreeSet::new();
    for cycle in &input.graph.module_cycles {
        for &nid in cycle {
            cycle_mods.insert(module_name(input.model, nid));
        }
    }

    let mod_meta: HashMap<String, (usize, usize)> = input
        .metrics
        .modules
        .iter()
        .map(|m| (m.qual_name.clone(), (m.shown_items, m.total_items)))
        .collect();

    let mut mod_acc: BTreeMap<String, ModuleAccumulator> = BTreeMap::new();
    let mut file_tiles = Vec::new();
    for sf in &input.model.files {
        let mod_id = module_name(input.model, sf.module);
        let dir = input
            .model
            .tree
            .get(sf.module)
            .map(|n| n.dir_path.clone())
            .unwrap_or_default();
        let crap_max = fn_crap_by_file
            .get(sf.path.as_str())
            .copied()
            .unwrap_or(0.0);
        let churn = churn_by_file.get(sf.path.as_str()).copied().unwrap_or(0);
        let (killed, survived) = fn_mutants_by_file
            .get(sf.path.as_str())
            .copied()
            .unwrap_or((0, 0));
        let file_findings = findings_by_file
            .get(sf.path.as_str())
            .map(Vec::as_slice)
            .unwrap_or(&[]);

        let acc = mod_acc
            .entry(mod_id.clone())
            .or_insert_with(|| ModuleAccumulator {
                dir_path: dir,
                ..Default::default()
            });
        acc.loc += sf.total_lines;
        acc.files += 1;
        acc.churn_commits = acc.churn_commits.max(churn);
        acc.suppressions += sf.suppressions.len();
        acc.mutants_killed += killed;
        acc.mutants_survived += survived;
        acc.max_crap = acc.max_crap.max(crap_max);
        for f in file_findings {
            acc.findings.push((*f).clone());
        }

        file_tiles.push(MapFileTile {
            path: sf.path.clone(),
            module: mod_id,
            lines: sf.total_lines,
            crap_max,
            churn,
            suppressions: sf.suppressions.len(),
            mutants_survived: survived,
            findings_count: file_findings.len(),
        });
    }

    let nodes: Vec<MapNode> = mod_acc
        .into_iter()
        .map(|(id, mut acc)| {
            acc.findings.sort_by(|a, b| {
                b.impact_score
                    .partial_cmp(&a.impact_score)
                    .unwrap_or(std::cmp::Ordering::Equal)
            });
            let (shown, total) = mod_meta.get(&id).copied().unwrap_or((0, 0));
            let depth_ratio = if total > 0 {
                (shown as f64) / (total as f64)
            } else {
                0.0
            };
            let label = id
                .rsplit([':', '/', '.'])
                .next()
                .filter(|s| !s.is_empty())
                .unwrap_or(&id)
                .to_string();
            let finding_count = acc.findings.len();
            let top_findings = acc
                .findings
                .into_iter()
                .take(15)
                .map(|f| MapFinding {
                    rule: f.rule,
                    severity: f.severity.as_str().into(),
                    file: f.location.file,
                    start_line: f.location.start_line,
                    message: f.message,
                    fix_hint: f.fix_hint,
                    impact_score: f.impact_score,
                })
                .collect();

            let cycles = cycle_mods.contains(&id);
            let clone_hits = clone_hits_by_mod.get(&id).copied().unwrap_or(0);
            MapNode {
                id,
                label,
                dir_path: acc.dir_path,
                loc: acc.loc,
                files: acc.files,
                findings: finding_count,
                max_crap: acc.max_crap,
                churn_commits: acc.churn_commits,
                suppressions: acc.suppressions,
                mutants_killed: acc.mutants_killed,
                mutants_survived: acc.mutants_survived,
                clone_hits,
                depth_ratio,
                total_items: total,
                cycles,
                top_findings,
            }
        })
        .collect();

    let (edges, proposal) = build_edges_and_proposal(input, &cycle_mods);

    let errors = input
        .findings
        .iter()
        .filter(|f| f.severity == Severity::Error)
        .count();
    let warnings = input
        .findings
        .iter()
        .filter(|f| f.severity == Severity::Warning)
        .count();
    let repo_name = input
        .root
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("repository")
        .to_string();

    let clones = input
        .metrics
        .clone_clusters
        .iter()
        .map(|c| MapCloneCluster {
            signature: c.signature.clone(),
            similarity: c.similarity,
            locations: c.locations.clone(),
        })
        .collect();

    MapPayload {
        repo_name,
        total_files: input.model.files.len(),
        total_functions: input.metrics.functions.len(),
        errors,
        warnings,
        nodes,
        edges,
        files: file_tiles,
        clones,
        proposal,
    }
}

#[derive(Default)]
struct ModuleAccumulator {
    dir_path: String,
    loc: usize,
    files: usize,
    churn_commits: usize,
    suppressions: usize,
    mutants_killed: usize,
    mutants_survived: usize,
    max_crap: f64,
    findings: Vec<Finding>,
}

fn build_edges_and_proposal(
    input: &MapInput<'_>,
    cycle_mods: &BTreeSet<String>,
) -> (Vec<MapEdge>, Option<ProposalDelta>) {
    let mut mod_sample_file: HashMap<String, &str> = HashMap::new();
    for sf in &input.model.files {
        let m = module_name(input.model, sf.module);
        mod_sample_file.entry(m).or_insert(sf.path.as_str());
    }

    let mut edge_counts: BTreeMap<(String, String), (usize, String, String)> = BTreeMap::new();
    for imp in &input.model.imports {
        let from_m = module_name(input.model, imp.from_module);
        let to_m = module_name(input.model, imp.to_module);
        if from_m == to_m {
            continue;
        }
        let from_file = input.model.file(imp.from_file).path.clone();
        let to_file = mod_sample_file
            .get(&to_m)
            .copied()
            .unwrap_or("")
            .to_string();
        let e = edge_counts
            .entry((from_m, to_m))
            .or_insert_with(|| (0, from_file, to_file));
        e.0 += 1;
    }

    let mut resolved = 0usize;
    let mut added = 0usize;
    let mut edges = Vec::new();
    for ((from, to), (count, from_file, to_file)) in edge_counts {
        let current_viol = input
            .current_arch
            .and_then(|a| edge_violation(&from_file, &to_file, false, a))
            .map(|(reason, _)| reason);
        let in_cycle = cycle_mods.contains(&from) && cycle_mods.contains(&to);

        let proposal_status = input.proposal_arch.map(|prop| {
            let prop_viol = edge_violation(&from_file, &to_file, false, prop).is_some();
            let cur_viol = current_viol.is_some();
            match (cur_viol, prop_viol) {
                (true, false) => {
                    resolved += 1;
                    "resolved".to_string()
                }
                (false, true) => {
                    added += 1;
                    "new".to_string()
                }
                _ => "same".to_string(),
            }
        });

        edges.push(MapEdge {
            from,
            to,
            count,
            violated_rule: current_viol,
            in_cycle,
            proposal_status,
        });
    }

    let proposal = input.proposal_arch.map(|_| ProposalDelta {
        resolved_violations: resolved,
        new_violations: added,
    });
    (edges, proposal)
}

fn module_name(model: &CodeModel, nid: NodeId) -> String {
    model
        .tree
        .get(nid)
        .map(|n| {
            if n.qual_name.is_empty() {
                "root".to_string()
            } else {
                n.qual_name.clone()
            }
        })
        .unwrap_or_else(|| "root".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use codeknife_core::config::Config;
    use codeknife_core::finding::{Blade, Span};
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
        let findings = vec![Finding::new(
            "CK_ARCH_LAYER_VIOLATION",
            Blade::Arch,
            Severity::Error,
            Span::lines("src/domain/mod.rs", 1, 1),
            "bad dependency </script><script>alert(1)</script>",
            "invert",
        )];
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
