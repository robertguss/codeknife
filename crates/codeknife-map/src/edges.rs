//! Module dependency edge aggregation and `arch.toml` proposal delta simulation.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use codeknife_arch::layers::edge_violation;
use codeknife_core::config::ArchConfig;
use codeknife_core::model::CodeModel;
use serde::Serialize;

#[derive(Debug, Clone, Default, Serialize)]
pub struct ProposalDelta {
    pub resolved_violations: usize,
    pub new_violations: usize,
}

#[derive(Serialize)]
pub(crate) struct MapEdge {
    pub from: String,
    pub to: String,
    pub count: usize,
    pub violated_rule: Option<String>,
    pub in_cycle: bool,
    pub proposal_status: Option<String>,
}

struct EdgeTransition {
    current_viol: bool,
    proposal_viol: bool,
}

pub(crate) fn build_edges_and_proposal(
    model: &CodeModel,
    current_arch: Option<&ArchConfig>,
    proposal_arch: Option<&ArchConfig>,
    cycle_mods: &BTreeSet<String>,
) -> (Vec<MapEdge>, Option<ProposalDelta>) {
    let edge_counts = aggregate_module_edges(model);
    let mut resolved = 0usize;
    let mut added = 0usize;
    let mut edges = Vec::new();
    for ((from, to), (count, from_file, to_file)) in edge_counts {
        let current_viol = current_arch
            .and_then(|a| edge_violation(&from_file, &to_file, false, a))
            .map(|(reason, _)| reason);
        let proposal_status = proposal_arch.map(|prop| {
            let tr = EdgeTransition {
                current_viol: current_viol.is_some(),
                proposal_viol: edge_violation(&from_file, &to_file, false, prop).is_some(),
            };
            classify_edge_delta(tr, &mut resolved, &mut added)
        });
        let in_cycle = cycle_mods.contains(&from) && cycle_mods.contains(&to);
        edges.push(MapEdge {
            from,
            to,
            count,
            violated_rule: current_viol,
            in_cycle,
            proposal_status,
        });
    }
    let proposal = proposal_arch.map(|_| ProposalDelta {
        resolved_violations: resolved,
        new_violations: added,
    });
    (edges, proposal)
}

fn aggregate_module_edges(
    model: &CodeModel,
) -> BTreeMap<(String, String), (usize, String, String)> {
    let mut mod_sample: HashMap<String, &str> = HashMap::new();
    for sf in &model.files {
        mod_sample
            .entry(model.module_qual_name(sf.module))
            .or_insert(sf.path.as_str());
    }
    let mut edge_counts: BTreeMap<(String, String), (usize, String, String)> = BTreeMap::new();
    for imp in &model.imports {
        let from_m = model.module_qual_name(imp.from_module);
        let to_m = model.module_qual_name(imp.to_module);
        if from_m == to_m {
            continue;
        }
        let from_file = model.file(imp.from_file).path.clone();
        let to_file = mod_sample.get(&to_m).copied().unwrap_or("").to_string();
        let e = edge_counts
            .entry((from_m, to_m))
            .or_insert_with(|| (0, from_file, to_file));
        e.0 += 1;
    }
    edge_counts
}

fn classify_edge_delta(t: EdgeTransition, resolved: &mut usize, added: &mut usize) -> String {
    match (t.current_viol, t.proposal_viol) {
        (true, false) => {
            *resolved += 1;
            "resolved".into()
        }
        (false, true) => {
            *added += 1;
            "new".into()
        }
        _ => "same".into(),
    }
}
