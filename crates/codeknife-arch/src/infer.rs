//! Automatic Clean Architecture layer inference (`codeknife arch --infer`).

use std::collections::{BTreeMap, BTreeSet, HashMap};

use codeknife_core::config::{ArchConfig, DependencyRule, LayerDef};
use codeknife_core::graph::Graph;
use codeknife_core::model::{CodeModel, NodeId};
use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct InferredArch {
    pub config: ArchConfig,
    pub toml: String,
    pub layers_count: usize,
    pub deny_count: usize,
    pub notes: Vec<String>,
}

/// Infers architectural layers and downward dependency constraints from the existing acyclic core.
#[must_use]
pub fn infer_arch(model: &CodeModel, graph: &Graph) -> InferredArch {
    let file_buckets = collect_file_buckets(model);
    let edges = collect_bucket_edges(model, &file_buckets);
    let buckets: BTreeSet<String> = file_buckets.keys().cloned().collect();
    let (ranks, cyclic_buckets) = rank_buckets_topologically(&buckets, &edges);

    let layers = build_layers(&file_buckets, &ranks);
    let deny = build_deny_rules(&ranks, &edges);
    let mut notes = build_notes(graph, &cyclic_buckets);

    let config = ArchConfig {
        layers,
        deny,
        allow_only: Vec::new(),
        private_internals: Vec::new(),
    };
    let toml = render_arch_toml(&config, &notes);
    if config.layers.is_empty() {
        notes.push("fewer than two multi-file directories detected for layering".into());
    }
    InferredArch {
        layers_count: config.layers.len(),
        deny_count: config.deny.len(),
        config,
        toml,
        notes,
    }
}

fn collect_file_buckets(model: &CodeModel) -> BTreeMap<String, String> {
    let mut buckets = BTreeMap::new();
    for f in &model.files {
        if f.is_test_file {
            continue;
        }
        if let Some((name, glob)) = file_bucket_spec(&f.path) {
            buckets.entry(name).or_insert(glob);
        }
    }
    buckets
}

fn file_bucket_spec(path: &str) -> Option<(String, String)> {
    let parts: Vec<&str> = path.split('/').collect();
    if parts.len() <= 1 {
        return None;
    }
    if parts[0] == "crates" {
        return (parts.len() >= 3).then(|| {
            let name = parts[1].to_string();
            (name.clone(), format!("crates/{name}/**"))
        });
    }
    if parts[0] == "src" {
        return (parts.len() >= 3).then(|| {
            let name = parts[1].to_string();
            (name.clone(), format!("src/{name}/**"))
        });
    }
    let top = parts[0].to_string();
    let glob = format!("{top}/**");
    Some((top, glob))
}

fn collect_bucket_edges(
    model: &CodeModel,
    buckets: &BTreeMap<String, String>,
) -> BTreeSet<(String, String)> {
    let mut mod_sample: HashMap<NodeId, String> = HashMap::new();
    for f in &model.files {
        if f.is_test_file {
            continue;
        }
        if let Some((name, _)) = file_bucket_spec(&f.path)
            && buckets.contains_key(&name)
        {
            mod_sample.entry(f.module).or_insert(name);
        }
    }

    let mut edges = BTreeSet::new();
    for imp in &model.imports {
        let from_file = &model.file(imp.from_file).path;
        let Some((from_b, _)) = file_bucket_spec(from_file) else {
            continue;
        };
        if let Some(to_b) = mod_sample.get(&imp.to_module)
            && &from_b != to_b
        {
            edges.insert((from_b, to_b.clone()));
        }
    }
    edges
}

fn rank_buckets_topologically(
    buckets: &BTreeSet<String>,
    edges: &BTreeSet<(String, String)>,
) -> (BTreeMap<String, usize>, Vec<String>) {
    let mut remaining: BTreeSet<String> = buckets.clone();
    let mut ranks = BTreeMap::new();
    let mut rank = 0usize;

    while !remaining.is_empty() {
        let leaves = zero_out_degree_buckets(&remaining, edges);
        if leaves.is_empty() {
            break;
        }
        for name in leaves {
            remaining.remove(&name);
            ranks.insert(name, rank);
        }
        rank += 1;
    }

    let cyclic: Vec<String> = remaining.into_iter().collect();
    for name in &cyclic {
        ranks.insert(name.clone(), rank);
    }
    (ranks, cyclic)
}

fn zero_out_degree_buckets(
    remaining: &BTreeSet<String>,
    edges: &BTreeSet<(String, String)>,
) -> Vec<String> {
    remaining
        .iter()
        .filter(|b| {
            !edges
                .iter()
                .any(|(from, to)| from == *b && remaining.contains(to))
        })
        .cloned()
        .collect()
}

fn build_layers(
    buckets: &BTreeMap<String, String>,
    ranks: &BTreeMap<String, usize>,
) -> Vec<LayerDef> {
    let mut ordered: Vec<(&String, usize)> = buckets
        .keys()
        .map(|k| (k, ranks.get(k).copied().unwrap_or(0)))
        .collect();
    ordered.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.cmp(b.0)));

    ordered
        .into_iter()
        .map(|(name, _)| LayerDef {
            name: name.clone(),
            paths: vec![buckets.get(name).cloned().unwrap_or_default()],
        })
        .collect()
}

fn build_deny_rules(
    ranks: &BTreeMap<String, usize>,
    edges: &BTreeSet<(String, String)>,
) -> Vec<DependencyRule> {
    let names: Vec<&String> = ranks.keys().collect();
    let mut deny = Vec::new();
    for &low in &names {
        let low_r = ranks[low];
        for &high in &names {
            let high_r = ranks[high];
            if low_r < high_r && !edges.contains(&(low.clone(), high.clone())) {
                deny.push(DependencyRule {
                    from: low.clone(),
                    to: high.clone(),
                    reason: Some(format!(
                        "Inferred layer `{low}` (rank {low_r}) must not depend on `{high}` (rank {high_r})"
                    )),
                });
            }
        }
    }
    deny
}

fn build_notes(graph: &Graph, cyclic_buckets: &[String]) -> Vec<String> {
    let mut notes = Vec::new();
    if !cyclic_buckets.is_empty() {
        notes.push(format!(
            "cyclic buckets placed at top rank without inter-cycle deny rules: {}",
            cyclic_buckets.join(", ")
        ));
    }
    if !graph.module_cycles.is_empty() {
        notes.push(format!(
            "repository currently has {} intra-module cycle(s); inspect `codeknife arch`",
            graph.module_cycles.len()
        ));
    }
    notes
}

fn render_arch_toml(cfg: &ArchConfig, notes: &[String]) -> String {
    let mut header = String::from("# Generated by `codeknife arch --infer`\n");
    for n in notes {
        header.push_str(&format!("# NOTE: {n}\n"));
    }
    header.push('\n');
    let body = toml::to_string_pretty(cfg).unwrap_or_default();
    format!("{header}{body}")
}
