//! Blade 10: Reverse-BFS transitive caller cone & cross-boundary SQL/HTTP/env/wire contract blast radius.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};

use anyhow::Result;
use codeknife_core::finding::{AsciiPicture, Blade, Finding, RelatedSpan, Severity, Span};
use codeknife_core::graph::Graph;
use codeknife_core::model::{
    BoundaryKind, BoundaryToken, CodeModel, Item, ItemId, ItemKind, RefKind,
};

#[derive(Debug, Clone, Default)]
pub struct BlastOptions {
    pub symbol: Option<String>,
}

#[derive(Debug, Clone)]
pub struct BlastCone {
    pub symbol: String,
    pub file: String,
    pub upstream_callers: usize,
    pub affected_files: usize,
    pub entrypoints: Vec<String>,
    pub tests: Vec<String>,
    pub boundary_hits: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub struct BlastResult {
    pub findings: Vec<Finding>,
    pub symbol_cones: BTreeMap<String, BlastCone>,
    pub notes: Vec<String>,
}

/// Traces upstream caller cones and cross-language boundary contracts for targeted or changed symbols.
pub fn analyze(
    model: &CodeModel,
    graph: &Graph,
    changed_files: Option<&BTreeSet<String>>,
    opts: &BlastOptions,
) -> Result<BlastResult> {
    let mut res = BlastResult::default();
    let contracts_by_key = index_contracts(model);
    let contracts_by_item = index_contracts_by_item(model);
    let test_inbound = index_test_callers(model);

    let targets = select_targets(
        model,
        graph,
        changed_files,
        opts.symbol.as_deref(),
        &mut res.notes,
    );
    if targets.is_empty() && opts.symbol.is_some() {
        return Ok(res);
    }

    let explicit_mode = opts.symbol.is_some() || changed_files.is_some();

    for target_id in targets {
        let target = model.item(target_id);
        let file = model.file(target.file);
        let (cone_ids, test_ids) = reverse_bfs_with_tests(graph, &test_inbound, target_id);

        let mut upstream_callers = 0usize;
        let mut affected_files = BTreeSet::new();
        affected_files.insert(file.path.clone());
        let mut entrypoints = BTreeSet::new();
        let mut tests = BTreeSet::new();
        let mut evidence = Vec::new();

        for &tid in &test_ids {
            let t_item = model.item(tid);
            let t_file = model.file(t_item.file);
            tests.insert(t_item.qual_name.clone());
            if evidence.len() < 10 {
                evidence.push(RelatedSpan {
                    file: t_file.path.clone(),
                    line: t_item.start_line,
                    label: format!("covering test: {}", t_item.qual_name),
                });
            }
        }

        for &id in &cone_ids {
            let item = model.item(id);
            let item_file = model.file(item.file);
            affected_files.insert(item_file.path.clone());
            if id != target_id {
                upstream_callers += 1;
            }
            if item.is_test || item_file.is_test_file {
                tests.insert(item.qual_name.clone());
            } else if item.is_entrypoint
                || matches!(item.kind, ItemKind::Route)
                || (item_file.is_entry_file && id != target_id)
            {
                entrypoints.insert(item.qual_name.clone());
                if evidence.len() < 8 {
                    evidence.push(RelatedSpan {
                        file: item_file.path.clone(),
                        line: item.start_line,
                        label: format!("entrypoint reaches {} via caller cone", target.name),
                    });
                }
            } else if id != target_id && evidence.len() < 8 {
                evidence.push(RelatedSpan {
                    file: item_file.path.clone(),
                    line: item.start_line,
                    label: format!("caller: {}", item.qual_name),
                });
            }
        }

        // Cross-language / cross-file boundary tokens touched inside this cone
        let mut boundary_hits = BTreeSet::new();
        let mut contract_spans: Vec<RelatedSpan> = Vec::new();
        for &tid in &test_ids {
            let t_item = model.item(tid);
            let t_file = model.file(t_item.file);
            tests.insert(t_item.qual_name.clone());
            if evidence.len() < 10 {
                evidence.push(RelatedSpan {
                    file: t_file.path.clone(),
                    line: t_item.start_line,
                    label: format!("covering test: {}", t_item.qual_name),
                });
            }
        }

        for &id in &cone_ids {
            if let Some(tokens) = contracts_by_item.get(&id) {
                for tok in tokens {
                    if let Some(peers) = contracts_by_key.get(&(tok.kind, tok.token.clone()))
                        && peers.len() > 1
                    {
                        let peer_langs: BTreeSet<_> =
                            peers.iter().map(|p| model.file(p.file).language).collect();
                        let label = format!("{}:{}", kind_tag(tok.kind), tok.token);
                        boundary_hits.insert(label.clone());
                        for p in peers {
                            let pf = model.file(p.file);
                            if (p.file != tok.file || peer_langs.len() > 1)
                                && contract_spans.len() < 10
                            {
                                contract_spans.push(RelatedSpan {
                                    file: pf.path.clone(),
                                    line: p.line,
                                    label: format!("{} consumer ({})", label, pf.language.as_str()),
                                });
                            }
                        }
                    }
                }
            }
        }

        let cone = BlastCone {
            symbol: target.qual_name.clone(),
            file: file.path.clone(),
            upstream_callers,
            affected_files: affected_files.len(),
            entrypoints: entrypoints.iter().cloned().collect(),
            tests: tests.iter().cloned().collect(),
            boundary_hits: boundary_hits.iter().cloned().collect(),
        };

        let should_emit_impact = if explicit_mode {
            true
        } else {
            cone.affected_files >= 4 && (!cone.entrypoints.is_empty() || cone.upstream_callers >= 5)
        };

        if should_emit_impact {
            let unguarded_wide_impact =
                cone.affected_files >= 4 && cone.tests.is_empty() && !target.is_entrypoint;
            let severity = if unguarded_wide_impact
                || (explicit_mode && cone.affected_files >= 5 && cone.tests.is_empty())
            {
                Severity::Warning
            } else {
                Severity::Info
            };
            res.findings.push(
                Finding::new(
                    "CK_BLAST_IMPACT",
                    Blade::Blast,
                    severity,
                    Span::lines(&file.path, target.start_line, target.end_line)
                        .with_symbol(&target.qual_name),
                    format!(
                        "Blast radius for `{}`: {} upstream caller(s) across {} file(s), {} entrypoint(s), {} test(s)",
                        target.qual_name,
                        cone.upstream_callers,
                        cone.affected_files,
                        cone.entrypoints.len(),
                        cone.tests.len()
                    ),
                    if cone.tests.is_empty() {
                        "Add tests covering the affected entrypoints before modifying this symbol."
                    } else {
                        "Verify the impacted entrypoints and callers listed in evidence."
                    },
                )
                .with_impact(if severity == Severity::Warning { 74.0 } else { 35.0 })
                .with_metric(cone.affected_files as f64)
                .with_picture(AsciiPicture::Bar {
                    label: "blast".into(),
                    length: cone.affected_files.clamp(1, 30),
                    most: 30,
                })
                .with_evidence(evidence),
            );
        }

        if !contract_spans.is_empty() {
            let severity = if explicit_mode {
                Severity::Warning
            } else {
                Severity::Info
            };
            res.findings.push(
                Finding::new(
                    "CK_BLAST_CONTRACT",
                    Blade::Blast,
                    severity,
                    Span::lines(&file.path, target.start_line, target.end_line)
                        .with_symbol(&target.qual_name),
                    format!(
                        "Cross-boundary contract in `{}` touches [{}] shared across {} peer reference(s)",
                        target.qual_name,
                        cone.boundary_hits.join(", "),
                        contract_spans.len()
                    ),
                    "Keep producer and cross-file/cross-language contract consumers synchronized.",
                )
                .with_impact(if severity == Severity::Warning { 78.0 } else { 40.0 })
                .with_metric(contract_spans.len() as f64)
                .with_evidence(contract_spans),
            );
        }

        res.symbol_cones.insert(target.qual_name.clone(), cone);
    }

    Ok(res)
}

fn select_targets(
    model: &CodeModel,
    graph: &Graph,
    changed_files: Option<&BTreeSet<String>>,
    requested_symbol: Option<&str>,
    notes: &mut Vec<String>,
) -> Vec<ItemId> {
    if let Some(sym) = requested_symbol {
        let mut matched: Vec<ItemId> = model
            .items
            .iter()
            .filter(|i| matches_symbol(i, sym))
            .map(|i| i.id)
            .collect();
        if matched.is_empty() {
            notes.push(format!("no symbol matched `{sym}` in codebase model"));
        }
        matched.truncate(20);
        return matched;
    }

    if let Some(filter) = changed_files {
        let mut ids: Vec<ItemId> = model
            .items
            .iter()
            .filter(|i| {
                !i.is_test
                    && matches!(
                        i.kind,
                        ItemKind::Function | ItemKind::Method | ItemKind::Route
                    )
                    && filter.contains(&model.file(i.file).path)
            })
            .map(|i| i.id)
            .collect();
        ids.truncate(30);
        return ids;
    }

    let mut ranked: Vec<(usize, ItemId)> = model
        .items
        .iter()
        .filter(|i| {
            !i.is_test
                && matches!(
                    i.kind,
                    ItemKind::Function | ItemKind::Method | ItemKind::Route
                )
                && !model.file(i.file).is_test_file
        })
        .filter_map(|i| {
            let deg = graph.inbound_calls.get(&i.id).map(Vec::len).unwrap_or(0);
            (deg >= 2).then_some((deg, i.id))
        })
        .collect();
    ranked.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.0.cmp(&b.1.0)));
    ranked.into_iter().take(20).map(|(_, id)| id).collect()
}

fn matches_symbol(item: &Item, query: &str) -> bool {
    item.name == query
        || item.qual_name == query
        || item.qual_name.ends_with(&format!("::{query}"))
        || item.qual_name.ends_with(&format!(".{query}"))
        || item.qual_name.ends_with(&format!("/{query}"))
}

fn index_test_callers(model: &CodeModel) -> HashMap<ItemId, Vec<ItemId>> {
    let mut map: HashMap<ItemId, Vec<ItemId>> = HashMap::new();
    for r in &model.references {
        if r.in_test
            && r.kind == RefKind::Call
            && let (Some(caller), Some(target)) = (r.from_item, r.target_item)
        {
            map.entry(target).or_default().push(caller);
        }
    }
    map
}

fn reverse_bfs_with_tests(
    graph: &Graph,
    test_inbound: &HashMap<ItemId, Vec<ItemId>>,
    start: ItemId,
) -> (Vec<ItemId>, Vec<ItemId>) {
    let mut visited = HashSet::new();
    let mut queue = VecDeque::new();
    let mut order = Vec::new();
    visited.insert(start);
    queue.push_back(start);

    while let Some(cur) = queue.pop_front() {
        order.push(cur);
        if let Some(callers) = graph.inbound_calls.get(&cur) {
            for &caller in callers {
                if visited.insert(caller) {
                    queue.push_back(caller);
                }
            }
        }
    }

    let mut test_visited = HashSet::new();
    let mut tests = Vec::new();
    for &prod_id in &order {
        if let Some(callers) = test_inbound.get(&prod_id) {
            for &tc in callers {
                if test_visited.insert(tc) {
                    tests.push(tc);
                }
            }
        }
    }
    (order, tests)
}

fn index_contracts(model: &CodeModel) -> HashMap<(BoundaryKind, String), Vec<&BoundaryToken>> {
    let mut map: HashMap<(BoundaryKind, String), Vec<&BoundaryToken>> = HashMap::new();
    for tok in &model.contracts {
        let norm = tok.token.trim().to_ascii_lowercase();
        if norm.is_empty() {
            continue;
        }
        map.entry((tok.kind, norm)).or_default().push(tok);
    }
    map
}

fn index_contracts_by_item(model: &CodeModel) -> HashMap<ItemId, Vec<&BoundaryToken>> {
    let mut items_by_file: HashMap<_, Vec<&Item>> = HashMap::new();
    for item in &model.items {
        if matches!(
            item.kind,
            ItemKind::Function | ItemKind::Method | ItemKind::Route | ItemKind::Test
        ) {
            items_by_file.entry(item.file).or_default().push(item);
        }
    }

    let mut map: HashMap<ItemId, Vec<&BoundaryToken>> = HashMap::new();
    for tok in &model.contracts {
        if let Some(item_id) = tok.item {
            map.entry(item_id).or_default().push(tok);
            continue;
        }
        if let Some(candidates) = items_by_file.get(&tok.file) {
            // Pick the innermost enclosing callable containing `tok.line`.
            let best = candidates
                .iter()
                .filter(|item| tok.line >= item.start_line && tok.line <= item.end_line)
                .min_by_key(|item| item.end_line.saturating_sub(item.start_line));
            if let Some(item) = best {
                map.entry(item.id).or_default().push(tok);
            }
        }
    }
    map
}

fn kind_tag(kind: BoundaryKind) -> &'static str {
    match kind {
        BoundaryKind::SqlTable => "sql",
        BoundaryKind::HttpRoute => "http",
        BoundaryKind::EnvVar => "env",
        BoundaryKind::WireKey => "wire",
        BoundaryKind::FeatureFlag => "flag",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use codeknife_core::config::Config;
    use codeknife_lang::build_code_model;
    use tempfile::TempDir;

    #[test]
    fn traces_caller_cone_and_cross_language_http_contract() {
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("backend")).unwrap();
        std::fs::create_dir_all(root.join("frontend")).unwrap();

        std::fs::write(
            root.join("backend/orders.py"),
            "def validate_order(total):\n\
             \treturn total > 0\n\
             \n\
             def create_order(total):\n\
             \troute = \"/api/orders\"\n\
             \treturn validate_order(total)\n\
             \n\
             def main():\n\
             \treturn create_order(42)\n",
        )
        .unwrap();

        std::fs::write(
            root.join("backend/test_orders.py"),
            "from orders import create_order\n\
             def test_create_order():\n\
             \tassert create_order(10)\n",
        )
        .unwrap();

        std::fs::write(
            root.join("frontend/api.ts"),
            "export async function submitOrder(amount: number) {\n\
             \treturn fetch('/api/orders', { method: 'POST', body: JSON.stringify({ amount }) });\n\
             }\n",
        )
        .unwrap();

        let cfg = Config::default();
        let model = build_code_model(root, &cfg).unwrap();
        let graph = Graph::build(&model);

        let res = analyze(
            &model,
            &graph,
            None,
            &BlastOptions {
                symbol: Some("validate_order".into()),
            },
        )
        .unwrap();

        assert!(res.findings.iter().any(|f| f.rule == "CK_BLAST_IMPACT"));
        assert!(res.findings.iter().any(|f| f.rule == "CK_BLAST_CONTRACT"));
        let cone = res
            .symbol_cones
            .values()
            .next()
            .expect("validate_order cone must exist");
        assert!(cone.upstream_callers >= 2);
        assert!(!cone.tests.is_empty());
        assert!(cone.boundary_hits.iter().any(|h| h.contains("/api/orders")));
    }
}
