//! Caller-cone reverse BFS and boundary contract indexing for blast radius analysis.

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};

use codeknife_core::graph::Graph;
use codeknife_core::model::{
    BoundaryKind, BoundaryToken, CodeModel, Item, ItemId, ItemKind, RefKind,
};

pub(crate) type ContractKeyIndex<'a> = HashMap<(BoundaryKind, String), Vec<&'a BoundaryToken>>;

pub(crate) struct TargetSpec<'a> {
    pub changed_files: Option<&'a BTreeSet<String>>,
    pub requested_symbol: Option<&'a str>,
}

pub(crate) fn select_targets(
    model: &CodeModel,
    graph: &Graph,
    spec: &TargetSpec<'_>,
    notes: &mut Vec<String>,
) -> Vec<ItemId> {
    if let Some(sym) = spec.requested_symbol {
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
    if let Some(filter) = spec.changed_files {
        return select_changed_targets(model, filter);
    }
    select_top_fanin_targets(model, graph)
}

fn select_changed_targets(model: &CodeModel, filter: &BTreeSet<String>) -> Vec<ItemId> {
    let mut ids: Vec<ItemId> = model
        .items
        .iter()
        .filter(|i| is_callable_target(i) && filter.contains(&model.file(i.file).path))
        .map(|i| i.id)
        .collect();
    ids.truncate(30);
    ids
}

fn select_top_fanin_targets(model: &CodeModel, graph: &Graph) -> Vec<ItemId> {
    let mut ranked: Vec<(usize, ItemId)> = model
        .items
        .iter()
        .filter(|i| is_callable_target(i) && !model.file(i.file).is_test_file)
        .filter_map(|i| {
            let deg = graph.inbound_calls.get(&i.id).map_or(0, Vec::len);
            (deg >= 2).then_some((deg, i.id))
        })
        .collect();
    ranked.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.0.cmp(&b.1.0)));
    ranked.into_iter().take(20).map(|(_, id)| id).collect()
}

fn is_callable_target(item: &Item) -> bool {
    !item.is_test
        && matches!(
            item.kind,
            ItemKind::Function | ItemKind::Method | ItemKind::Route
        )
}

fn matches_symbol(item: &Item, query: &str) -> bool {
    item.name == query
        || item.qual_name == query
        || item.qual_name.ends_with(&format!("::{query}"))
        || item.qual_name.ends_with(&format!(".{query}"))
        || item.qual_name.ends_with(&format!("/{query}"))
}

pub(crate) fn index_test_callers(model: &CodeModel) -> HashMap<ItemId, Vec<ItemId>> {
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

pub(crate) fn reverse_bfs_with_tests(
    graph: &Graph,
    test_inbound: &HashMap<ItemId, Vec<ItemId>>,
    start: ItemId,
) -> (Vec<ItemId>, Vec<ItemId>) {
    let order = bfs_inbound_callers(graph, start);
    let mut test_visited = HashSet::new();
    let mut tests = Vec::new();
    for &prod_id in &order {
        for &tc in test_inbound.get(&prod_id).into_iter().flatten() {
            if test_visited.insert(tc) {
                tests.push(tc);
            }
        }
    }
    (order, tests)
}

fn bfs_inbound_callers(graph: &Graph, start: ItemId) -> Vec<ItemId> {
    let mut visited = HashSet::new();
    let mut queue = VecDeque::new();
    let mut order = Vec::new();
    visited.insert(start);
    queue.push_back(start);
    while let Some(cur) = queue.pop_front() {
        order.push(cur);
        for &caller in graph.inbound_calls.get(&cur).into_iter().flatten() {
            if visited.insert(caller) {
                queue.push_back(caller);
            }
        }
    }
    order
}

pub(crate) fn index_contracts(model: &CodeModel) -> ContractKeyIndex<'_> {
    let mut map: ContractKeyIndex<'_> = HashMap::new();
    for tok in &model.contracts {
        let norm = tok.token.trim().to_ascii_lowercase();
        if !norm.is_empty() {
            map.entry((tok.kind, norm)).or_default().push(tok);
        }
    }
    map
}

pub(crate) fn index_contracts_by_item(model: &CodeModel) -> HashMap<ItemId, Vec<&BoundaryToken>> {
    let mut by_file: HashMap<_, Vec<&Item>> = HashMap::new();
    for item in &model.items {
        if matches!(
            item.kind,
            ItemKind::Function | ItemKind::Method | ItemKind::Route | ItemKind::Test
        ) {
            by_file.entry(item.file).or_default().push(item);
        }
    }
    let mut map: HashMap<ItemId, Vec<&BoundaryToken>> = HashMap::new();
    for tok in &model.contracts {
        if let Some(iid) = tok.item.or_else(|| enclosing_item_id(&by_file, tok)) {
            map.entry(iid).or_default().push(tok);
        }
    }
    map
}

fn enclosing_item_id(
    by_file: &HashMap<codeknife_core::model::FileId, Vec<&Item>>,
    tok: &BoundaryToken,
) -> Option<ItemId> {
    by_file
        .get(&tok.file)?
        .iter()
        .filter(|i| tok.line >= i.start_line && tok.line <= i.end_line)
        .min_by_key(|i| i.end_line.saturating_sub(i.start_line))
        .map(|i| i.id)
}
