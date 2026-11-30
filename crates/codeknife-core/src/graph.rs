//! Wrapper-transparent dependency graph, Tarjan SCC detection, and LCOM4 cohesion clustering.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

pub use crate::graph_algo::{CohesionCluster, tarjan_scc};
use crate::model::{
    CodeModel, Item, ItemId, ItemKind, ModuleTree, NodeId, RefKind, Reference, TangleId, ThingId,
    WrapperKind,
};

#[derive(Debug, Clone)]
pub struct Thing {
    pub id: ThingId,
    pub item: ItemId,
    pub home: NodeId,
    pub name: String,
    pub members: Vec<ItemId>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResolvedUse {
    pub ref_idx: usize,
    pub user_thing: Option<ThingId>,
    pub user_item: Option<ItemId>,
    pub target_item: ItemId,
    pub target_thing: Option<ThingId>,
    pub through_wrapper: Option<ItemId>,
    pub kind: RefKind,
    pub from_module: NodeId,
    pub line: usize,
}

pub struct Graph {
    pub things: Vec<Thing>,
    pub thing_of: Vec<Option<ThingId>>,
    pub uses: Vec<ResolvedUse>,
    pub module_cycles: Vec<Vec<NodeId>>,
    pub tangles: Vec<Vec<ThingId>>,
    pub tangle_of: Vec<Option<TangleId>>,
    pub inbound_calls: HashMap<ItemId, Vec<ItemId>>,
    pub outbound_calls: HashMap<ItemId, Vec<ItemId>>,
}

type EdgeMaps = (
    Vec<Vec<usize>>,
    HashMap<ItemId, Vec<ItemId>>,
    HashMap<ItemId, Vec<ItemId>>,
);

impl Graph {
    /// Builds the wrapper-transparent symbol & module graph from a populated `CodeModel`.
    #[must_use]
    pub fn build(model: &CodeModel) -> Self {
        let (things, thing_of) = build_things(model);
        let uses = build_uses(model, &thing_of);
        let (thing_adj, inbound_calls, outbound_calls) = collect_edge_maps(&uses, things.len());
        let (tangles, tangle_of) = compute_tangles(&thing_adj, things.len());
        let module_cycles = compute_module_cycles(model);

        Self {
            things,
            thing_of,
            uses,
            module_cycles,
            tangles,
            tangle_of,
            inbound_calls,
            outbound_calls,
        }
    }

    /// Computes LCOM4 connected components across `methods` using shared fields and intra-type calls.
    #[must_use]
    pub fn lcom4_clusters(
        methods: &[&Item],
        internal_calls: &HashMap<ItemId, Vec<ItemId>>,
    ) -> Vec<CohesionCluster> {
        crate::graph_algo::lcom4_clusters(methods, internal_calls)
    }
}

fn collect_edge_maps(uses: &[ResolvedUse], thing_count: usize) -> EdgeMaps {
    let mut thing_adj = vec![Vec::new(); thing_count];
    let mut inbound_calls: HashMap<ItemId, Vec<ItemId>> = HashMap::new();
    let mut outbound_calls: HashMap<ItemId, Vec<ItemId>> = HashMap::new();

    for u in uses {
        if let (Some(ut), Some(tt)) = (u.user_thing, u.target_thing)
            && ut != tt
        {
            thing_adj[ut.0 as usize].push(tt.0 as usize);
        }
        if u.kind == RefKind::Call
            && let Some(caller) = u.user_item
        {
            outbound_calls
                .entry(caller)
                .or_default()
                .push(u.target_item);
            inbound_calls.entry(u.target_item).or_default().push(caller);
        }
    }
    (thing_adj, inbound_calls, outbound_calls)
}

fn compute_tangles(
    thing_adj: &[Vec<usize>],
    count: usize,
) -> (Vec<Vec<ThingId>>, Vec<Option<TangleId>>) {
    let tangles: Vec<Vec<ThingId>> = tarjan_scc(thing_adj)
        .into_iter()
        .filter(|scc| scc.len() >= 2)
        .map(|scc| scc.into_iter().map(|i| ThingId(i as u32)).collect())
        .collect();
    let mut tangle_of = vec![None; count];
    for (tid, members) in tangles.iter().enumerate() {
        for &m in members {
            tangle_of[m.0 as usize] = Some(TangleId(tid as u32));
        }
    }
    (tangles, tangle_of)
}

fn build_things(model: &CodeModel) -> (Vec<Thing>, Vec<Option<ThingId>>) {
    let mut things = Vec::new();
    let mut thing_of = vec![None; model.items.len()];
    let mut owner_map = HashMap::new();

    for item in &model.items {
        if is_type_item(item.kind) {
            let tid = push_thing(&mut things, &mut thing_of, item);
            owner_map.insert((item.module, item.name.clone()), tid);
        }
    }
    for item in &model.items {
        attach_item_to_thing(item, &owner_map, &mut things, &mut thing_of);
    }
    (things, thing_of)
}

fn is_type_item(kind: ItemKind) -> bool {
    matches!(
        kind,
        ItemKind::Struct | ItemKind::Class | ItemKind::Enum | ItemKind::Trait | ItemKind::Interface
    )
}

fn push_thing(things: &mut Vec<Thing>, thing_of: &mut [Option<ThingId>], item: &Item) -> ThingId {
    let tid = ThingId(things.len() as u32);
    things.push(Thing {
        id: tid,
        item: item.id,
        home: item.module,
        name: item.qual_name.clone(),
        members: vec![item.id],
    });
    thing_of[item.id.0 as usize] = Some(tid);
    tid
}

fn attach_item_to_thing(
    item: &Item,
    owner_map: &HashMap<(NodeId, String), ThingId>,
    things: &mut Vec<Thing>,
    thing_of: &mut [Option<ThingId>],
) {
    if thing_of[item.id.0 as usize].is_some() {
        return;
    }
    let owner_tid = item
        .owner_type
        .and_then(|oid| thing_of[oid.0 as usize])
        .or_else(|| {
            item.owner_name
                .as_ref()
                .and_then(|name| owner_map.get(&(item.module, name.clone())).copied())
        });
    if let Some(tid) = owner_tid {
        thing_of[item.id.0 as usize] = Some(tid);
        things[tid.0 as usize].members.push(item.id);
    } else if !item.is_test
        && matches!(
            item.kind,
            ItemKind::Function | ItemKind::Const | ItemKind::Route
        )
    {
        push_thing(things, thing_of, item);
    }
}

fn unwrap_target(
    model: &CodeModel,
    mut target: ItemId,
) -> (ItemId, Option<ItemId>, Option<RefKind>) {
    let mut through = None;
    let mut override_kind = None;
    let mut seen = HashSet::new();
    while seen.insert(target) {
        let Some(next) = step_wrapper(model, target, &mut through, &mut override_kind) else {
            break;
        };
        target = next;
    }
    (target, through, override_kind)
}

fn step_wrapper(
    model: &CodeModel,
    target: ItemId,
    through: &mut Option<ItemId>,
    override_kind: &mut Option<RefKind>,
) -> Option<ItemId> {
    match model.wrappers.get(&target)? {
        WrapperKind::Forwarder { target: next } => {
            *through = through.or(Some(target));
            Some(*next)
        }
        WrapperKind::FieldAccessor { field, mutable } => {
            *through = through.or(Some(target));
            *override_kind = Some(if *mutable {
                RefKind::FieldWrite
            } else {
                RefKind::FieldRead
            });
            Some(*field)
        }
    }
}

fn build_uses(model: &CodeModel, thing_of: &[Option<ThingId>]) -> Vec<ResolvedUse> {
    model
        .references
        .iter()
        .enumerate()
        .filter_map(|(idx, r)| resolve_single_use(model, thing_of, idx, r))
        .collect()
}

fn resolve_single_use(
    model: &CodeModel,
    thing_of: &[Option<ThingId>],
    idx: usize,
    r: &Reference,
) -> Option<ResolvedUse> {
    if r.in_test {
        return None;
    }
    let raw_target = r.target_item?;
    if model.wrappers.contains_key(&raw_target)
        && r.from_item
            .is_some_and(|from| model.wrappers.contains_key(&from))
    {
        return None;
    }
    let (target_item, through, kind_override) = unwrap_target(model, raw_target);
    Some(ResolvedUse {
        ref_idx: idx,
        user_thing: r.from_item.and_then(|id| thing_of[id.0 as usize]),
        user_item: r.from_item,
        target_item,
        target_thing: thing_of[target_item.0 as usize],
        through_wrapper: through,
        kind: kind_override.unwrap_or(r.kind),
        from_module: r.from_module,
        line: r.line,
    })
}

fn is_parent_child_modules(tree: &ModuleTree, a: NodeId, b: NodeId) -> bool {
    if tree.ancestors(a).contains(&b) || tree.ancestors(b).contains(&a) {
        return true;
    }
    let (Some(na), Some(nb)) = (tree.get(a), tree.get(b)) else {
        return false;
    };
    is_qual_prefix(&na.qual_name, &nb.qual_name) || is_qual_prefix(&nb.qual_name, &na.qual_name)
}

fn is_qual_prefix(parent: &str, child: &str) -> bool {
    if parent.is_empty() || child.len() <= parent.len() || !child.starts_with(parent) {
        return false;
    }
    let rest = &child[parent.len()..];
    rest.starts_with("::") || rest.starts_with('/') || rest.starts_with('.')
}

fn compute_module_cycles(model: &CodeModel) -> Vec<Vec<NodeId>> {
    let mut adj: Vec<BTreeSet<usize>> = vec![BTreeSet::new(); model.tree.len()];
    for edge in &model.imports {
        record_mod_edge(&model.tree, edge.from_module, edge.to_module, &mut adj);
    }
    for r in &model.references {
        if !r.in_test
            && let Some(tm) = r.target_module
        {
            record_mod_edge(&model.tree, r.from_module, tm, &mut adj);
        }
    }
    let adj_vecs: Vec<Vec<usize>> = adj.into_iter().map(|s| s.into_iter().collect()).collect();
    tarjan_scc(&adj_vecs)
        .into_iter()
        .filter(|scc| scc.len() >= 2)
        .map(|scc| scc.into_iter().map(|i| NodeId(i as u32)).collect())
        .collect()
}

fn record_mod_edge(tree: &ModuleTree, from: NodeId, to: NodeId, adj: &mut [BTreeSet<usize>]) {
    if from != to && !is_parent_child_modules(tree, from, to) {
        adj[from.0 as usize].insert(to.0 as usize);
    }
}

/// Summarizes edge weights between modules for reporting cycle break costs.
#[must_use]
pub fn module_edge_counts(model: &CodeModel) -> BTreeMap<(NodeId, NodeId), usize> {
    let mut counts = BTreeMap::new();
    for edge in &model.imports {
        if edge.from_module != edge.to_module {
            *counts
                .entry((edge.from_module, edge.to_module))
                .or_insert(0) += 1;
        }
    }
    counts
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{ItemMetrics, Language, NewNode, NodeKind, Visibility};

    #[test]
    fn tarjan_finds_cycles_and_ignores_acyclic_nodes() {
        let adj = vec![vec![1], vec![0, 2], vec![3], vec![]];
        let sccs: Vec<Vec<usize>> = tarjan_scc(&adj)
            .into_iter()
            .filter(|s| s.len() > 1)
            .collect();
        assert_eq!(sccs, vec![vec![0, 1]]);
    }

    #[test]
    fn wrapper_transparent_use_resolves_to_underlying_field() {
        let mut model = CodeModel {
            tree: ModuleTree::new(),
            ..Default::default()
        };
        let m1 = model.tree.add_node(NewNode {
            kind: NodeKind::Module,
            name: "m1".into(),
            qual_name: "m1".into(),
            parent: NodeId(0),
            dir_path: "src".into(),
            language: Some(Language::Rust),
            is_library_root: false,
        });
        let mk_item = |id: u32, kind: ItemKind, name: &str| Item {
            id: ItemId(id),
            file: crate::model::FileId(0),
            module: m1,
            kind,
            name: name.into(),
            qual_name: format!("m1::{name}"),
            owner_name: Some("Queue".into()),
            owner_type: Some(ItemId(0)),
            visibility: Visibility::Public,
            trait_impl: false,
            is_async: false,
            is_test: false,
            is_entrypoint: false,
            is_mutating_method: false,
            start_line: 1,
            end_line: 5,
            start_byte: 0,
            end_byte: 10,
            metrics: ItemMetrics::default(),
            params: Vec::new(),
            fields: Vec::new(),
            body_sha256: String::new(),
            norm_tokens: Vec::new(),
            statement_blocks: Vec::new(),
            accessed_fields: Vec::new(),
            guarded_params: Vec::new(),
        };
        model.items.push(mk_item(0, ItemKind::Struct, "Queue"));
        model.items.push(mk_item(1, ItemKind::Field, "items"));
        model.items.push(mk_item(2, ItemKind::Method, "get_items"));
        model.items.push(mk_item(3, ItemKind::Function, "caller"));
        model.wrappers.insert(
            ItemId(2),
            WrapperKind::FieldAccessor {
                field: ItemId(1),
                mutable: false,
            },
        );
        model.references.push(Reference {
            from_file: crate::model::FileId(0),
            from_module: m1,
            from_item: Some(ItemId(3)),
            target_name: "get_items".into(),
            target_item: Some(ItemId(2)),
            target_module: Some(m1),
            kind: RefKind::Call,
            line: 10,
            in_test: false,
        });

        let g = Graph::build(&model);
        assert_eq!(g.uses.len(), 1);
        assert_eq!(g.uses[0].target_item, ItemId(1));
        assert_eq!(g.uses[0].through_wrapper, Some(ItemId(2)));
        assert_eq!(g.uses[0].kind, RefKind::FieldRead);
    }

    #[test]
    fn lcom4_separates_disjoint_method_clusters() {
        let m = |id: u32, name: &str, fields: &[&str]| Item {
            id: ItemId(id),
            file: crate::model::FileId(0),
            module: NodeId(0),
            kind: ItemKind::Method,
            name: name.into(),
            qual_name: name.into(),
            owner_name: None,
            owner_type: None,
            visibility: Visibility::Public,
            trait_impl: false,
            is_async: false,
            is_test: false,
            is_entrypoint: false,
            is_mutating_method: false,
            start_line: 1,
            end_line: 10,
            start_byte: 0,
            end_byte: 20,
            metrics: ItemMetrics::default(),
            params: Vec::new(),
            fields: Vec::new(),
            body_sha256: String::new(),
            norm_tokens: Vec::new(),
            statement_blocks: Vec::new(),
            accessed_fields: fields.iter().map(|s| (*s).to_string()).collect(),
            guarded_params: Vec::new(),
        };
        let a = m(0, "load_a", &["conn", "cache"]);
        let b = m(1, "save_a", &["conn"]);
        let c = m(2, "render_b", &["template", "theme"]);
        let d = m(3, "style_b", &["theme"]);
        let clusters = Graph::lcom4_clusters(&[&a, &b, &c, &d], &HashMap::new());
        assert_eq!(clusters.len(), 2);
        assert_eq!(clusters[0].methods, vec!["load_a", "save_a"]);
        assert_eq!(clusters[1].methods, vec!["render_b", "style_b"]);
    }

    #[test]
    fn parent_child_module_edges_do_not_form_cycles() {
        let mut model = CodeModel::default();
        let pkg = model.tree.add_node(NewNode {
            kind: NodeKind::Package,
            name: "demo".into(),
            qual_name: "demo".into(),
            parent: NodeId(0),
            dir_path: "src".into(),
            language: Some(Language::Rust),
            is_library_root: true,
        });
        let sub_a = model.tree.add_node(NewNode {
            kind: NodeKind::Module,
            name: "a".into(),
            qual_name: "demo::a".into(),
            parent: pkg,
            dir_path: "src".into(),
            language: Some(Language::Rust),
            is_library_root: false,
        });
        let sub_b = model.tree.add_node(NewNode {
            kind: NodeKind::Module,
            name: "b".into(),
            qual_name: "demo::b".into(),
            parent: pkg,
            dir_path: "src".into(),
            language: Some(Language::Rust),
            is_library_root: false,
        });
        model.imports.push(crate::model::ImportEdge {
            from_file: crate::model::FileId(0),
            from_module: pkg,
            to_module: sub_a,
            raw_path: "a".into(),
            line: 1,
        });
        model.imports.push(crate::model::ImportEdge {
            from_file: crate::model::FileId(1),
            from_module: sub_a,
            to_module: pkg,
            raw_path: "crate".into(),
            line: 1,
        });
        let g = Graph::build(&model);
        assert!(g.module_cycles.is_empty());

        model.imports.push(crate::model::ImportEdge {
            from_file: crate::model::FileId(1),
            from_module: sub_a,
            to_module: sub_b,
            raw_path: "crate::b".into(),
            line: 2,
        });
        model.imports.push(crate::model::ImportEdge {
            from_file: crate::model::FileId(2),
            from_module: sub_b,
            to_module: sub_a,
            raw_path: "crate::a".into(),
            line: 2,
        });
        let g2 = Graph::build(&model);
        assert_eq!(g2.module_cycles.len(), 1);
    }
}
