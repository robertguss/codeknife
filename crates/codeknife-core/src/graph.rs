//! Wrapper-transparent dependency graph, Tarjan SCC detection, and LCOM4 cohesion clustering.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use crate::model::{CodeModel, ItemId, ItemKind, NodeId, RefKind, TangleId, ThingId, WrapperKind};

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

/// Disjoint cohesive cluster discovered by LCOM4 connected components.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CohesionCluster {
    pub methods: Vec<String>,
    pub fields: Vec<String>,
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

impl Graph {
    /// Builds the wrapper-transparent symbol & module graph from a populated `CodeModel`.
    #[must_use]
    pub fn build(model: &CodeModel) -> Self {
        let (things, thing_of) = build_things(model);
        let uses = build_uses(model, &thing_of);

        let mut thing_adj: Vec<Vec<usize>> = vec![Vec::new(); things.len()];
        let mut inbound_calls: HashMap<ItemId, Vec<ItemId>> = HashMap::new();
        let mut outbound_calls: HashMap<ItemId, Vec<ItemId>> = HashMap::new();

        for u in &uses {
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

        let tangles: Vec<Vec<ThingId>> = tarjan_scc(&thing_adj)
            .into_iter()
            .filter(|scc| scc.len() >= 2)
            .map(|scc| scc.into_iter().map(|i| ThingId(i as u32)).collect())
            .collect();

        let mut tangle_of = vec![None; things.len()];
        for (tid, members) in tangles.iter().enumerate() {
            for &m in members {
                tangle_of[m.0 as usize] = Some(TangleId(tid as u32));
            }
        }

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

    /// Computes LCOM4 connected components across a set of methods using shared fields and intra-type calls.
    #[must_use]
    pub fn lcom4_clusters(
        methods: &[&crate::model::Item],
        internal_calls: &HashMap<ItemId, Vec<ItemId>>,
    ) -> Vec<CohesionCluster> {
        if methods.len() <= 1 {
            return Vec::new();
        }
        let n = methods.len();
        let mut method_idx: HashMap<ItemId, usize> = HashMap::with_capacity(n);
        for (i, m) in methods.iter().enumerate() {
            method_idx.insert(m.id, i);
        }

        let mut adj: Vec<Vec<usize>> = vec![Vec::new(); n];
        let mut by_field: HashMap<&str, Vec<usize>> = HashMap::new();
        for (i, m) in methods.iter().enumerate() {
            for f in &m.accessed_fields {
                by_field.entry(f.as_str()).or_default().push(i);
            }
            if let Some(callees) = internal_calls.get(&m.id) {
                for c in callees {
                    if let Some(&j) = method_idx.get(c)
                        && i != j
                    {
                        adj[i].push(j);
                        adj[j].push(i);
                    }
                }
            }
        }
        for owners in by_field.values() {
            for win in owners.windows(2) {
                adj[win[0]].push(win[1]);
                adj[win[1]].push(win[0]);
            }
        }

        let mut visited = vec![false; n];
        let mut clusters = Vec::new();
        for start in 0..n {
            if visited[start] {
                continue;
            }
            let mut stack = vec![start];
            visited[start] = true;
            let mut m_names = BTreeSet::new();
            let mut f_names = BTreeSet::new();
            while let Some(cur) = stack.pop() {
                m_names.insert(methods[cur].name.clone());
                for f in &methods[cur].accessed_fields {
                    f_names.insert(f.clone());
                }
                for &nxt in &adj[cur] {
                    if !visited[nxt] {
                        visited[nxt] = true;
                        stack.push(nxt);
                    }
                }
            }
            clusters.push(CohesionCluster {
                methods: m_names.into_iter().collect(),
                fields: f_names.into_iter().collect(),
            });
        }
        clusters
    }
}

fn build_things(model: &CodeModel) -> (Vec<Thing>, Vec<Option<ThingId>>) {
    let mut things: Vec<Thing> = Vec::new();
    let mut thing_of: Vec<Option<ThingId>> = vec![None; model.items.len()];
    let mut owner_map: HashMap<(NodeId, String), ThingId> = HashMap::new();

    for item in &model.items {
        if matches!(
            item.kind,
            ItemKind::Struct
                | ItemKind::Class
                | ItemKind::Enum
                | ItemKind::Trait
                | ItemKind::Interface
        ) {
            let tid = ThingId(things.len() as u32);
            things.push(Thing {
                id: tid,
                item: item.id,
                home: item.module,
                name: item.qual_name.clone(),
                members: vec![item.id],
            });
            thing_of[item.id.0 as usize] = Some(tid);
            owner_map.insert((item.module, item.name.clone()), tid);
        }
    }

    for item in &model.items {
        if thing_of[item.id.0 as usize].is_some() {
            continue;
        }
        if let Some(owner_id) = item.owner_type
            && let Some(tid) = thing_of[owner_id.0 as usize]
        {
            thing_of[item.id.0 as usize] = Some(tid);
            things[tid.0 as usize].members.push(item.id);
            continue;
        }
        if let Some(owner) = &item.owner_name
            && let Some(&tid) = owner_map.get(&(item.module, owner.clone()))
        {
            thing_of[item.id.0 as usize] = Some(tid);
            things[tid.0 as usize].members.push(item.id);
            continue;
        }
        if matches!(
            item.kind,
            ItemKind::Function | ItemKind::Const | ItemKind::Route
        ) && !item.is_test
        {
            let tid = ThingId(things.len() as u32);
            things.push(Thing {
                id: tid,
                item: item.id,
                home: item.module,
                name: item.qual_name.clone(),
                members: vec![item.id],
            });
            thing_of[item.id.0 as usize] = Some(tid);
        }
    }

    (things, thing_of)
}

fn unwrap_target(
    model: &CodeModel,
    mut target: ItemId,
) -> (ItemId, Option<ItemId>, Option<RefKind>) {
    let mut through = None;
    let mut override_kind = None;
    let mut seen = HashSet::new();
    while seen.insert(target) {
        match model.wrappers.get(&target) {
            Some(WrapperKind::Forwarder { target: next }) => {
                if through.is_none() {
                    through = Some(target);
                }
                target = *next;
            }
            Some(WrapperKind::FieldAccessor { field, mutable }) => {
                if through.is_none() {
                    through = Some(target);
                }
                override_kind = Some(if *mutable {
                    RefKind::FieldWrite
                } else {
                    RefKind::FieldRead
                });
                target = *field;
            }
            None => break,
        }
    }
    (target, through, override_kind)
}

fn build_uses(model: &CodeModel, thing_of: &[Option<ThingId>]) -> Vec<ResolvedUse> {
    let mut uses = Vec::new();
    for (idx, r) in model.references.iter().enumerate() {
        if r.in_test {
            continue;
        }
        let Some(raw_target) = r.target_item else {
            continue;
        };
        if model.wrappers.contains_key(&raw_target)
            && let Some(from_item) = r.from_item
            && model.wrappers.contains_key(&from_item)
        {
            continue;
        }
        let (target_item, through, kind_override) = unwrap_target(model, raw_target);
        let user_thing = r.from_item.and_then(|id| thing_of[id.0 as usize]);
        let target_thing = thing_of[target_item.0 as usize];
        uses.push(ResolvedUse {
            ref_idx: idx,
            user_thing,
            user_item: r.from_item,
            target_item,
            target_thing,
            through_wrapper: through,
            kind: kind_override.unwrap_or(r.kind),
            from_module: r.from_module,
            line: r.line,
        });
    }
    uses
}

fn compute_module_cycles(model: &CodeModel) -> Vec<Vec<NodeId>> {
    let n = model.tree.nodes.len();
    let mut adj: Vec<BTreeSet<usize>> = vec![BTreeSet::new(); n];
    for edge in &model.imports {
        if edge.from_module != edge.to_module {
            adj[edge.from_module.0 as usize].insert(edge.to_module.0 as usize);
        }
    }
    for r in &model.references {
        if r.in_test {
            continue;
        }
        if let Some(tm) = r.target_module
            && tm != r.from_module
        {
            adj[r.from_module.0 as usize].insert(tm.0 as usize);
        }
    }
    let adj_vecs: Vec<Vec<usize>> = adj.into_iter().map(|s| s.into_iter().collect()).collect();
    tarjan_scc(&adj_vecs)
        .into_iter()
        .filter(|scc| scc.len() >= 2)
        .map(|scc| scc.into_iter().map(|i| NodeId(i as u32)).collect())
        .collect()
}

/// Iterative-safe Tarjan strongly connected components ordered deterministically.
#[must_use]
pub fn tarjan_scc(adj: &[Vec<usize>]) -> Vec<Vec<usize>> {
    struct State<'a> {
        adj: &'a [Vec<usize>],
        index: usize,
        indices: Vec<Option<usize>>,
        lowlink: Vec<usize>,
        on_stack: Vec<bool>,
        stack: Vec<usize>,
        sccs: Vec<Vec<usize>>,
    }

    fn strong_connect(v: usize, st: &mut State<'_>) {
        st.indices[v] = Some(st.index);
        st.lowlink[v] = st.index;
        st.index += 1;
        st.stack.push(v);
        st.on_stack[v] = true;

        for &w in &st.adj[v] {
            if st.indices[w].is_none() {
                strong_connect(w, st);
                st.lowlink[v] = st.lowlink[v].min(st.lowlink[w]);
            } else if st.on_stack[w]
                && let Some(wi) = st.indices[w]
            {
                st.lowlink[v] = st.lowlink[v].min(wi);
            }
        }

        if Some(st.lowlink[v]) == st.indices[v] {
            let mut scc = Vec::new();
            while let Some(w) = st.stack.pop() {
                st.on_stack[w] = false;
                scc.push(w);
                if w == v {
                    break;
                }
            }
            scc.sort_unstable();
            st.sccs.push(scc);
        }
    }

    let n = adj.len();
    let mut state = State {
        adj,
        index: 0,
        indices: vec![None; n],
        lowlink: vec![0; n],
        on_stack: vec![false; n],
        stack: Vec::new(),
        sccs: Vec::new(),
    };
    for v in 0..n {
        if state.indices[v].is_none() {
            strong_connect(v, &mut state);
        }
    }
    state.sccs.sort();
    state.sccs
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
    use crate::model::{
        Item, ItemMetrics, Language, ModuleTree, NewNode, NodeKind, Reference, Visibility,
    };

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
}
