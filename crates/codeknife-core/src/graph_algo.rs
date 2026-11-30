//! Graph algorithms: deterministic Tarjan SCC detection and LCOM4 cohesion clustering.

use std::collections::{BTreeSet, HashMap};

use crate::model::{Item, ItemId};

/// Disjoint cohesive cluster discovered by LCOM4 connected components.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CohesionCluster {
    pub methods: Vec<String>,
    pub fields: Vec<String>,
}

/// Computes LCOM4 connected components across `methods` using shared fields and intra-type calls.
#[must_use]
pub fn lcom4_clusters(
    methods: &[&Item],
    internal_calls: &HashMap<ItemId, Vec<ItemId>>,
) -> Vec<CohesionCluster> {
    if methods.len() <= 1 {
        return Vec::new();
    }
    let adj = build_lcom4_adjacency(methods, internal_calls);
    collect_lcom4_components(methods, &adj)
}

struct LcomGraph<'a> {
    method_idx: HashMap<ItemId, usize>,
    internal_calls: &'a HashMap<ItemId, Vec<ItemId>>,
    adj: Vec<Vec<usize>>,
}

impl LcomGraph<'_> {
    fn link_calls(&mut self, i: usize, method: &Item) {
        let Some(callees) = self.internal_calls.get(&method.id) else {
            return;
        };
        for c in callees {
            if let Some(&j) = self.method_idx.get(c)
                && i != j
            {
                self.adj[i].push(j);
                self.adj[j].push(i);
            }
        }
    }
}

fn build_lcom4_adjacency(
    methods: &[&Item],
    internal_calls: &HashMap<ItemId, Vec<ItemId>>,
) -> Vec<Vec<usize>> {
    let mut graph = LcomGraph {
        method_idx: methods.iter().enumerate().map(|(i, m)| (m.id, i)).collect(),
        internal_calls,
        adj: vec![Vec::new(); methods.len()],
    };
    let mut by_field: HashMap<&str, Vec<usize>> = HashMap::new();

    for (i, m) in methods.iter().enumerate() {
        for f in &m.accessed_fields {
            by_field.entry(f.as_str()).or_default().push(i);
        }
        graph.link_calls(i, m);
    }
    for owners in by_field.values() {
        for win in owners.windows(2) {
            graph.adj[win[0]].push(win[1]);
            graph.adj[win[1]].push(win[0]);
        }
    }
    graph.adj
}

fn collect_lcom4_components(methods: &[&Item], adj: &[Vec<usize>]) -> Vec<CohesionCluster> {
    let mut visited = vec![false; methods.len()];
    let mut clusters = Vec::new();
    for start in 0..methods.len() {
        if !visited[start] {
            clusters.push(walk_component(start, methods, adj, &mut visited));
        }
    }
    clusters
}

fn walk_component(
    start: usize,
    methods: &[&Item],
    adj: &[Vec<usize>],
    visited: &mut [bool],
) -> CohesionCluster {
    let mut stack = vec![start];
    visited[start] = true;
    let mut m_names = BTreeSet::new();
    let mut f_names = BTreeSet::new();
    while let Some(cur) = stack.pop() {
        m_names.insert(methods[cur].name.clone());
        f_names.extend(methods[cur].accessed_fields.iter().cloned());
        for &nxt in &adj[cur] {
            if !visited[nxt] {
                visited[nxt] = true;
                stack.push(nxt);
            }
        }
    }
    CohesionCluster {
        methods: m_names.into_iter().collect(),
        fields: f_names.into_iter().collect(),
    }
}

/// Deterministic Tarjan strongly connected components ordered deterministically.
#[must_use]
pub fn tarjan_scc(adj: &[Vec<usize>]) -> Vec<Vec<usize>> {
    let n = adj.len();
    let mut state = TarjanState {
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
            state.strong_connect(v);
        }
    }
    state.sccs.sort();
    state.sccs
}

struct TarjanState<'a> {
    adj: &'a [Vec<usize>],
    index: usize,
    indices: Vec<Option<usize>>,
    lowlink: Vec<usize>,
    on_stack: Vec<bool>,
    stack: Vec<usize>,
    sccs: Vec<Vec<usize>>,
}

impl TarjanState<'_> {
    fn strong_connect(&mut self, v: usize) {
        self.indices[v] = Some(self.index);
        self.lowlink[v] = self.index;
        self.index += 1;
        self.stack.push(v);
        self.on_stack[v] = true;

        for &w in &self.adj[v] {
            self.visit_edge(v, w);
        }
        if Some(self.lowlink[v]) == self.indices[v] {
            self.pop_scc(v);
        }
    }

    fn visit_edge(&mut self, v: usize, w: usize) {
        if self.indices[w].is_none() {
            self.strong_connect(w);
            self.lowlink[v] = self.lowlink[v].min(self.lowlink[w]);
        } else if self.on_stack[w]
            && let Some(wi) = self.indices[w]
        {
            self.lowlink[v] = self.lowlink[v].min(wi);
        }
    }

    fn pop_scc(&mut self, root: usize) {
        let mut scc = Vec::new();
        while let Some(w) = self.stack.pop() {
            self.on_stack[w] = false;
            scc.push(w);
            if w == root {
                break;
            }
        }
        scc.sort_unstable();
        self.sccs.push(scc);
    }
}
