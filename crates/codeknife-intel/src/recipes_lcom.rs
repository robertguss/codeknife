//! Exact LCOM4 type-split and file-cohesion partition recipes.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};

use codeknife_core::graph::{CohesionCluster, Graph};
use codeknife_core::model::{CodeModel, Item, ItemId, ItemKind};

use crate::recipe_types::{CohesionSplitRecipe, SplitPartition};

/// Builds a type-level LCOM4 split partition recipe when `owner_id` has >= 2 disjoint clusters.
pub(crate) fn build_type_split_recipe(
    model: &CodeModel,
    graph: &Graph,
    owner_id: ItemId,
) -> Option<CohesionSplitRecipe> {
    let owner = model.item(owner_id);
    let methods = collect_owner_methods(model, owner_id);
    if methods.len() < 2 {
        return None;
    }
    let clusters = Graph::lcom4_clusters(&methods, &graph.outbound_calls);
    if clusters.len() < 2 {
        return None;
    }
    let shared_fields = find_shared_fields(&clusters);
    let by_name: HashMap<&str, &Item> = methods.iter().map(|&m| (m.name.as_str(), m)).collect();
    let partitions = clusters
        .iter()
        .enumerate()
        .map(|(idx, c)| {
            build_type_partition(model, graph, (c, &by_name), (&shared_fields, idx + 1))
        })
        .collect();
    Some(CohesionSplitRecipe {
        scope: "type".into(),
        target: owner.qual_name.clone(),
        shared_fields: shared_fields.into_iter().collect(),
        partitions,
    })
}

fn collect_owner_methods(model: &CodeModel, owner_id: ItemId) -> Vec<&Item> {
    model
        .items
        .iter()
        .filter(|i| {
            i.owner_type == Some(owner_id)
                && i.kind == ItemKind::Method
                && !i.trait_impl
                && !i.is_test
                && !is_trivial_method(&i.name)
        })
        .collect()
}

/// Builds a file-level cohesion partition recipe for a monolithic file with disjoint symbol groups.
pub(crate) fn build_file_split_recipe(
    model: &CodeModel,
    graph: &Graph,
    file_path: &str,
) -> Option<CohesionSplitRecipe> {
    let &fid = model.files_by_path.get(file_path)?;
    let items: Vec<&Item> = model
        .items
        .iter()
        .filter(|i| {
            i.file == fid
                && !i.is_test
                && matches!(
                    i.kind,
                    ItemKind::Function | ItemKind::Method | ItemKind::Struct | ItemKind::Class
                )
        })
        .collect();
    if items.len() < 4 {
        return None;
    }
    let groups = file_connected_components(&items, graph);
    let has_multi = groups.iter().any(|g| g.len() >= 2);
    if groups.len() < 2 || (!has_multi && items.len() < 4) {
        return None;
    }
    let partitions = groups
        .iter()
        .enumerate()
        .map(|(idx, grp)| build_file_partition(model, graph, grp, idx + 1))
        .collect();
    Some(CohesionSplitRecipe {
        scope: "file".into(),
        target: file_path.to_string(),
        shared_fields: Vec::new(),
        partitions,
    })
}

fn find_shared_fields(clusters: &[CohesionCluster]) -> BTreeSet<String> {
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    for c in clusters {
        for f in &c.fields {
            *counts.entry(f.as_str()).or_insert(0) += 1;
        }
    }
    counts
        .into_iter()
        .filter(|(_, n)| *n >= 2)
        .map(|(f, _)| f.to_string())
        .collect()
}

fn build_type_partition(
    model: &CodeModel,
    graph: &Graph,
    (cluster, method_by_name): (&CohesionCluster, &HashMap<&str, &Item>),
    (shared_fields, part_idx): (&BTreeSet<String>, usize),
) -> SplitPartition {
    let member_ids: HashSet<ItemId> = cluster
        .methods
        .iter()
        .filter_map(|name| method_by_name.get(name.as_str()).map(|i| i.id))
        .collect();
    let methods: Vec<String> = cluster
        .methods
        .iter()
        .map(|name| match method_by_name.get(name.as_str()) {
            Some(it) => format!("{name} (L{})", it.start_line),
            None => name.clone(),
        })
        .collect();
    let fields: Vec<String> = cluster
        .fields
        .iter()
        .filter(|f| !shared_fields.contains(f.as_str()))
        .cloned()
        .collect();
    let (inbound_callers, outbound_deps) = collect_boundary_edges(model, graph, &member_ids, None);
    let suggested_name = suggest_partition_name(&cluster.methods, &fields, part_idx);
    SplitPartition {
        suggested_name,
        methods,
        fields,
        inbound_callers,
        outbound_deps,
    }
}

fn file_connected_components<'a>(items: &[&'a Item], graph: &Graph) -> Vec<Vec<&'a Item>> {
    let id_to_idx: HashMap<ItemId, usize> = items
        .iter()
        .enumerate()
        .map(|(idx, it)| (it.id, idx))
        .collect();
    let mut adj = vec![BTreeSet::new(); items.len()];
    link_file_items(items, graph, &id_to_idx, &mut adj);
    let mut visited = vec![false; items.len()];
    let mut groups = Vec::new();
    for start in 0..items.len() {
        if visited[start] {
            continue;
        }
        groups.push(bfs_component(start, items, &adj, &mut visited));
    }
    groups.sort_by(|a, b| {
        b.len()
            .cmp(&a.len())
            .then_with(|| a[0].start_line.cmp(&b[0].start_line))
    });
    groups
}

fn link_file_items(
    items: &[&Item],
    graph: &Graph,
    id_to_idx: &HashMap<ItemId, usize>,
    adj: &mut [BTreeSet<usize>],
) {
    for (idx, item) in items.iter().enumerate() {
        if let Some(oid) = item.owner_type
            && let Some(&oi) = id_to_idx.get(&oid)
        {
            adj[idx].insert(oi);
            adj[oi].insert(idx);
        }
        for &callee in graph.outbound_calls.get(&item.id).into_iter().flatten() {
            if let Some(&ci) = id_to_idx.get(&callee)
                && ci != idx
            {
                adj[idx].insert(ci);
                adj[ci].insert(idx);
            }
        }
    }
}

fn bfs_component<'a>(
    start: usize,
    items: &[&'a Item],
    adj: &[BTreeSet<usize>],
    visited: &mut [bool],
) -> Vec<&'a Item> {
    let mut q = VecDeque::from([start]);
    visited[start] = true;
    let mut grp = Vec::new();
    while let Some(u) = q.pop_front() {
        grp.push(items[u]);
        for &v in &adj[u] {
            if !visited[v] {
                visited[v] = true;
                q.push_back(v);
            }
        }
    }
    grp.sort_by_key(|i| i.start_line);
    grp
}

fn build_file_partition(
    model: &CodeModel,
    graph: &Graph,
    group: &[&Item],
    part_idx: usize,
) -> SplitPartition {
    let member_ids: HashSet<ItemId> = group.iter().map(|i| i.id).collect();
    let file_id = group.first().map(|i| i.file);
    let raw_names: Vec<String> = group.iter().map(|i| i.name.clone()).collect();
    let methods: Vec<String> = group
        .iter()
        .map(|i| format!("{} (L{})", i.name, i.start_line))
        .collect();
    let mut fields = BTreeSet::new();
    for item in group {
        fields.extend(item.fields.iter().cloned());
    }
    let field_vec: Vec<String> = fields.into_iter().collect();
    let (inbound_callers, outbound_deps) =
        collect_boundary_edges(model, graph, &member_ids, file_id);
    let suggested_name = suggest_partition_name(&raw_names, &field_vec, part_idx);
    SplitPartition {
        suggested_name,
        methods,
        fields: field_vec,
        inbound_callers,
        outbound_deps,
    }
}

fn collect_boundary_edges(
    model: &CodeModel,
    graph: &Graph,
    members: &HashSet<ItemId>,
    exclude_file: Option<codeknife_core::model::FileId>,
) -> (Vec<String>, Vec<String>) {
    let mut callers = BTreeSet::new();
    let mut deps = BTreeSet::new();
    for &id in members {
        push_external_ids(
            model,
            graph.inbound_calls.get(&id),
            (members, exclude_file),
            &mut callers,
        );
        push_external_ids(
            model,
            graph.outbound_calls.get(&id),
            (members, exclude_file),
            &mut deps,
        );
    }
    (
        callers.into_iter().take(6).collect(),
        deps.into_iter().take(6).collect(),
    )
}

fn push_external_ids(
    model: &CodeModel,
    edges: Option<&Vec<ItemId>>,
    (members, exclude_file): (&HashSet<ItemId>, Option<codeknife_core::model::FileId>),
    out: &mut BTreeSet<String>,
) {
    for &other in edges.into_iter().flatten() {
        if members.contains(&other) {
            continue;
        }
        let it = model.item(other);
        if exclude_file.is_none_or(|fid| it.file != fid) {
            out.insert(it.qual_name.clone());
        }
    }
}

fn suggest_partition_name(methods: &[String], fields: &[String], part_idx: usize) -> String {
    let mut freq: BTreeMap<String, usize> = BTreeMap::new();
    for name in methods.iter().chain(fields.iter()) {
        if let Some(stem) = leading_stem(name) {
            *freq.entry(stem).or_insert(0) += 1;
        }
    }
    let best = freq
        .into_iter()
        .filter(|(k, _)| !is_generic_stem(k))
        .max_by(|a, b| a.1.cmp(&b.1).then_with(|| b.0.cmp(&a.0)));
    match best {
        Some((stem, count)) if count >= 2 || methods.len() <= 2 => capitalize(&stem),
        _ => format!("Part{part_idx}"),
    }
}

fn leading_stem(ident: &str) -> Option<String> {
    let lower = ident.to_ascii_lowercase();
    let raw = lower.split('_').find(|s| s.len() >= 3)?;
    Some(raw.to_string())
}

fn is_generic_stem(stem: &str) -> bool {
    matches!(
        stem,
        "get" | "set" | "run" | "new" | "from" | "into" | "make" | "build" | "check" | "handle"
    )
}

fn capitalize(s: &str) -> String {
    let mut chars = s.chars();
    match chars.next() {
        Some(first) => format!("{}{}", first.to_ascii_uppercase(), chars.as_str()),
        None => String::new(),
    }
}

fn is_trivial_method(name: &str) -> bool {
    matches!(name, "new" | "default" | "from" | "into")
        || name.starts_with("with_")
        || name.starts_with("set_")
        || name.starts_with("get_")
        || name.starts_with("is_")
}
