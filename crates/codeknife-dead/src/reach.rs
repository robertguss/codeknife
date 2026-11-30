//! Entrypoint reachability BFS and unreferenced orphan-file detection.

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};

use codeknife_core::finding::{Blade, Finding, Severity, Span};
use codeknife_core::model::{CodeModel, Item, ItemId, NodeId, Visibility};

use crate::edits::has_entrypoint_attribute;

pub(crate) fn bfs_reachable(model: &CodeModel, include_tests: bool) -> HashSet<ItemId> {
    let adj = build_call_adjacency(model, include_tests);
    let mut visited = HashSet::new();
    let mut queue = VecDeque::new();
    seed_root_items(model, include_tests, &mut visited, &mut queue);
    seed_toplevel_ref_roots(model, include_tests, &mut visited, &mut queue);

    while let Some(cur) = queue.pop_front() {
        for &nxt in adj.get(&cur).into_iter().flatten() {
            if visited.insert(nxt) {
                queue.push_back(nxt);
            }
        }
    }
    visited
}

fn build_call_adjacency(model: &CodeModel, include_tests: bool) -> HashMap<ItemId, Vec<ItemId>> {
    let mut adj: HashMap<ItemId, Vec<ItemId>> = HashMap::new();
    for r in &model.references {
        if (include_tests || !r.in_test)
            && let (Some(from_id), Some(to_id)) = (r.from_item, r.target_item)
        {
            adj.entry(from_id).or_default().push(to_id);
        }
    }
    adj
}

fn seed_root_items(
    model: &CodeModel,
    include_tests: bool,
    visited: &mut HashSet<ItemId>,
    queue: &mut VecDeque<ItemId>,
) {
    for item in &model.items {
        if is_reachability_root(model, item, include_tests) && visited.insert(item.id) {
            queue.push_back(item.id);
        }
    }
}

fn is_reachability_root(model: &CodeModel, item: &Item, include_tests: bool) -> bool {
    if item.is_entrypoint
        || item.trait_impl
        || (include_tests && item.is_test)
        || has_entrypoint_attribute(model.file(item.file), item)
    {
        return true;
    }
    if item.visibility != Visibility::Public {
        return false;
    }
    let file = model.file(item.file);
    let mod_is_lib = model
        .tree
        .get(item.module)
        .is_some_and(|n| n.is_library_root);
    let ancestor_is_lib = model
        .tree
        .ancestors(item.module)
        .into_iter()
        .any(|aid| model.tree.get(aid).is_some_and(|n| n.is_library_root));
    file.is_entry_file || ancestor_is_lib || mod_is_lib
}

fn seed_toplevel_ref_roots(
    model: &CodeModel,
    include_tests: bool,
    visited: &mut HashSet<ItemId>,
    queue: &mut VecDeque<ItemId>,
) {
    for r in &model.references {
        if (include_tests || !r.in_test)
            && r.from_item.is_none()
            && let Some(tid) = r.target_item
            && visited.insert(tid)
        {
            queue.push_back(tid);
        }
    }
}

pub(crate) fn check_orphan_files(
    model: &CodeModel,
    reachable: &HashSet<ItemId>,
    changed_files: Option<&BTreeSet<String>>,
    out: &mut Vec<Finding>,
) {
    let imported_modules = collect_imported_modules(model);
    for file in &model.files {
        if file.is_test_file
            || file.is_entry_file
            || changed_files.is_some_and(|f| !f.contains(&file.path))
        {
            continue;
        }
        let has_prod_item = model.items.iter().any(|i| i.file == file.id && !i.is_test);
        let any_reachable = model
            .items
            .iter()
            .any(|i| i.file == file.id && !i.is_test && reachable.contains(&i.id));
        if has_prod_item && !imported_modules.contains(&file.module) && !any_reachable {
            out.push(
                Finding::new(
                    "CK_DEAD_FILE",
                    Blade::Dead,
                    Severity::Warning,
                    Span::lines(&file.path, 1, file.total_lines).with_symbol(&file.path),
                )
                .with_advice(
                    format!(
                        "orphan file `{}` has no inbound imports or reachable symbols",
                        file.path
                    ),
                    "Delete this unreferenced file or wire its module into an entrypoint.",
                )
                .with_impact(60.0),
            );
        }
    }
}

fn collect_imported_modules(model: &CodeModel) -> HashSet<NodeId> {
    let mut imported: HashSet<_> = model.imports.iter().map(|i| i.to_module).collect();
    for r in &model.references {
        if !r.in_test
            && let Some(tm) = r.target_module
            && tm != r.from_module
        {
            imported.insert(tm);
        }
    }
    imported
}
