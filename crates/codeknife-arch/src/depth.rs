//! Ousterhout depth, module-cycle, tangle, field-leak, shallow-module, and wide-directory checks.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use codeknife_core::config::Config;
use codeknife_core::finding::{
    AsciiPicture, Blade, Finding, PictureStep, RelatedSpan, Severity, Span,
};
use codeknife_core::graph::Graph;
use codeknife_core::model::{CodeModel, ItemKind, NodeId, NodeKind, RefKind};

pub fn check_depth(
    model: &CodeModel,
    graph: &Graph,
    cfg: &Config,
    changed_files: Option<&BTreeSet<String>>,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    let held = cfg.thresholds.held_in_mind;

    check_module_cycles_with_graph(model, graph, changed_files, &mut findings);
    check_tangles(model, graph, held, changed_files, &mut findings);
    check_field_leaks(model, graph, changed_files, &mut findings);
    check_shallow_modules(model, graph, held, changed_files, &mut findings);
    check_wide_dirs(
        model,
        cfg.thresholds.max_dir_members,
        changed_files,
        &mut findings,
    );

    findings
}

fn module_touches_changed(
    model: &CodeModel,
    node_id: NodeId,
    changed: Option<&BTreeSet<String>>,
) -> bool {
    let Some(filter) = changed else {
        return true;
    };
    model
        .files
        .iter()
        .any(|f| f.module == node_id && filter.contains(&f.path))
}

type EdgeSitesMap = HashMap<(NodeId, NodeId), Vec<(String, usize, String)>>;
type FieldLeakMap = BTreeMap<(u32, String), Vec<(String, String, usize)>>;

/// Checks module cycles directly using `graph.module_cycles`.
pub fn check_module_cycles_with_graph(
    model: &CodeModel,
    graph: &Graph,
    changed: Option<&BTreeSet<String>>,
    out: &mut Vec<Finding>,
) {
    let mut edges_between: EdgeSitesMap = HashMap::new();
    for imp in &model.imports {
        if imp.from_module != imp.to_module {
            let fpath = model.file(imp.from_file).path.clone();
            edges_between
                .entry((imp.from_module, imp.to_module))
                .or_default()
                .push((fpath, imp.line, format!("imports `{}`", imp.raw_path)));
        }
    }
    for r in &model.references {
        if r.in_test {
            continue;
        }
        if let Some(tm) = r.target_module
            && tm != r.from_module
        {
            let fpath = model.file(r.from_file).path.clone();
            edges_between.entry((r.from_module, tm)).or_default().push((
                fpath,
                r.line,
                format!("uses `{}`", r.target_name),
            ));
        }
    }

    for cycle in &graph.module_cycles {
        if !cycle
            .iter()
            .any(|&m| module_touches_changed(model, m, changed))
        {
            continue;
        }
        let mut steps = Vec::new();
        let mut evidence = Vec::new();
        let names: Vec<String> = cycle
            .iter()
            .filter_map(|&m| model.tree.get(m).map(|n| n.qual_name.clone()))
            .collect();

        for i in 0..cycle.len() {
            let from = cycle[i];
            let to = cycle[(i + 1) % cycle.len()];
            let from_name = model
                .tree
                .get(from)
                .map(|n| n.qual_name.clone())
                .unwrap_or_default();
            if let Some(sites) = edges_between.get(&(from, to))
                && let Some((f, ln, desc)) = sites.first()
            {
                steps.push(PictureStep {
                    member: from_name,
                    site: format!("{f}:{ln}"),
                    uses: desc.clone(),
                });
                evidence.push(RelatedSpan {
                    file: f.clone(),
                    line: *ln,
                    label: desc.clone(),
                });
            }
        }

        let primary = evidence
            .first()
            .map(|e| Span::lines(&e.file, e.line, e.line))
            .unwrap_or_else(|| Span::lines(".", 1, 1))
            .with_symbol(names.join(" -> "));

        out.push(
            Finding::new(
                "CK_ARCH_MODULE_CYCLE",
                Blade::Arch,
                Severity::Error,
                primary,
                format!("module dependency cycle across {} modules: {}", cycle.len(), names.join(" <-> ")),
                "Invert the dependency or extract shared types/traits into a lower-layer module so imports form a DAG.",
            )
            .with_impact(85.0)
            .with_evidence(evidence)
            .with_picture(AsciiPicture::Circle { steps, rest: None }),
        );
    }
}

fn check_tangles(
    model: &CodeModel,
    graph: &Graph,
    held_in_mind: usize,
    changed: Option<&BTreeSet<String>>,
    out: &mut Vec<Finding>,
) {
    for tangle in &graph.tangles {
        let mut modules = BTreeSet::new();
        let mut touches_changed = changed.is_none();
        let mut member_names = Vec::new();
        for &tid in tangle {
            let t = &graph.things[tid.0 as usize];
            modules.insert(t.home);
            member_names.push(t.name.clone());
            if let Some(filter) = changed {
                let item = model.item(t.item);
                if filter.contains(&model.file(item.file).path) {
                    touches_changed = true;
                }
            }
        }
        if !touches_changed {
            continue;
        }
        if modules.len() <= 1 && tangle.len() <= held_in_mind {
            continue;
        }
        let first_item = model.item(graph.things[tangle[0].0 as usize].item);
        let first_file = &model.file(first_item.file).path;
        let span = Span::lines(first_file, first_item.start_line, first_item.end_line)
            .with_symbol(member_names.first().cloned().unwrap_or_default());

        let mut steps = Vec::new();
        for &tid in tangle.iter().take(held_in_mind) {
            let t = &graph.things[tid.0 as usize];
            let it = model.item(t.item);
            let fp = &model.file(it.file).path;
            steps.push(PictureStep {
                member: t.name.clone(),
                site: format!("{fp}:{}", it.start_line),
                uses: "mutually coupled".into(),
            });
        }
        let rest = if tangle.len() > held_in_mind {
            Some(format!(
                "... and {} more coupled items",
                tangle.len() - held_in_mind
            ))
        } else {
            None
        };

        out.push(
            Finding::new(
                "CK_ARCH_TANGLE",
                Blade::Arch,
                Severity::Warning,
                span,
                format!(
                    "tangled component: {} items mutually depend on each other across {} module(s)",
                    tangle.len(),
                    modules.len()
                ),
                "Break mutual dependencies by introducing an orchestrator above them or decoupling shared state.",
            )
            .with_impact(75.0)
            .with_picture(AsciiPicture::Circle { steps, rest }),
        );
    }
}

fn check_field_leaks(
    model: &CodeModel,
    graph: &Graph,
    changed: Option<&BTreeSet<String>>,
    out: &mut Vec<Finding>,
) {
    // Group external field accesses by `(field_item, owner_name)`
    let mut leaks: FieldLeakMap = BTreeMap::new();

    for u in &graph.uses {
        if !matches!(u.kind, RefKind::FieldRead | RefKind::FieldWrite) {
            continue;
        }
        let field_item = model.item(u.target_item);
        if field_item.kind != ItemKind::Field {
            continue;
        }
        let owner_home = u
            .target_thing
            .map(|tid| graph.things[tid.0 as usize].home)
            .unwrap_or(field_item.module);
        if u.from_module == owner_home {
            continue;
        }
        let ref_rec = &model.references[u.ref_idx];
        let ref_file = &model.file(ref_rec.from_file).path;
        if let Some(filter) = changed
            && !filter.contains(ref_file)
            && !filter.contains(&model.file(field_item.file).path)
        {
            continue;
        }
        let mod_name = model
            .tree
            .get(u.from_module)
            .map(|n| n.qual_name.clone())
            .unwrap_or_default();
        let owner_str = field_item
            .owner_name
            .clone()
            .unwrap_or_else(|| "struct".into());
        leaks
            .entry((field_item.id.0, owner_str))
            .or_default()
            .push((mod_name, ref_file.clone(), u.line));
    }

    for ((fid, owner), sites) in leaks {
        let field_item = model.item(codeknife_core::model::ItemId(fid));
        let mut by_mod: BTreeMap<String, usize> = BTreeMap::new();
        let mut evidence = Vec::new();
        for (m, f, ln) in &sites {
            *by_mod.entry(m.clone()).or_insert(0) += 1;
            if evidence.len() < 5 {
                evidence.push(RelatedSpan {
                    file: f.clone(),
                    line: *ln,
                    label: format!("accesses `{owner}.{}`", field_item.name),
                });
            }
        }
        if by_mod.is_empty() {
            continue;
        }
        let field_file = &model.file(field_item.file).path;
        let modules_vec: Vec<(String, usize)> = by_mod.into_iter().collect();
        out.push(
            Finding::new(
                "CK_ARCH_FIELD_LEAK",
                Blade::Arch,
                Severity::Warning,
                Span::lines(field_file, field_item.start_line, field_item.start_line)
                    .with_symbol(format!("{owner}::{}", field_item.name)),
                format!(
                    "`{owner}::{}` is accessed outside its owning module ({} places across {} modules)",
                    field_item.name,
                    sites.len(),
                    modules_vec.len()
                ),
                "Encapsulate internal representation behind behavior-level methods on the owning type (deep module).",
            )
            .with_impact(55.0)
            .with_metric(sites.len() as f64)
            .with_evidence(evidence)
            .with_picture(AsciiPicture::Spread {
                owner,
                field: field_item.name.clone(),
                modules: modules_vec,
                others: Vec::new(),
            }),
        );
    }
}

fn check_shallow_modules(
    model: &CodeModel,
    graph: &Graph,
    held_in_mind: usize,
    changed: Option<&BTreeSet<String>>,
    out: &mut Vec<Finding>,
) {
    let mut total_working: HashMap<NodeId, usize> = HashMap::new();
    let mut shown_working: HashMap<NodeId, BTreeSet<u32>> = HashMap::new();
    let mut shown_by_thing: HashMap<(NodeId, String), usize> = HashMap::new();

    for item in &model.items {
        if item.is_test
            || item.trait_impl
            || model.wrappers.contains_key(&item.id)
            || !matches!(item.kind, ItemKind::Function | ItemKind::Method)
        {
            continue;
        }
        *total_working.entry(item.module).or_insert(0) += 1;
    }

    for u in &graph.uses {
        let item = model.item(u.target_item);
        if item.is_test
            || item.trait_impl
            || model.wrappers.contains_key(&item.id)
            || !matches!(item.kind, ItemKind::Function | ItemKind::Method)
        {
            continue;
        }
        if u.from_module != item.module {
            shown_working
                .entry(item.module)
                .or_default()
                .insert(item.id.0);
            let owner = item
                .owner_name
                .clone()
                .unwrap_or_else(|| "free_functions".into());
            *shown_by_thing.entry((item.module, owner)).or_insert(0) += 1;
        }
    }

    for (mod_id, total) in total_working {
        let shown = shown_working.get(&mod_id).map(|s| s.len()).unwrap_or(0);
        let hidden = total.saturating_sub(shown);
        if shown <= held_in_mind || shown < hidden {
            continue;
        }
        if !module_touches_changed(model, mod_id, changed) {
            continue;
        }
        let Some(node) = model.tree.get(mod_id) else {
            continue;
        };
        if node.kind == NodeKind::Workspace {
            continue;
        }
        let first_file = model
            .files
            .iter()
            .find(|f| f.module == mod_id)
            .map(|f| f.path.clone())
            .unwrap_or_else(|| node.dir_path.clone());

        let lists: Vec<(String, usize)> = shown_by_thing
            .iter()
            .filter(|((m, _), _)| *m == mod_id)
            .map(|((_, owner), cnt)| (owner.clone(), *cnt))
            .collect();

        out.push(
            Finding::new(
                "CK_ARCH_SHALLOW_MODULE",
                Blade::Arch,
                Severity::Warning,
                Span::lines(first_file, 1, 1).with_symbol(node.qual_name.clone()),
                format!(
                    "shallow module `{}` exposes {shown} working functions while hiding only {hidden} (limit {held_in_mind})",
                    node.qual_name
                ),
                "Consolidate narrow single-purpose exports into deeper operations that hide internal sequencing.",
            )
            .with_impact(60.0)
            .with_metric(shown as f64)
            .with_picture(AsciiPicture::Lists {
                shown,
                hidden,
                lists,
            }),
        );
    }
}

fn check_wide_dirs(
    model: &CodeModel,
    max_members: usize,
    changed: Option<&BTreeSet<String>>,
    out: &mut Vec<Finding>,
) {
    for (dir, entries) in &model.dir_entries {
        if entries.len() <= max_members {
            continue;
        }
        if let Some(filter) = changed {
            let prefix = if dir.is_empty() {
                String::new()
            } else {
                format!("{dir}/")
            };
            if !filter.iter().any(|p| p.starts_with(&prefix)) {
                continue;
            }
        }
        let display_dir = if dir.is_empty() { "." } else { dir.as_str() };
        out.push(
            Finding::new(
                "CK_ARCH_WIDE_DIR",
                Blade::Arch,
                Severity::Warning,
                Span::lines(display_dir, 1, 1).with_symbol(display_dir),
                format!(
                    "wide directory `{display_dir}` has {} items (limit {max_members})",
                    entries.len()
                ),
                "Group related files into cohesive domain subdirectories so each directory stays scannable.",
            )
            .with_impact(35.0)
            .with_metric(entries.len() as f64)
            .with_picture(AsciiPicture::Bar {
                label: display_dir.into(),
                length: entries.len(),
                most: max_members,
            }),
        );
    }
}
