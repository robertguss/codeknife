//! Ousterhout module depth (`CK_ARCH_SHALLOW_MODULE`) and wide directory (`CK_ARCH_WIDE_DIR`) checks.

use std::collections::{BTreeSet, HashMap};

use codeknife_core::config::Config;
use codeknife_core::finding::{AsciiPicture, Blade, Finding, Severity, Span};
use codeknife_core::graph::Graph;
use codeknife_core::model::{CodeModel, Item, ItemKind, NodeId, NodeKind};

use crate::scope::module_touches_changed;

pub fn check_depth(
    model: &CodeModel,
    graph: &Graph,
    cfg: &Config,
    changed_files: Option<&BTreeSet<String>>,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    check_shallow_modules(
        (model, graph),
        cfg.thresholds.held_in_mind,
        changed_files,
        &mut findings,
    );
    check_wide_dirs(
        model,
        cfg.thresholds.max_dir_members,
        changed_files,
        &mut findings,
    );
    findings
}

#[derive(Default)]
struct ShallowStats {
    total_working: HashMap<NodeId, usize>,
    shown_working: HashMap<NodeId, BTreeSet<u32>>,
    shown_by_thing: HashMap<(NodeId, String), usize>,
}

impl ShallowStats {
    fn collect(model: &CodeModel, graph: &Graph) -> Self {
        let mut stats = Self::default();
        for item in &model.items {
            if is_working_callable(model, item) {
                *stats.total_working.entry(item.module).or_insert(0) += 1;
            }
        }
        for u in &graph.uses {
            let item = model.item(u.target_item);
            if u.from_module != item.module && is_working_callable(model, item) {
                stats
                    .shown_working
                    .entry(item.module)
                    .or_default()
                    .insert(item.id.0);
                let owner = item
                    .owner_name
                    .clone()
                    .unwrap_or_else(|| "free_functions".into());
                *stats
                    .shown_by_thing
                    .entry((item.module, owner))
                    .or_insert(0) += 1;
            }
        }
        stats
    }

    fn lists_for(&self, mod_id: NodeId) -> Vec<(String, usize)> {
        self.shown_by_thing
            .iter()
            .filter(|((m, _), _)| *m == mod_id)
            .map(|((_, owner), cnt)| (owner.clone(), *cnt))
            .collect()
    }
}

fn is_working_callable(model: &CodeModel, item: &Item) -> bool {
    !item.is_test
        && !item.trait_impl
        && !model.wrappers.contains_key(&item.id)
        && matches!(item.kind, ItemKind::Function | ItemKind::Method)
}

fn check_shallow_modules(
    (model, graph): (&CodeModel, &Graph),
    held_in_mind: usize,
    changed: Option<&BTreeSet<String>>,
    out: &mut Vec<Finding>,
) {
    let stats = ShallowStats::collect(model, graph);
    for (&mod_id, &total) in &stats.total_working {
        let shown = stats.shown_working.get(&mod_id).map_or(0, BTreeSet::len);
        let hidden = total.saturating_sub(shown);
        if shown <= held_in_mind
            || shown < hidden
            || !module_touches_changed(model, mod_id, changed)
        {
            continue;
        }
        if let Some(finding) =
            build_shallow_finding(model, &stats, (mod_id, shown, hidden, held_in_mind))
        {
            out.push(finding);
        }
    }
}

fn build_shallow_finding(
    model: &CodeModel,
    stats: &ShallowStats,
    (mod_id, shown, hidden, held_in_mind): (NodeId, usize, usize, usize),
) -> Option<Finding> {
    let node = model
        .tree
        .get(mod_id)
        .filter(|n| n.kind != NodeKind::Workspace)?;
    let first_file = model
        .files
        .iter()
        .find(|f| f.module == mod_id)
        .map(|f| f.path.clone())
        .unwrap_or_else(|| node.dir_path.clone());
    Some(
        Finding::new(
            "CK_ARCH_SHALLOW_MODULE",
            Blade::Arch,
            Severity::Warning,
            Span::lines(first_file, 1, 1).with_symbol(node.qual_name.clone()),
        )
        .with_advice(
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
            lists: stats.lists_for(mod_id),
        }),
    )
}

fn check_wide_dirs(
    model: &CodeModel,
    max_members: usize,
    changed: Option<&BTreeSet<String>>,
    out: &mut Vec<Finding>,
) {
    for (dir, entries) in &model.dir_entries {
        if entries.len() <= max_members || !dir_touches_changed(dir, changed) {
            continue;
        }
        let display_dir = if dir.is_empty() { "." } else { dir.as_str() };
        out.push(
            Finding::new(
                "CK_ARCH_WIDE_DIR",
                Blade::Arch,
                Severity::Warning,
                Span::lines(display_dir, 1, 1).with_symbol(display_dir),
            )
            .with_advice(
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

fn dir_touches_changed(dir: &str, changed: Option<&BTreeSet<String>>) -> bool {
    let Some(filter) = changed else {
        return true;
    };
    let prefix = if dir.is_empty() {
        String::new()
    } else {
        format!("{dir}/")
    };
    filter.iter().any(|p| p.starts_with(&prefix))
}
