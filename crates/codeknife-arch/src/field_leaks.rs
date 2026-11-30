//! Encapsulation violation detection (`CK_ARCH_FIELD_LEAK`) excluding passive DTO/config types.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use codeknife_core::finding::{AsciiPicture, Blade, Finding, RelatedSpan, Severity, Span};
use codeknife_core::graph::{Graph, ResolvedUse};
use codeknife_core::model::{CodeModel, Item, ItemId, ItemKind, NodeId, RefKind, Visibility};

type FieldLeakMap = BTreeMap<(u32, String), Vec<(String, String, usize)>>;

const DATA_UTIL_EXACT: &[&str] = &[
    "new",
    "default",
    "from",
    "into",
    "get",
    "len",
    "is_empty",
    "iter",
    "fmt",
    "clone",
    "eq",
    "cmp",
    "hash",
    "to_string",
    "String",
    "Error",
];

const DATA_UTIL_PREFIXES: &[&str] = &[
    "with_", "set_", "get_", "is_", "load", "parse", "save", "write", "render", "build", "rebuild",
    "create", "apply", "add_", "from_", "lookup", "record", "filter_", "merge_",
];

const PASSIVE_CARRIER_SUFFIXES: &[&str] = &[
    "Opts", "Options", "Config", "Args", "Cli", "Params", "Limits", "Settings", "Metrics",
    "Report", "Summary", "Result", "Entry", "Node", "Span", "Edge", "Info", "Ctx", "Context",
    "Model", "Ir", "Graph", "Tree", "Spec", "Schema", "Snapshot", "Brief", "Dto",
];

#[derive(Default, Clone, Copy)]
struct TypeEncapsulation {
    has_private: bool,
    behavior_methods: usize,
    mutating_methods: usize,
    total_fields: usize,
}

pub(crate) fn check_field_leaks(
    model: &CodeModel,
    graph: &Graph,
    changed: Option<&BTreeSet<String>>,
    out: &mut Vec<Finding>,
) {
    let type_caps = collect_type_encapsulation(model);
    let (leaks, writes_seen) = collect_cross_module_field_accesses(model, graph, changed);
    for (key, sites) in leaks {
        let (fid, ref owner) = key;
        let field_item = model.item(ItemId(fid));
        let has_write = writes_seen.get(&key).copied().unwrap_or(false);
        if is_passive_dto_field_read(field_item, &type_caps, has_write) {
            continue;
        }
        if let Some(finding) = build_leak_finding(model, field_item, owner, &sites) {
            out.push(finding);
        }
    }
}

fn collect_cross_module_field_accesses(
    model: &CodeModel,
    graph: &Graph,
    changed: Option<&BTreeSet<String>>,
) -> (FieldLeakMap, BTreeMap<(u32, String), bool>) {
    let mut leaks: FieldLeakMap = BTreeMap::new();
    let mut writes_seen: BTreeMap<(u32, String), bool> = BTreeMap::new();
    for u in &graph.uses {
        if !matches!(u.kind, RefKind::FieldRead | RefKind::FieldWrite) {
            continue;
        }
        let field_item = model.item(u.target_item);
        if !is_exposed_external_field((model, graph), u, field_item, changed) {
            continue;
        }
        let mod_name = model.module_qual_name(u.from_module);
        let ref_file = &model.file(model.references[u.ref_idx].from_file).path;
        let owner_str = field_item
            .owner_name
            .clone()
            .unwrap_or_else(|| "struct".into());
        let key = (field_item.id.0, owner_str);
        if u.kind == RefKind::FieldWrite {
            writes_seen.insert(key.clone(), true);
        }
        leaks
            .entry(key)
            .or_default()
            .push((mod_name, ref_file.clone(), u.line));
    }
    (leaks, writes_seen)
}

fn is_exposed_external_field(
    (model, graph): (&CodeModel, &Graph),
    u: &ResolvedUse,
    field_item: &Item,
    changed: Option<&BTreeSet<String>>,
) -> bool {
    if field_item.kind != ItemKind::Field
        || (field_item.visibility == Visibility::Private && u.through_wrapper.is_none())
    {
        return false;
    }
    let owner_home = u
        .target_thing
        .map(|tid| graph.things[tid.0 as usize].home)
        .unwrap_or(field_item.module);
    if u.from_module == owner_home {
        return false;
    }
    if u.kind == RefKind::FieldRead
        && u.through_wrapper
            .is_some_and(|wid| is_data_utility_name(&model.item(wid).name))
    {
        return false;
    }
    let ref_file = &model.file(model.references[u.ref_idx].from_file).path;
    changed.is_none_or(|f| f.contains(ref_file) || f.contains(&model.file(field_item.file).path))
}

fn collect_leak_spread(
    field_name: &str,
    owner: &str,
    sites: &[(String, String, usize)],
) -> (Vec<(String, usize)>, Vec<RelatedSpan>) {
    let mut by_mod: BTreeMap<String, usize> = BTreeMap::new();
    let mut evidence = Vec::new();
    for (m, f, ln) in sites {
        *by_mod.entry(m.clone()).or_insert(0) += 1;
        if evidence.len() < 5 {
            evidence.push(RelatedSpan {
                file: f.clone(),
                line: *ln,
                label: format!("accesses `{owner}.{field_name}`"),
            });
        }
    }
    (by_mod.into_iter().collect(), evidence)
}

fn build_leak_finding(
    model: &CodeModel,
    field_item: &Item,
    owner: &str,
    sites: &[(String, String, usize)],
) -> Option<Finding> {
    let (modules_vec, evidence) = collect_leak_spread(&field_item.name, owner, sites);
    if modules_vec.is_empty() {
        return None;
    }
    let field_file = &model.file(field_item.file).path;
    Some(
        Finding::new(
            "CK_ARCH_FIELD_LEAK",
            Blade::Arch,
            Severity::Warning,
            Span::lines(field_file, field_item.start_line, field_item.start_line)
                .with_symbol(format!("{owner}::{}", field_item.name)),
        )
        .with_advice(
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
            owner: owner.to_string(),
            field: field_item.name.clone(),
            modules: modules_vec,
            others: Vec::new(),
        }),
    )
}

fn collect_type_encapsulation(model: &CodeModel) -> HashMap<(NodeId, String), TypeEncapsulation> {
    let mut caps: HashMap<(NodeId, String), TypeEncapsulation> = HashMap::new();
    for item in &model.items {
        if let Some(ref owner) = item.owner_name {
            let entry = caps.entry((item.module, owner.clone())).or_default();
            record_item_encapsulation(item, entry);
        }
    }
    caps
}

fn record_item_encapsulation(item: &Item, entry: &mut TypeEncapsulation) {
    match item.kind {
        ItemKind::Field => {
            entry.total_fields += 1;
            entry.has_private |= item.visibility != Visibility::Public;
        }
        ItemKind::Method if !item.is_test => {
            entry.mutating_methods += usize::from(item.is_mutating_method);
            entry.behavior_methods += usize::from(!is_data_utility_name(&item.name));
        }
        _ => {}
    }
}

fn is_data_utility_name(n: &str) -> bool {
    (n.starts_with("__") && n.ends_with("__"))
        || DATA_UTIL_EXACT.contains(&n)
        || DATA_UTIL_PREFIXES.iter().any(|p| n.starts_with(p))
}

fn is_passive_dto_field_read(
    field_item: &Item,
    type_caps: &HashMap<(NodeId, String), TypeEncapsulation>,
    has_external_write: bool,
) -> bool {
    if has_external_write {
        return false;
    }
    let Some(ref owner) = field_item.owner_name else {
        return true;
    };
    let cap = type_caps
        .get(&(field_item.module, owner.clone()))
        .copied()
        .unwrap_or_default();
    let is_passive_carrier = PASSIVE_CARRIER_SUFFIXES
        .iter()
        .any(|suf| owner.ends_with(suf));
    if is_passive_carrier {
        return true;
    }
    if cap.has_private {
        return false;
    }
    cap.behavior_methods < 2 || (cap.mutating_methods == 0 && cap.total_fields >= 2)
}
