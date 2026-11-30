//! Duplicate DTO/schema shape overlap detection (`CK_CLONE_DTO_SHAPE`).

use std::collections::{BTreeSet, HashMap};

use codeknife_core::finding::{Blade, Finding, Severity, Span};
use codeknife_core::model::{CodeModel, Item, ItemId, ItemKind};

pub(crate) fn find_dto_shape_clones(
    model: &CodeModel,
    min_overlap: f64,
    changed_files: Option<&BTreeSet<String>>,
    out: &mut Vec<Finding>,
) {
    let structs = collect_dto_candidates(model);
    let mut reported: BTreeSet<(u32, u32)> = BTreeSet::new();
    for i in 0..structs.len() {
        for j in (i + 1)..structs.len() {
            let (a, b) = (structs[i], structs[j]);
            if let Some(finding) =
                compare_dto_pair(model, (a, b), (min_overlap, changed_files), &mut reported)
            {
                out.push(finding);
            }
        }
    }
}

fn collect_dto_candidates(model: &CodeModel) -> Vec<&Item> {
    let mut non_trivial_methods: HashMap<ItemId, usize> = HashMap::new();
    for item in &model.items {
        if item.kind == ItemKind::Method
            && !item.is_test
            && !item.trait_impl
            && let Some(oid) = item.owner_type
        {
            *non_trivial_methods.entry(oid).or_insert(0) += 1;
        }
    }
    model
        .items
        .iter()
        .filter(|i| {
            matches!(
                i.kind,
                ItemKind::Struct | ItemKind::Class | ItemKind::Interface
            ) && i.fields.len() >= 4
                && !i.is_test
                && !is_tutorial_example_path(&model.file(i.file).path)
                && non_trivial_methods.get(&i.id).copied().unwrap_or(0) == 0
        })
        .collect()
}

fn is_tutorial_example_path(path: &str) -> bool {
    [
        "docs_src/",
        "examples/",
        "_examples/",
        "benchmarks/",
        "bench/",
        "fixtures/",
        "testdata/",
    ]
    .iter()
    .any(|dir| path.starts_with(dir) || path.contains(&format!("/{dir}")))
}

fn dto_field_overlap(a: &Item, b: &Item) -> Option<f64> {
    let set_a: BTreeSet<&str> = a.fields.iter().map(String::as_str).collect();
    let set_b: BTreeSet<&str> = b.fields.iter().map(String::as_str).collect();
    let union = set_a.union(&set_b).count();
    (union > 0).then(|| set_a.intersection(&set_b).count() as f64 / union as f64)
}

fn compare_dto_pair(
    model: &CodeModel,
    (a, b): (&Item, &Item),
    (min_overlap, changed_files): (f64, Option<&BTreeSet<String>>),
    reported: &mut BTreeSet<(u32, u32)>,
) -> Option<Finding> {
    if a.file == b.file {
        return None;
    }
    let (fa, fb) = (&model.file(a.file).path, &model.file(b.file).path);
    if changed_files.is_some_and(|f| !f.contains(fa) && !f.contains(fb)) {
        return None;
    }
    let sim = dto_field_overlap(a, b)?;
    if sim < min_overlap || !reported.insert((a.id.0, b.id.0)) {
        return None;
    }
    let pct = sim * 100.0;
    let span = Span::lines(fb, b.start_line, b.end_line).with_symbol(b.qual_name.clone());
    let msg = format!(
        "`{}` shares {pct:.0}% of fields with `{}` ({fa}:{})",
        b.name, a.name, a.start_line
    );
    let hint = format!(
        "Consolidate duplicate DTO/schema types `{}` and `{}` or share an embedded core type.",
        b.name, a.name
    );
    Some(
        Finding::new("CK_CLONE_DTO_SHAPE", Blade::Clones, Severity::Warning, span)
            .with_advice(msg, hint)
            .with_impact(45.0)
            .with_metric(pct),
    )
}
