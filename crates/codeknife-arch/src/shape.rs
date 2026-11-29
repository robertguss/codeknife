//! File/function size limits, Cognitive Complexity, parameter hygiene, LCOM4 cohesion splits, and anti-gaming checks.

use std::collections::{BTreeSet, HashMap};

use codeknife_core::config::Config;
use codeknife_core::finding::{AsciiPicture, Blade, Finding, Severity, Span};
use codeknife_core::graph::Graph;
use codeknife_core::model::{CodeModel, Item, ItemId, ItemKind, Visibility};

pub fn check_shape_and_cohesion(
    model: &CodeModel,
    graph: &Graph,
    cfg: &Config,
    changed_files: Option<&BTreeSet<String>>,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    let t = &cfg.thresholds;

    // 1. Long files
    for file in &model.files {
        if let Some(filter) = changed_files
            && !filter.contains(&file.path)
        {
            continue;
        }
        if file.total_lines > t.max_file_lines {
            findings.push(
                Finding::new(
                    "CK_ARCH_LONG_FILE",
                    Blade::Arch,
                    Severity::Error,
                    Span::lines(&file.path, 1, file.total_lines).with_symbol(&file.path),
                    format!(
                        "file `{}` is {} lines (limit {})",
                        file.path, file.total_lines, t.max_file_lines
                    ),
                    "Split this file along domain boundaries into cohesive modules.",
                )
                .with_impact(75.0)
                .with_metric(file.total_lines as f64)
                .with_picture(AsciiPicture::Bar {
                    label: file.path.clone(),
                    length: file.total_lines,
                    most: t.max_file_lines,
                }),
            );
        } else if file.total_lines > t.warn_file_lines {
            findings.push(
                Finding::new(
                    "CK_ARCH_LONG_FILE",
                    Blade::Arch,
                    Severity::Warning,
                    Span::lines(&file.path, 1, file.total_lines).with_symbol(&file.path),
                    format!(
                        "file `{}` is {} lines (recommended <= {})",
                        file.path, file.total_lines, t.warn_file_lines
                    ),
                    "Consider splitting independent responsibilities before this file becomes monolithic.",
                )
                .with_impact(45.0)
                .with_metric(file.total_lines as f64)
                .with_picture(AsciiPicture::Bar {
                    label: file.path.clone(),
                    length: file.total_lines,
                    most: t.warn_file_lines,
                }),
            );
        }
    }

    // 2. Function / method size, cognitive complexity, nesting, params, bool traps
    for item in &model.items {
        if item.is_test || !matches!(item.kind, ItemKind::Function | ItemKind::Method) {
            continue;
        }
        let file = model.file(item.file);
        if let Some(filter) = changed_files
            && !filter.contains(&file.path)
        {
            continue;
        }
        let span = Span::lines(&file.path, item.start_line, item.end_line)
            .with_symbol(item.qual_name.clone());

        if item.metrics.lines > t.max_fn_lines {
            findings.push(
                Finding::new(
                    "CK_ARCH_LONG_FN",
                    Blade::Arch,
                    Severity::Warning,
                    span.clone(),
                    format!(
                        "`{}` is {} lines (limit {})",
                        item.name, item.metrics.lines, t.max_fn_lines
                    ),
                    "Extract meaningful phase-level abstractions rather than mechanical line cuts.",
                )
                .with_impact(60.0)
                .with_metric(item.metrics.lines as f64),
            );
        }

        if item.metrics.cognitive > t.max_cognitive_complexity {
            findings.push(
                Finding::new(
                    "CK_ARCH_COGNITIVE_COMPLEXITY",
                    Blade::Arch,
                    Severity::Warning,
                    span.clone(),
                    format!(
                        "`{}` cognitive complexity is {} (limit {})",
                        item.name, item.metrics.cognitive, t.max_cognitive_complexity
                    ),
                    "Flatten nested conditionals using early returns, match tables, or domain helpers.",
                )
                .with_impact(70.0)
                .with_metric(item.metrics.cognitive as f64),
            );
        }

        if item.metrics.max_nesting > t.max_nesting {
            findings.push(
                Finding::new(
                    "CK_ARCH_DEEP_NESTING",
                    Blade::Arch,
                    Severity::Warning,
                    span.clone(),
                    format!(
                        "`{}` nesting depth is {} (limit {})",
                        item.name, item.metrics.max_nesting, t.max_nesting
                    ),
                    "Use guard clauses / early returns to reduce nesting depth.",
                )
                .with_impact(50.0)
                .with_metric(item.metrics.max_nesting as f64),
            );
        }

        if item.metrics.param_count > t.max_params {
            findings.push(
                Finding::new(
                    "CK_ARCH_TOO_MANY_PARAMS",
                    Blade::Arch,
                    Severity::Warning,
                    span.clone(),
                    format!(
                        "`{}` takes {} parameters (limit {})",
                        item.name, item.metrics.param_count, t.max_params
                    ),
                    "Group cohesive parameters into an options or domain context struct.",
                )
                .with_impact(45.0)
                .with_metric(item.metrics.param_count as f64),
            );
        }

        if item.metrics.bool_param_count >= t.max_bool_params {
            findings.push(
                Finding::new(
                    "CK_ARCH_BOOL_TRAP",
                    Blade::Arch,
                    Severity::Warning,
                    span,
                    format!(
                        "`{}` has {} boolean flag parameters",
                        item.name, item.metrics.bool_param_count
                    ),
                    "Replace boolean flags with explicit enum variants or separate named functions.",
                )
                .with_impact(40.0)
                .with_metric(item.metrics.bool_param_count as f64),
            );
        }
    }

    // 3. LCOM4 Low-Cohesion Split Hints on large classes/structs
    check_lcom4_cohesion(
        model,
        graph,
        t.warn_file_lines,
        changed_files,
        &mut findings,
    );

    // 4. Anti-Gaming: Fake Split detection (chains of >=3 private 1-caller helpers with >=4 params)
    check_fake_splits(model, graph, changed_files, &mut findings);

    findings
}

fn check_lcom4_cohesion(
    model: &CodeModel,
    graph: &Graph,
    warn_file_lines: usize,
    changed_files: Option<&BTreeSet<String>>,
    out: &mut Vec<Finding>,
) {
    let mut methods_by_type: HashMap<ItemId, Vec<&Item>> = HashMap::new();
    for item in &model.items {
        if item.kind == ItemKind::Method
            && !item.trait_impl
            && !item.is_test
            && let Some(owner_id) = item.owner_type
        {
            methods_by_type.entry(owner_id).or_default().push(item);
        }
    }

    for (owner_id, methods) in methods_by_type {
        let owner = model.item(owner_id);
        let file = model.file(owner.file);
        if let Some(filter) = changed_files
            && !filter.contains(&file.path)
        {
            continue;
        }
        if methods.len() < 4 || (file.total_lines <= warn_file_lines && methods.len() < 6) {
            continue;
        }
        let clusters = Graph::lcom4_clusters(&methods, &graph.outbound_calls);
        if clusters.len() >= 2 {
            let summary: Vec<String> = clusters
                .iter()
                .enumerate()
                .map(|(i, c)| {
                    format!(
                        "Cluster {}: methods=[{}] fields=[{}]",
                        i + 1,
                        c.methods.join(", "),
                        c.fields.join(", ")
                    )
                })
                .collect();
            out.push(
                Finding::new(
                    "CK_ARCH_LOW_COHESION",
                    Blade::Arch,
                    Severity::Warning,
                    Span::lines(&file.path, owner.start_line, owner.end_line)
                        .with_symbol(owner.qual_name.clone()),
                    format!(
                        "`{}` has LCOM4 = {} disjoint method/field clusters",
                        owner.name,
                        clusters.len()
                    ),
                    format!(
                        "Split along natural cohesion seams: {}",
                        summary.join(" | ")
                    ),
                )
                .with_impact(65.0)
                .with_metric(clusters.len() as f64),
            );
        }
    }
}

fn check_fake_splits(
    model: &CodeModel,
    graph: &Graph,
    changed_files: Option<&BTreeSet<String>>,
    out: &mut Vec<Finding>,
) {
    let is_suspicious_helper = |id: ItemId| -> bool {
        let item = model.item(id);
        !item.is_test
            && item.kind == ItemKind::Function
            && item.visibility == Visibility::Private
            && item.metrics.param_count >= 4
            && graph.inbound_calls.get(&id).map(|v| v.len()).unwrap_or(0) == 1
    };

    let mut flagged = BTreeSet::new();
    for item in &model.items {
        if flagged.contains(&item.id) || !is_suspicious_helper(item.id) {
            continue;
        }
        let file = model.file(item.file);
        if let Some(filter) = changed_files
            && !filter.contains(&file.path)
        {
            continue;
        }
        // Walk forward along single-caller private helper chain in the same module
        let mut chain = vec![item.id];
        let mut cur = item.id;
        while chain.len() < 8 {
            let Some(callees) = graph.outbound_calls.get(&cur) else {
                break;
            };
            let next = callees.iter().copied().find(|&c| {
                c != cur
                    && !chain.contains(&c)
                    && model.item(c).module == item.module
                    && is_suspicious_helper(c)
            });
            match next {
                Some(n) => {
                    chain.push(n);
                    cur = n;
                }
                None => break,
            }
        }
        if chain.len() >= 3 {
            for &id in &chain {
                flagged.insert(id);
            }
            let names: Vec<String> = chain
                .iter()
                .map(|&id| model.item(id).name.clone())
                .collect();
            out.push(
                Finding::new(
                    "CK_ARCH_FAKE_SPLIT",
                    Blade::Arch,
                    Severity::Warning,
                    Span::lines(&file.path, item.start_line, item.end_line)
                        .with_symbol(item.qual_name.clone()),
                    format!(
                        "suspicious sequential private helper chain ({}) each passing >= 4 params",
                        names.join(" -> ")
                    ),
                    "Do not evade function-length limits with step_1->step_2 wrappers; introduce a real cohesive type or inline trivial steps.",
                )
                .with_impact(55.0),
            );
        }
    }
}
