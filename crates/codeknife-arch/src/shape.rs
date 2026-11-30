//! File/function size limits, Cognitive Complexity, parameter hygiene, LCOM4 cohesion splits, and anti-gaming checks.

use std::collections::{BTreeSet, HashMap};

use codeknife_core::config::{Config, Thresholds};
use codeknife_core::finding::{AsciiPicture, Blade, Finding, Severity, Span};
use codeknife_core::graph::Graph;
use codeknife_core::model::{CodeModel, Item, ItemId, ItemKind, Language, SourceFile, Visibility};

struct ShapeChecker<'a> {
    model: &'a CodeModel,
    graph: &'a Graph,
    t: &'a Thresholds,
    changed: Option<&'a BTreeSet<String>>,
    out: Vec<Finding>,
}

pub fn check_shape_and_cohesion(
    model: &CodeModel,
    graph: &Graph,
    cfg: &Config,
    changed_files: Option<&BTreeSet<String>>,
) -> Vec<Finding> {
    let mut checker = ShapeChecker {
        model,
        graph,
        t: &cfg.thresholds,
        changed: changed_files,
        out: Vec::new(),
    };
    checker.check_files();
    checker.check_functions();
    checker.check_lcom4_cohesion();
    checker.check_fake_splits();
    checker.out
}

impl ShapeChecker<'_> {
    fn check_files(&mut self) {
        for file in &self.model.files {
            if file.is_test_file || self.changed.is_some_and(|f| !f.contains(&file.path)) {
                continue;
            }
            let prod_lines = production_line_count(file);
            if prod_lines > self.t.max_file_lines {
                self.push_file_finding(file, prod_lines, Severity::Error, self.t.max_file_lines);
            } else if prod_lines > self.t.warn_file_lines {
                self.push_file_finding(file, prod_lines, Severity::Warning, self.t.warn_file_lines);
            }
        }
    }

    fn push_file_finding(
        &mut self,
        file: &SourceFile,
        prod_lines: usize,
        sev: Severity,
        limit: usize,
    ) {
        let (msg, hint, impact) = if sev == Severity::Error {
            (
                format!(
                    "file `{}` has {prod_lines} production lines (limit {limit})",
                    file.path
                ),
                "Split this file along domain boundaries into cohesive modules.",
                75.0,
            )
        } else {
            (
                format!(
                    "file `{}` has {prod_lines} production lines (recommended <= {limit})",
                    file.path
                ),
                "Consider splitting independent responsibilities before this file becomes monolithic.",
                45.0,
            )
        };
        let span = Span::lines(&file.path, 1, prod_lines).with_symbol(&file.path);
        self.out.push(
            Finding::new("CK_ARCH_LONG_FILE", Blade::Arch, sev, span)
                .with_advice(msg, hint)
                .with_impact(impact)
                .with_metric(prod_lines as f64)
                .with_picture(AsciiPicture::Bar {
                    label: file.path.clone(),
                    length: prod_lines,
                    most: limit,
                }),
        );
    }

    fn check_functions(&mut self) {
        for item in &self.model.items {
            if item.is_test || !matches!(item.kind, ItemKind::Function | ItemKind::Method) {
                continue;
            }
            let file = self.model.file(item.file);
            if self.changed.is_some_and(|f| !f.contains(&file.path)) {
                continue;
            }
            let span = Span::lines(&file.path, item.start_line, item.end_line)
                .with_symbol(item.qual_name.clone());
            self.push_fn_threshold_findings(item, &span);
        }
    }

    fn push_fn_threshold_findings(&mut self, item: &Item, span: &Span) {
        self.push_fn_size_and_nesting(item, span);
        self.push_fn_complexity_and_params(item, span);
    }

    fn push_fn_size_and_nesting(&mut self, item: &Item, span: &Span) {
        if item.metrics.lines > self.t.max_fn_lines {
            let msg = format!(
                "`{}` is {} lines (limit {})",
                item.name, item.metrics.lines, self.t.max_fn_lines
            );
            let hint =
                "Extract meaningful phase-level abstractions rather than mechanical line cuts.";
            self.emit_fn_metric(
                span,
                ("CK_ARCH_LONG_FN", 60.0, item.metrics.lines),
                (msg, hint),
            );
        }
        if item.metrics.max_nesting > self.t.max_nesting {
            let msg = format!(
                "`{}` nesting depth is {} (limit {})",
                item.name, item.metrics.max_nesting, self.t.max_nesting
            );
            let hint = "Use guard clauses / early returns to reduce nesting depth.";
            self.emit_fn_metric(
                span,
                ("CK_ARCH_DEEP_NESTING", 50.0, item.metrics.max_nesting),
                (msg, hint),
            );
        }
    }

    fn push_fn_complexity_and_params(&mut self, item: &Item, span: &Span) {
        if item.metrics.cognitive > self.t.max_cognitive_complexity {
            let msg = format!(
                "`{}` cognitive complexity is {} (limit {})",
                item.name, item.metrics.cognitive, self.t.max_cognitive_complexity
            );
            let hint =
                "Flatten nested conditionals using early returns, match tables, or domain helpers.";
            self.emit_fn_metric(
                span,
                ("CK_ARCH_COGNITIVE_COMPLEXITY", 70.0, item.metrics.cognitive),
                (msg, hint),
            );
        }
        if item.metrics.param_count > self.t.max_params {
            let msg = format!(
                "`{}` takes {} parameters (limit {})",
                item.name, item.metrics.param_count, self.t.max_params
            );
            let hint = "Group cohesive parameters into an options or domain context struct.";
            self.emit_fn_metric(
                span,
                ("CK_ARCH_TOO_MANY_PARAMS", 45.0, item.metrics.param_count),
                (msg, hint),
            );
        }
        if item.metrics.bool_param_count >= self.t.max_bool_params {
            let msg = format!(
                "`{}` has {} boolean flag parameters",
                item.name, item.metrics.bool_param_count
            );
            let hint =
                "Replace boolean flags with explicit enum variants or separate named functions.";
            self.emit_fn_metric(
                span,
                ("CK_ARCH_BOOL_TRAP", 40.0, item.metrics.bool_param_count),
                (msg, hint),
            );
        }
    }

    fn emit_fn_metric(
        &mut self,
        span: &Span,
        (rule, impact, val): (&str, f32, usize),
        (msg, hint): (String, &str),
    ) {
        self.out.push(
            Finding::new(rule, Blade::Arch, Severity::Warning, span.clone())
                .with_advice(msg, hint)
                .with_impact(impact)
                .with_metric(val as f64),
        );
    }

    fn check_lcom4_cohesion(&mut self) {
        let (methods_by_type, fields_per_type) = group_methods_and_fields(self.model);
        for (owner_id, methods) in methods_by_type {
            if fields_per_type.get(&owner_id).copied().unwrap_or(0) < 2 {
                continue;
            }
            self.inspect_owner_cohesion(owner_id, &methods);
        }
    }

    fn inspect_owner_cohesion(&mut self, owner_id: ItemId, methods: &[&Item]) {
        let owner = self.model.item(owner_id);
        let file = self.model.file(owner.file);
        if self.changed.is_some_and(|f| !f.contains(&file.path))
            || methods.len() < 4
            || (file.total_lines <= self.t.warn_file_lines && methods.len() < 6)
        {
            return;
        }
        let clusters = Graph::lcom4_clusters(methods, &self.graph.outbound_calls);
        let multi_method_clusters = clusters.iter().filter(|c| c.methods.len() >= 2).count();
        if clusters.len() < 4 && multi_method_clusters < 2 {
            return;
        }
        let summary = format_cohesion_clusters(&clusters);
        self.out.push(
            Finding::new(
                "CK_ARCH_LOW_COHESION",
                Blade::Arch,
                Severity::Warning,
                Span::lines(&file.path, owner.start_line, owner.end_line)
                    .with_symbol(owner.qual_name.clone()),
            )
            .with_advice(
                format!(
                    "`{}` has LCOM4 = {} disjoint method/field clusters",
                    owner.name,
                    clusters.len()
                ),
                format!("Split along natural cohesion seams: {summary}"),
            )
            .with_impact(65.0)
            .with_metric(clusters.len() as f64),
        );
    }

    fn check_fake_splits(&mut self) {
        let mut flagged = BTreeSet::new();
        for item in &self.model.items {
            if flagged.contains(&item.id) || !self.is_suspicious_helper(item.id) {
                continue;
            }
            let file = self.model.file(item.file);
            if self.changed.is_some_and(|f| !f.contains(&file.path)) {
                continue;
            }
            let chain = self.trace_fake_chain(item);
            if chain.len() < 3 {
                continue;
            }
            flagged.extend(chain.iter().copied());
            let names: Vec<String> = chain
                .iter()
                .map(|&id| self.model.item(id).name.clone())
                .collect();
            self.out.push(
                Finding::new(
                    "CK_ARCH_FAKE_SPLIT",
                    Blade::Arch,
                    Severity::Warning,
                    Span::lines(&file.path, item.start_line, item.end_line)
                        .with_symbol(item.qual_name.clone()),
                )
                .with_advice(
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

    fn is_suspicious_helper(&self, id: ItemId) -> bool {
        let item = self.model.item(id);
        !item.is_test
            && item.kind == ItemKind::Function
            && item.visibility == Visibility::Private
            && item.metrics.param_count >= 4
            && self.graph.inbound_calls.get(&id).map_or(0, Vec::len) == 1
    }

    fn trace_fake_chain(&self, start: &Item) -> Vec<ItemId> {
        let mut chain = vec![start.id];
        let mut cur = start.id;
        while chain.len() < 8 {
            let Some(callees) = self.graph.outbound_calls.get(&cur) else {
                break;
            };
            let next = callees.iter().copied().find(|&c| {
                c != cur
                    && !chain.contains(&c)
                    && self.model.item(c).module == start.module
                    && self.is_suspicious_helper(c)
            });
            match next {
                Some(n) => {
                    chain.push(n);
                    cur = n;
                }
                None => break,
            }
        }
        chain
    }
}

fn production_line_count(file: &SourceFile) -> usize {
    if file.language == Language::Rust {
        for (idx, line) in file.source.lines().enumerate() {
            if line.trim() == "#[cfg(test)]" {
                return idx.max(1);
            }
        }
    }
    file.total_lines
}

fn group_methods_and_fields(
    model: &CodeModel,
) -> (HashMap<ItemId, Vec<&Item>>, HashMap<ItemId, usize>) {
    let mut methods: HashMap<ItemId, Vec<&Item>> = HashMap::new();
    let mut fields: HashMap<ItemId, usize> = HashMap::new();
    for item in &model.items {
        if let Some(owner_id) = item.owner_type {
            if item.kind == ItemKind::Field {
                *fields.entry(owner_id).or_insert(0) += 1;
            } else if item.kind == ItemKind::Method
                && !item.trait_impl
                && !item.is_test
                && !is_builder_or_accessor(&item.name)
            {
                methods.entry(owner_id).or_default().push(item);
            }
        }
    }
    (methods, fields)
}

fn format_cohesion_clusters(clusters: &[codeknife_core::graph::CohesionCluster]) -> String {
    clusters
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
        .collect::<Vec<_>>()
        .join(" | ")
}

fn is_builder_or_accessor(name: &str) -> bool {
    matches!(name, "new" | "default" | "from" | "into")
        || name.starts_with("with_")
        || name.starts_with("set_")
        || name.starts_with("get_")
        || name.starts_with("is_")
}
