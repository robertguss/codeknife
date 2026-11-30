//! Declarative Clean Architecture / layer boundary checks from `arch.toml`.

use std::collections::{BTreeSet, HashMap};

use codeknife_core::config::ArchConfig;
use codeknife_core::finding::{Blade, Finding, Severity, Span};
use codeknife_core::model::{CodeModel, ImportEdge, NodeId};
use globset::Glob;

pub fn check_layers(
    model: &CodeModel,
    arch: &ArchConfig,
    changed_files: Option<&BTreeSet<String>>,
) -> Vec<Finding> {
    let mut sample_file: HashMap<NodeId, &str> = HashMap::new();
    for f in &model.files {
        sample_file.entry(f.module).or_insert(f.path.as_str());
    }
    let mut findings = Vec::new();
    for imp in &model.imports {
        let from_file = &model.file(imp.from_file).path;
        if changed_files.is_some_and(|f| !f.contains(from_file)) {
            continue;
        }
        if let Some(&to_file) = sample_file.get(&imp.to_module) {
            push_import_violation(imp, from_file, to_file, (arch, &mut findings));
        }
    }
    findings
}

fn push_import_violation(
    imp: &ImportEdge,
    from_file: &str,
    to_file: &str,
    (arch, out): (&ArchConfig, &mut Vec<Finding>),
) {
    let same_module = imp.from_module == imp.to_module;
    let Some((reason, hint)) = edge_violation(from_file, to_file, same_module, arch) else {
        return;
    };
    out.push(
        Finding::new(
            "CK_ARCH_LAYER_VIOLATION",
            Blade::Arch,
            Severity::Error,
            Span::lines(from_file, imp.line, imp.line).with_symbol(imp.raw_path.clone()),
        )
        .with_advice(
            format!("forbidden dependency `{from_file}` -> `{to_file}` ({reason})"),
            hint,
        )
        .with_impact(85.0),
    );
}

/// Evaluates whether importing `to_file` from `from_file` violates any rule in `arch`.
#[must_use]
pub fn edge_violation(
    from_file: &str,
    to_file: &str,
    same_module: bool,
    arch: &ArchConfig,
) -> Option<(String, String)> {
    for rule in &arch.deny {
        if matches_glob(&rule.from, from_file) && matches_glob(&rule.to, to_file) {
            let reason = rule
                .reason
                .clone()
                .unwrap_or_else(|| "Clean Architecture layer boundary violation".into());
            let hint = format!(
                "Invert dependency or respect arch.toml rule (`{} -> {}`).",
                rule.from, rule.to
            );
            return Some((reason, hint));
        }
    }

    for rule in &arch.allow_only {
        if matches_glob(&rule.from, from_file)
            && !same_module
            && !rule.allow.iter().any(|a| matches_glob(a, to_file))
        {
            let reason = format!("outside allow_only list for `{}`", rule.from);
            let hint = format!(
                "Restrict imports from `{}` to allowed layers: {}.",
                rule.from,
                rule.allow.join(", ")
            );
            return Some((reason, hint));
        }
    }

    None
}

fn matches_glob(pattern: &str, path: &str) -> bool {
    Glob::new(pattern)
        .ok()
        .map(|g| g.compile_matcher().is_match(path))
        .unwrap_or(false)
}
