//! Declarative Clean Architecture / layer boundary checks from `arch.toml`.

use std::collections::{BTreeSet, HashMap};

use codeknife_core::config::ArchConfig;
use codeknife_core::finding::{Blade, Finding, Severity, Span};
use codeknife_core::model::{CodeModel, NodeId};
use globset::Glob;

pub fn check_layers(
    model: &CodeModel,
    arch: &ArchConfig,
    changed_files: Option<&BTreeSet<String>>,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    let mut module_sample_file: HashMap<NodeId, &str> = HashMap::new();
    for f in &model.files {
        module_sample_file.entry(f.module).or_insert(f.path.as_str());
    }

    for imp in &model.imports {
        let from_file = &model.file(imp.from_file).path;
        if let Some(filter) = changed_files
            && !filter.contains(from_file)
        {
            continue;
        }
        let Some(&to_file) = module_sample_file.get(&imp.to_module) else {
            continue;
        };

        for rule in &arch.deny {
            if matches_glob(&rule.from, from_file) && matches_glob(&rule.to, to_file) {
                let reason = rule
                    .reason
                    .as_deref()
                    .unwrap_or("Clean Architecture layer boundary violation");
                findings.push(
                    Finding::new(
                        "CK_ARCH_LAYER_VIOLATION",
                        Blade::Arch,
                        Severity::Error,
                        Span::lines(from_file, imp.line, imp.line).with_symbol(imp.raw_path.clone()),
                        format!("forbidden dependency `{from_file}` -> `{to_file}` ({reason})"),
                        format!("Invert dependency or respect arch.toml rule (`{} -> {}`).", rule.from, rule.to),
                    )
                    .with_impact(85.0),
                );
            }
        }

        for rule in &arch.allow_only {
            if matches_glob(&rule.from, from_file)
                && imp.from_module != imp.to_module
                && !rule.allow.iter().any(|a| matches_glob(a, to_file))
            {
                findings.push(
                    Finding::new(
                        "CK_ARCH_LAYER_VIOLATION",
                        Blade::Arch,
                        Severity::Error,
                        Span::lines(from_file, imp.line, imp.line).with_symbol(imp.raw_path.clone()),
                        format!("dependency `{from_file}` -> `{to_file}` is outside allow_only list"),
                        format!("Restrict imports from `{}` to allowed layers: {}.", rule.from, rule.allow.join(", ")),
                    )
                    .with_impact(80.0),
                );
            }
        }
    }

    findings
}

fn matches_glob(pattern: &str, path: &str) -> bool {
    Glob::new(pattern)
        .ok()
        .map(|g| g.compile_matcher().is_match(path))
        .unwrap_or(false)
}
