//! Declarative Clean Architecture / layer boundary checks from `arch.toml`.

use std::collections::{BTreeSet, HashMap};

use codeknife_core::config::{AllowOnlyRule, ArchConfig, DependencyRule, LayerDef};
use codeknife_core::finding::{Blade, Finding, Severity, Span};
use codeknife_core::model::{CodeModel, ImportEdge, NodeId};
use globset::{Glob, GlobMatcher};

struct CompiledDeny {
    from: Vec<GlobMatcher>,
    to: Vec<GlobMatcher>,
    reason: String,
    hint: String,
}

struct CompiledAllowOnly {
    from: Vec<GlobMatcher>,
    allow: Vec<GlobMatcher>,
    raw_from: String,
    raw_allow: String,
}

struct CompiledPrivate {
    matcher: GlobMatcher,
    owner_prefix: String,
}

pub(crate) struct CompiledArch {
    deny: Vec<CompiledDeny>,
    allow_only: Vec<CompiledAllowOnly>,
    private_internals: Vec<CompiledPrivate>,
}

impl CompiledArch {
    #[must_use]
    pub(crate) fn compile(arch: &ArchConfig) -> Self {
        let deny = arch
            .deny
            .iter()
            .map(|r| compile_deny_rule(r, &arch.layers))
            .collect();
        let allow_only = arch
            .allow_only
            .iter()
            .map(|r| compile_allow_only_rule(r, &arch.layers))
            .collect();
        let private_internals = arch
            .private_internals
            .iter()
            .filter_map(|pat| compile_private_rule(pat))
            .collect();
        Self {
            deny,
            allow_only,
            private_internals,
        }
    }

    #[must_use]
    pub(crate) fn edge_violation(
        &self,
        from_file: &str,
        to_file: &str,
        same_module: bool,
    ) -> Option<(String, String)> {
        for rule in &self.deny {
            if any_matches(&rule.from, from_file) && any_matches(&rule.to, to_file) {
                return Some((rule.reason.clone(), rule.hint.clone()));
            }
        }
        for rule in &self.allow_only {
            if any_matches(&rule.from, from_file)
                && !same_module
                && !any_matches(&rule.allow, to_file)
            {
                let reason = format!("outside allow_only list for `{}`", rule.raw_from);
                let hint = format!(
                    "Restrict imports from `{}` to allowed layers: {}.",
                    rule.raw_from, rule.raw_allow
                );
                return Some((reason, hint));
            }
        }
        if !same_module && !to_file.is_empty() {
            return self.check_private_internals(from_file, to_file);
        }
        None
    }

    fn check_private_internals(&self, from_file: &str, to_file: &str) -> Option<(String, String)> {
        for priv_rule in &self.private_internals {
            if !priv_rule.matcher.is_match(to_file) {
                continue;
            }
            if !shares_owner_boundary(from_file, to_file, &priv_rule.owner_prefix) {
                let reason = "crosses into `private_internals` of another module".to_string();
                let hint =
                    format!("Depend on the owning module's public facade instead of `{to_file}`.");
                return Some((reason, hint));
            }
        }
        None
    }
}

pub fn check_layers(
    model: &CodeModel,
    arch: &ArchConfig,
    changed_files: Option<&BTreeSet<String>>,
) -> Vec<Finding> {
    let compiled = CompiledArch::compile(arch);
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
            push_import_violation(imp, from_file, to_file, (&compiled, &mut findings));
        }
    }
    findings
}

fn push_import_violation(
    imp: &ImportEdge,
    from_file: &str,
    to_file: &str,
    (compiled, out): (&CompiledArch, &mut Vec<Finding>),
) {
    let same_module = imp.from_module == imp.to_module;
    let Some((reason, hint)) = compiled.edge_violation(from_file, to_file, same_module) else {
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
    CompiledArch::compile(arch).edge_violation(from_file, to_file, same_module)
}

fn compile_deny_rule(r: &DependencyRule, layers: &[LayerDef]) -> CompiledDeny {
    CompiledDeny {
        from: compile_layer_or_glob(&r.from, layers),
        to: compile_layer_or_glob(&r.to, layers),
        reason: r
            .reason
            .clone()
            .unwrap_or_else(|| "Clean Architecture layer boundary violation".into()),
        hint: format!(
            "Invert dependency or respect arch.toml rule (`{} -> {}`).",
            r.from, r.to
        ),
    }
}

fn compile_allow_only_rule(r: &AllowOnlyRule, layers: &[LayerDef]) -> CompiledAllowOnly {
    CompiledAllowOnly {
        from: compile_layer_or_glob(&r.from, layers),
        allow: r
            .allow
            .iter()
            .flat_map(|a| compile_layer_or_glob(a, layers))
            .collect(),
        raw_from: r.from.clone(),
        raw_allow: r.allow.join(", "),
    }
}

fn compile_layer_or_glob(pattern: &str, layers: &[LayerDef]) -> Vec<GlobMatcher> {
    if let Some(layer) = layers.iter().find(|l| l.name == pattern) {
        return layer
            .paths
            .iter()
            .filter_map(|p| Glob::new(p).ok().map(|g| g.compile_matcher()))
            .collect();
    }
    Glob::new(pattern)
        .ok()
        .map(|g| vec![g.compile_matcher()])
        .unwrap_or_default()
}

fn compile_private_rule(pat: &str) -> Option<CompiledPrivate> {
    let matcher = Glob::new(pat).ok()?.compile_matcher();
    let stripped = pat
        .trim_end_matches("/**")
        .trim_end_matches("/*")
        .trim_end_matches('/');
    let owner_prefix = stripped
        .rsplit_once('/')
        .map(|(parent, _)| parent.to_string())
        .unwrap_or_default();
    Some(CompiledPrivate {
        matcher,
        owner_prefix,
    })
}

fn shares_owner_boundary(from_file: &str, to_file: &str, owner_prefix: &str) -> bool {
    if !owner_prefix.is_empty() && !owner_prefix.contains('*') {
        return from_file.starts_with(&format!("{owner_prefix}/"));
    }
    let to_root = to_file.split('/').next().unwrap_or("");
    let from_root = from_file.split('/').next().unwrap_or("");
    !to_root.is_empty() && from_root == to_root
}

fn any_matches(matchers: &[GlobMatcher], path: &str) -> bool {
    matchers.iter().any(|m| m.is_match(path))
}
