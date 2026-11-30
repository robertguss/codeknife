//! Import matching, phantom/unused checks, duplicate versions, lifecycle scripts, and registry audits.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use codeknife_core::finding::{Blade, Finding, Severity, Span};
use codeknife_core::model::{CodeModel, Language};

use crate::builtins::{is_builtin_node_pkg, is_builtin_python_pkg, python_aliases};
use crate::manifests::{DeclaredDep, ManifestInventory};
use crate::registry::{RegistryVerdict, check_package_slopsquat};
use crate::{DepsOptions, DepsResult};

pub(crate) struct DepsScanner<'a> {
    model: &'a CodeModel,
    changed: Option<&'a BTreeSet<String>>,
    inv: &'a ManifestInventory,
    import_files: BTreeMap<(u8, String), BTreeSet<String>>,
    import_counts: BTreeMap<(u8, String), usize>,
    declared_keys: HashSet<(u8, String)>,
    unique_declared: Vec<&'a DeclaredDep>,
    declared_aliases: HashMap<(u8, String), Vec<String>>,
}

impl<'a> DepsScanner<'a> {
    pub(crate) fn new(
        model: &'a CodeModel,
        changed: Option<&'a BTreeSet<String>>,
        inv: &'a ManifestInventory,
    ) -> Self {
        let mut scanner = Self {
            model,
            changed,
            inv,
            import_files: BTreeMap::new(),
            import_counts: BTreeMap::new(),
            declared_keys: HashSet::new(),
            unique_declared: Vec::new(),
            declared_aliases: HashMap::new(),
        };
        scanner.index_imports();
        scanner.index_declared();
        scanner.index_rust_qualified_paths();
        scanner
    }

    pub(crate) fn run(&self, opts: &DepsOptions) -> DepsResult {
        let mut out = DepsResult::default();
        self.check_unused_and_trivial(&mut out.findings);
        self.check_phantom_imports(&mut out.findings);
        self.check_duplicate_versions(&mut out.findings);
        self.check_npm_lifecycle_scripts(&mut out.findings);
        if opts.verify_registry {
            self.verify_registries(opts, &mut out);
        }
        out
    }

    fn index_imports(&mut self) {
        for file in &self.model.files {
            let group = lang_group(file.language);
            for raw in &file.external_imports {
                let pkg = normalize_pkg_name(raw, file.language);
                if pkg.is_empty() {
                    continue;
                }
                let key = (group, pkg);
                self.import_files
                    .entry(key.clone())
                    .or_default()
                    .insert(file.path.clone());
                *self.import_counts.entry(key).or_insert(0) += 1;
            }
        }
    }

    fn index_declared(&mut self) {
        for dep in &self.inv.declared {
            let norm = dep.name.replace('-', "_").to_ascii_lowercase();
            let key = (lang_group(dep.ecosystem), norm.clone());
            self.declared_keys.insert(key.clone());
            if dep.ecosystem == Language::Python {
                self.register_py_aliases(&key, &norm);
            }
            let seen = self.unique_declared.iter().any(|d| {
                (
                    lang_group(d.ecosystem),
                    d.name.replace('-', "_").to_ascii_lowercase(),
                ) == key
            });
            if !seen {
                self.unique_declared.push(dep);
            }
        }
    }

    fn register_py_aliases(&mut self, key: &(u8, String), norm: &str) {
        for alias in python_aliases(norm) {
            self.declared_keys.insert((2, (*alias).to_string()));
            self.declared_aliases
                .entry(key.clone())
                .or_default()
                .push((*alias).to_string());
        }
    }

    fn index_rust_qualified_paths(&mut self) {
        let rust_sources: String = self
            .model
            .files
            .iter()
            .filter(|f| f.language == Language::Rust)
            .map(|f| f.source.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        for dep in &self.unique_declared {
            if dep.ecosystem != Language::Rust {
                continue;
            }
            let norm = dep.name.replace('-', "_").to_ascii_lowercase();
            if rust_sources.contains(&format!("{norm}::")) {
                self.import_files
                    .entry((0, norm.clone()))
                    .or_default()
                    .insert("<path>".into());
                *self.import_counts.entry((0, norm)).or_insert(0) += 1;
            }
        }
    }

    fn usage_counts(&self, dep: &DeclaredDep) -> (usize, usize) {
        let key = (
            lang_group(dep.ecosystem),
            dep.name.replace('-', "_").to_ascii_lowercase(),
        );
        let mut files = self.import_files.get(&key).map_or(0, BTreeSet::len);
        let mut uses = self.import_counts.get(&key).copied().unwrap_or(0);
        if files == 0
            && let Some(aliases) = self.declared_aliases.get(&key)
        {
            for alias in aliases {
                let akey = (lang_group(dep.ecosystem), alias.clone());
                files += self.import_files.get(&akey).map_or(0, BTreeSet::len);
                uses += self.import_counts.get(&akey).copied().unwrap_or(0);
            }
        }
        (files, uses)
    }

    fn check_unused_and_trivial(&self, out: &mut Vec<Finding>) {
        for dep in &self.unique_declared {
            if self
                .changed
                .is_some_and(|f| !f.contains(&dep.manifest_path))
            {
                continue;
            }
            let (used_files, used_count) = self.usage_counts(dep);
            let span = Span::lines(&dep.manifest_path, dep.line, dep.line).with_symbol(&dep.name);
            if !dep.is_dev && used_files == 0 && dep.ecosystem != Language::Go {
                out.push(
                    Finding::new("CK_DEP_UNUSED", Blade::Deps, Severity::Warning, span)
                        .with_advice(
                            format!("declared dependency `{}` has no observed imports in source files", dep.name),
                            "Remove unused dependencies from the manifest to reduce build time and supply-chain surface.",
                        )
                        .with_impact(45.0),
                );
            } else if !dep.is_dev
                && used_files == 1
                && used_count == 1
                && matches!(dep.ecosystem, Language::TypeScript | Language::JavaScript)
            {
                out.push(
                    Finding::new("CK_DEP_TRIVIAL_USE", Blade::Deps, Severity::Info, span)
                        .with_advice(
                            format!("dependency `{}` is imported at a single call site", dep.name),
                            "Evaluate inlining a tiny helper rather than carrying a third-party dependency.",
                        )
                        .with_impact(25.0),
                );
            }
        }
    }

    fn check_phantom_imports(&self, out: &mut Vec<Finding>) {
        if self.inv.declared.is_empty() {
            return;
        }
        for ((group, pkg), files) in &self.import_files {
            if self
                .changed
                .is_some_and(|f| !files.iter().any(|p| f.contains(p)))
                || self.is_known_or_declared(*group, pkg)
            {
                continue;
            }
            if let Some(sample) = files.iter().next() {
                out.push(
                    Finding::new(
                        "CK_DEP_PHANTOM",
                        Blade::Deps,
                        Severity::Warning,
                        Span::lines(sample, 1, 1).with_symbol(pkg.clone()),
                    )
                    .with_advice(
                        format!("imported external package `{pkg}` is missing from project manifests"),
                        "Add the dependency to your manifest or verify this isn't an AI-hallucinated import.",
                    )
                    .with_impact(70.0),
                );
            }
        }
    }

    fn check_duplicate_versions(&self, out: &mut Vec<Finding>) {
        for dup in &self.inv.duplicates {
            if self.changed.is_some_and(|f| !f.contains(&dup.lockfile)) {
                continue;
            }
            out.push(
                Finding::new(
                    "CK_DEP_DUPLICATE_VERSION",
                    Blade::Deps,
                    Severity::Info,
                    Span::lines(&dup.lockfile, 1, 1).with_symbol(&dup.name),
                )
                .with_advice(
                    format!(
                        "package `{}` appears with {} major versions in lockfile ({})",
                        dup.name,
                        dup.versions.len(),
                        dup.versions.join(", ")
                    ),
                    "Deduplicate dependency major versions where feasible to trim binary size and install footprint.",
                )
                .with_impact(20.0),
            );
        }
    }

    fn check_npm_lifecycle_scripts(&self, out: &mut Vec<Finding>) {
        for (pkg, lock) in &self.inv.npm_lifecycle_scripts {
            out.push(
                Finding::new(
                    "CK_DEP_SLOPSQUAT_RISK",
                    Blade::Deps,
                    Severity::Warning,
                    Span::lines(lock, 1, 1).with_symbol(pkg),
                )
                .with_advice(
                    format!("npm package `{pkg}` runs an install lifecycle script (`hasInstallScript: true`)"),
                    "Audit install scripts for unexpected network/filesystem access.",
                )
                .with_impact(55.0),
            );
        }
    }

    fn verify_registries(&self, opts: &DepsOptions, out: &mut DepsResult) {
        let mut checked = HashSet::new();
        for dep in &self.inv.declared {
            if self
                .changed
                .is_some_and(|f| !f.contains(&dep.manifest_path))
                || !checked.insert((dep.ecosystem, dep.name.clone()))
            {
                continue;
            }
            match check_package_slopsquat(&dep.name, dep.ecosystem, &opts.endpoints) {
                RegistryVerdict::Healthy => {}
                RegistryVerdict::Risk(msg) => {
                    out.findings.push(
                        Finding::new(
                            "CK_DEP_SLOPSQUAT_RISK",
                            Blade::Deps,
                            Severity::Error,
                            Span::lines(&dep.manifest_path, dep.line, dep.line)
                                .with_symbol(&dep.name),
                        )
                        .with_advice(
                            msg,
                            "Verify package name spelling and provenance before installing or merging.",
                        )
                        .with_impact(90.0),
                    );
                }
                RegistryVerdict::Unavailable(why) => {
                    out.notes
                        .push(format!("registry check skipped for `{}`: {why}", dep.name));
                }
            }
        }
    }

    fn is_known_or_declared(&self, group: u8, pkg: &str) -> bool {
        if self.declared_keys.contains(&(group, pkg.to_string())) {
            return true;
        }
        match group {
            0 => {
                self.inv.workspace_crates.contains(pkg)
                    || matches!(pkg, "std" | "core" | "alloc" | "proc_macro" | "test")
                    || self.inv.declared.iter().any(|d| {
                        d.ecosystem == Language::Rust
                            && d.name.replace('-', "_").to_ascii_lowercase() == pkg
                    })
            }
            1 => is_builtin_node_pkg(pkg),
            2 => is_builtin_python_pkg(pkg) || self.inv.python_packages.contains(pkg),
            3 => self.is_known_go_pkg(pkg),
            _ => false,
        }
    }

    fn is_known_go_pkg(&self, pkg: &str) -> bool {
        !pkg.contains('.')
            || self
                .inv
                .go_modules
                .iter()
                .any(|m| pkg == m || pkg.starts_with(&format!("{m}/")))
            || self.inv.declared.iter().any(|d| {
                d.ecosystem == Language::Go
                    && (pkg == d.name.to_ascii_lowercase()
                        || pkg.starts_with(&format!("{}/", d.name.to_ascii_lowercase())))
            })
    }
}

fn lang_group(lang: Language) -> u8 {
    match lang {
        Language::Rust => 0,
        Language::TypeScript | Language::JavaScript => 1,
        Language::Python => 2,
        Language::Go => 3,
    }
}

fn normalize_pkg_name(raw: &str, lang: Language) -> String {
    match lang {
        Language::Rust => raw.replace('-', "_").to_ascii_lowercase(),
        Language::TypeScript | Language::JavaScript => normalize_js_pkg(raw),
        Language::Python => raw
            .split('.')
            .next()
            .unwrap_or(raw)
            .replace('-', "_")
            .to_ascii_lowercase(),
        Language::Go => raw.to_ascii_lowercase(),
    }
}

fn normalize_js_pkg(raw: &str) -> String {
    if raw.starts_with('@') {
        let mut parts = raw.splitn(3, '/');
        if let (Some(scope), Some(name)) = (parts.next(), parts.next()) {
            return format!("{scope}/{name}")
                .replace('-', "_")
                .to_ascii_lowercase();
        }
        return raw.replace('-', "_").to_ascii_lowercase();
    }
    raw.split('/')
        .next()
        .unwrap_or(raw)
        .replace('-', "_")
        .to_ascii_lowercase()
}
