//! Blade 11: Manifest/Lockfile dependency bloat & opt-in registry slopsquatting verifier.

pub mod manifests;
pub mod registry;

use std::collections::{BTreeMap, BTreeSet, HashSet};

use anyhow::Result;
use codeknife_core::finding::{Blade, Finding, Severity, Span};
use codeknife_core::model::{CodeModel, Language};

use crate::manifests::{DeclaredDep, collect_manifests};
use crate::registry::{RegistryEndpoints, RegistryVerdict, check_package_slopsquat};

#[derive(Debug, Clone, Default)]
pub struct DepsOptions {
    pub verify_registry: bool,
    pub endpoints: RegistryEndpoints,
}

#[derive(Debug, Clone, Default)]
pub struct DepsResult {
    pub findings: Vec<Finding>,
    pub notes: Vec<String>,
}

/// Analyzes declared vs imported dependencies, lockfile major duplicates, and optional registry health.
pub fn analyze(
    model: &CodeModel,
    changed_files: Option<&BTreeSet<String>>,
    opts: &DepsOptions,
) -> Result<DepsResult> {
    let inv = collect_manifests(&model.root);
    let mut findings = Vec::new();
    let mut notes = Vec::new();

    // Map external imports by (ecosystem_group, normalized_pkg_name) -> Vec<(file, count)>
    let mut import_files: BTreeMap<(u8, String), BTreeSet<String>> = BTreeMap::new();
    let mut import_counts: BTreeMap<(u8, String), usize> = BTreeMap::new();
    let mut first_import_site: BTreeMap<(u8, String), String> = BTreeMap::new();

    for file in &model.files {
        let group = lang_group(file.language);
        for raw in &file.external_imports {
            let pkg = normalize_pkg_name(raw, file.language);
            if pkg.is_empty() {
                continue;
            }
            let key = (group, pkg);
            import_files
                .entry(key.clone())
                .or_default()
                .insert(file.path.clone());
            *import_counts.entry(key.clone()).or_insert(0) += 1;
            first_import_site
                .entry(key)
                .or_insert_with(|| file.path.clone());
        }
    }

    let mut declared_keys: HashSet<(u8, String)> = HashSet::new();
    let mut unique_declared: Vec<&DeclaredDep> = Vec::new();

    for dep in &inv.declared {
        let key = (
            lang_group(dep.ecosystem),
            dep.name.replace('-', "_").to_ascii_lowercase(),
        );
        if declared_keys.insert(key.clone()) {
            unique_declared.push(dep);
        }
    }

    // 1. Unused non-dev dependencies + Trivial single-site usage
    for dep in &unique_declared {
        if let Some(filter) = changed_files
            && !filter.contains(&dep.manifest_path)
        {
            continue;
        }
        let key = (
            lang_group(dep.ecosystem),
            dep.name.replace('-', "_").to_ascii_lowercase(),
        );
        let used_files = import_files.get(&key).map(|s| s.len()).unwrap_or(0);
        let used_count = import_counts.get(&key).copied().unwrap_or(0);

        if !dep.is_dev && used_files == 0 && dep.ecosystem != Language::Go {
            // Note: Rust proc-macro/derive/runtime crates (like serde_derive or tokio) can appear unused in `use`
            // if only used via attributes; flag cleanly as Info/Warning unless workspace root.
            findings.push(
                Finding::new(
                    "CK_DEP_UNUSED",
                    Blade::Deps,
                    Severity::Warning,
                    Span::lines(&dep.manifest_path, dep.line, dep.line).with_symbol(&dep.name),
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
            findings.push(
                Finding::new(
                    "CK_DEP_TRIVIAL_USE",
                    Blade::Deps,
                    Severity::Info,
                    Span::lines(&dep.manifest_path, dep.line, dep.line).with_symbol(&dep.name),
                    format!("dependency `{}` is imported at a single call site", dep.name),
                    "Evaluate inlining a tiny helper rather than carrying a third-party dependency.",
                )
                .with_impact(25.0),
            );
        }
    }

    // 2. Phantom imports (imported external package missing from manifests)
    if !inv.declared.is_empty() {
        for ((group, pkg), files) in &import_files {
            if let Some(filter) = changed_files
                && !files.iter().any(|f| filter.contains(f))
            {
                continue;
            }
            if !declared_keys.contains(&(*group, pkg.clone())) && !is_builtin_node_pkg(pkg) {
                if *group == 0
                    && inv
                        .declared
                        .iter()
                        .any(|d| d.ecosystem == Language::Rust && d.name.replace('-', "_") == *pkg)
                {
                    continue;
                }
                if let Some(sample) = files.iter().next() {
                    findings.push(
                        Finding::new(
                            "CK_DEP_PHANTOM",
                            Blade::Deps,
                            Severity::Warning,
                            Span::lines(sample, 1, 1).with_symbol(pkg.clone()),
                            format!("imported external package `{pkg}` is missing from project manifests"),
                            "Add the dependency to your manifest or verify this isn't an AI-hallucinated import.",
                        )
                        .with_impact(70.0),
                    );
                }
            }
        }
    }

    // 3. Duplicate major versions in lockfile
    for dup in &inv.duplicates {
        if let Some(filter) = changed_files
            && !filter.contains(&dup.lockfile)
        {
            continue;
        }
        findings.push(
            Finding::new(
                "CK_DEP_DUPLICATE_VERSION",
                Blade::Deps,
                Severity::Info,
                Span::lines(&dup.lockfile, 1, 1).with_symbol(&dup.name),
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

    // 4. npm install lifecycle scripts
    for (pkg, lock) in &inv.npm_lifecycle_scripts {
        findings.push(
            Finding::new(
                "CK_DEP_SLOPSQUAT_RISK",
                Blade::Deps,
                Severity::Warning,
                Span::lines(lock, 1, 1).with_symbol(pkg),
                format!("npm package `{pkg}` runs an install lifecycle script (`hasInstallScript: true`)"),
                "Audit install scripts for unexpected network/filesystem access.",
            )
            .with_impact(55.0),
        );
    }

    // 5. Optional live registry verification (`--verify-registry`)
    if opts.verify_registry {
        let mut checked = HashSet::new();
        for dep in &inv.declared {
            if let Some(filter) = changed_files
                && !filter.contains(&dep.manifest_path)
            {
                continue;
            }
            if !checked.insert((dep.ecosystem, dep.name.clone())) {
                continue;
            }
            match check_package_slopsquat(&dep.name, dep.ecosystem, &opts.endpoints) {
                RegistryVerdict::Healthy => {}
                RegistryVerdict::Risk(msg) => {
                    findings.push(
                        Finding::new(
                            "CK_DEP_SLOPSQUAT_RISK",
                            Blade::Deps,
                            Severity::Error,
                            Span::lines(&dep.manifest_path, dep.line, dep.line).with_symbol(&dep.name),
                            msg,
                            "Verify package name spelling and provenance before installing or merging.",
                        )
                        .with_impact(90.0),
                    );
                }
                RegistryVerdict::Unavailable(why) => {
                    notes.push(format!("registry check skipped for `{}`: {why}", dep.name));
                }
            }
        }
    }

    Ok(DepsResult { findings, notes })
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
        Language::TypeScript | Language::JavaScript => {
            if raw.starts_with('@') {
                let mut parts = raw.splitn(3, '/');
                match (parts.next(), parts.next()) {
                    (Some(scope), Some(name)) => format!("{scope}/{name}")
                        .replace('-', "_")
                        .to_ascii_lowercase(),
                    _ => raw.replace('-', "_").to_ascii_lowercase(),
                }
            } else {
                raw.split('/')
                    .next()
                    .unwrap_or(raw)
                    .replace('-', "_")
                    .to_ascii_lowercase()
            }
        }
        Language::Python => raw
            .split('.')
            .next()
            .unwrap_or(raw)
            .replace('-', "_")
            .to_ascii_lowercase(),
        Language::Go => raw.to_ascii_lowercase(),
    }
}

fn is_builtin_node_pkg(pkg: &str) -> bool {
    pkg.starts_with("node:")
        || matches!(
            pkg,
            "fs" | "path"
                | "os"
                | "http"
                | "https"
                | "crypto"
                | "url"
                | "util"
                | "events"
                | "stream"
                | "child_process"
                | "assert"
                | "buffer"
                | "process"
                | "net"
        )
}

#[cfg(test)]
mod tests {
    use super::*;
    use codeknife_core::config::Config;
    use codeknife_lang::build_code_model;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use tempfile::TempDir;

    #[test]
    fn detects_unused_phantom_and_slopsquat_404_against_mock_registry() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            for _ in 0..2 {
                if let Ok((mut stream, _)) = listener.accept() {
                    let mut buf = [0u8; 1024];
                    let _ = stream.read(&mut buf);
                    let req = String::from_utf8_lossy(&buf);
                    let resp = if req.contains("phantom-hallucinated-pkg") {
                        "HTTP/1.1 404 Not Found\r\nContent-Length: 2\r\n\r\n{}"
                    } else {
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 55\r\n\r\n{\"crate\":{\"created_at\":\"2020-01-01T00:00:00Z\",\"downloads\":5000}}"
                    };
                    let _ = stream.write_all(resp.as_bytes());
                }
            }
        });

        let dir = TempDir::new().unwrap();
        std::fs::create_dir_all(dir.path().join("src")).unwrap();
        std::fs::write(
            dir.path().join("Cargo.toml"),
            "[package]\nname=\"demo\"\nversion=\"0.1.0\"\n\n[dependencies]\nphantom-hallucinated-pkg = \"0.1\"\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("src/main.rs"),
            "use undeclared_ghost::run;\nfn main() { run(); }\n",
        )
        .unwrap();

        let model = build_code_model(dir.path(), &Config::default()).unwrap();
        let base = format!("http://{addr}");
        let res = analyze(
            &model,
            None,
            &DepsOptions {
                verify_registry: true,
                endpoints: RegistryEndpoints {
                    crates_io: base.clone(),
                    npm: base.clone(),
                    pypi: base.clone(),
                    go_proxy: base,
                },
            },
        )
        .unwrap();

        assert!(res.findings.iter().any(|f| f.rule == "CK_DEP_UNUSED"));
        assert!(res.findings.iter().any(|f| f.rule == "CK_DEP_PHANTOM"));
        assert!(
            res.findings
                .iter()
                .any(|f| f.rule == "CK_DEP_SLOPSQUAT_RISK")
        );
    }
}
