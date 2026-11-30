//! Blast-guided narrowing of per-mutant test commands.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::Path;

use codeknife_core::graph::Graph;
use codeknife_core::model::{CodeModel, TestUnit};
use codeknife_lang::MutationSite;

#[derive(Default)]
struct CoveringTests {
    names: BTreeSet<String>,
    files: BTreeSet<String>,
}

impl CoveringTests {
    fn insert_unit(&mut self, model: &CodeModel, unit: &TestUnit) {
        self.names.insert(short_test_name(&unit.name));
        self.files.insert(model.file(unit.file).path.clone());
    }
}

/// Plans the narrowest safe command for every mutant site, falling back to `base_cmd`.
pub(crate) fn plan_mutant_commands(
    model: &CodeModel,
    graph: &Graph,
    base_cmd: &str,
    sites: &[(String, MutationSite, String)],
) -> HashMap<String, String> {
    let mut out = HashMap::new();
    for (key, site, _) in sites {
        let covering = covering_tests(model, graph, site);
        out.insert(key.clone(), narrow_command(model, base_cmd, &covering));
    }
    out
}

fn covering_tests(model: &CodeModel, graph: &Graph, site: &MutationSite) -> CoveringTests {
    let mut direct = CoveringTests::default();
    if let Ok(blast) = codeknife_blast::analyze(
        model,
        graph,
        None,
        &codeknife_blast::BlastOptions {
            symbol: Some(site.fn_symbol.clone()),
        },
    ) {
        let names: HashSet<&str> = blast
            .symbol_cones
            .values()
            .flat_map(|cone| cone.tests.iter().map(String::as_str))
            .collect();
        for unit in &model.tests {
            if names.iter().any(|n| test_name_matches(&unit.name, n)) {
                direct.insert_unit(model, unit);
            }
        }
    }
    if !direct.names.is_empty() {
        return direct;
    }
    fallback_tests(model, site)
}

fn test_name_matches(unit_name: &str, blast_name: &str) -> bool {
    unit_name == blast_name
        || unit_name.ends_with(blast_name)
        || blast_name.ends_with(unit_name)
        || short_test_name(unit_name) == short_test_name(blast_name)
}

fn fallback_tests(model: &CodeModel, site: &MutationSite) -> CoveringTests {
    let mut covering = CoveringTests::default();
    for unit in &model.tests {
        if model.file(unit.file).path == site.file || reverse_imports_test(model, site, unit) {
            covering.insert_unit(model, unit);
        }
    }
    covering
}

fn reverse_imports_test(model: &CodeModel, site: &MutationSite, unit: &TestUnit) -> bool {
    let Some(ids) = model.items_by_qual.get(&site.fn_symbol) else {
        return false;
    };
    let Some(target) = ids.first().map(|id| model.item(*id)) else {
        return false;
    };
    let test_module = model.item(unit.id).module;
    model.imports.iter().any(|edge| {
        edge.to_module == target.module
            && edge.from_module == test_module
            && model.file(unit.file).is_test_file
    })
}

fn narrow_command(model: &CodeModel, base_cmd: &str, covering: &CoveringTests) -> String {
    if covering.names.is_empty() && covering.files.is_empty() {
        return base_cmd.to_string();
    }
    if cargo_narrowable(base_cmd) {
        return narrow_cargo_command(model, base_cmd, covering);
    }
    if pytest_narrowable(base_cmd) {
        return append_files(base_cmd, &covering.files);
    }
    if is_unittest_cmd(base_cmd) && unittest_has_no_target(base_cmd) {
        let modules: BTreeSet<String> = covering.files.iter().map(|f| py_module_name(f)).collect();
        return append_files(base_cmd, &modules);
    }
    if go_narrowable(base_cmd) {
        return narrow_go_command(base_cmd, covering);
    }
    if js_narrowable(base_cmd) {
        return append_files(base_cmd, &covering.files);
    }
    base_cmd.to_string()
}

fn cargo_narrowable(cmd: &str) -> bool {
    cmd.starts_with("cargo test") && !cmd.contains(" -- ")
}

fn pytest_narrowable(cmd: &str) -> bool {
    cmd.starts_with("pytest") && !cmd.split_whitespace().any(|t| t.ends_with(".py"))
}

fn go_narrowable(cmd: &str) -> bool {
    cmd.starts_with("go test") && !cmd.contains("-run")
}

fn js_narrowable(cmd: &str) -> bool {
    (cmd.contains("vitest") || cmd.contains("jest"))
        && !cmd
            .split_whitespace()
            .any(|t| t.ends_with(".ts") || t.ends_with(".js"))
}

fn narrow_cargo_command(model: &CodeModel, base_cmd: &str, covering: &CoveringTests) -> String {
    let packages: BTreeSet<String> = covering
        .files
        .iter()
        .filter_map(|f| cargo_package_name(&model.root, f))
        .collect();
    let mut cmd = base_cmd.to_string();
    if packages.len() == 1
        && !base_cmd.contains("-p ")
        && let Some(package) = packages.iter().next()
    {
        cmd.push_str(&format!(" -p {package}"));
    }
    if !covering.names.is_empty() && covering.names.len() <= 12 {
        cmd.push_str(" --");
        for name in &covering.names {
            cmd.push(' ');
            cmd.push_str(name);
        }
    }
    cmd
}

fn cargo_package_name(root: &Path, rel_file: &str) -> Option<String> {
    let mut dir = root.join(rel_file).parent()?.to_path_buf();
    loop {
        let manifest = dir.join("Cargo.toml");
        if manifest.is_file()
            && let Ok(raw) = std::fs::read_to_string(manifest)
        {
            return parse_package_name(&raw);
        }
        if dir == root || !dir.pop() {
            return None;
        }
    }
}

fn parse_package_name(raw: &str) -> Option<String> {
    let mut in_package = false;
    for line in raw.lines().map(str::trim) {
        if line.starts_with('[') {
            in_package = line == "[package]";
        } else if in_package && line.starts_with("name") {
            return line
                .split('=')
                .nth(1)
                .map(|v| v.trim().trim_matches('"').to_string());
        }
    }
    None
}

fn is_unittest_cmd(cmd: &str) -> bool {
    cmd.starts_with("python3 -m unittest") || cmd.starts_with("python -m unittest")
}

fn unittest_has_no_target(cmd: &str) -> bool {
    let mut seen = false;
    cmd.split_whitespace().all(|part| {
        if part == "unittest" {
            seen = true;
        }
        !seen || part == "unittest" || part.starts_with('-')
    })
}

fn py_module_name(file: &str) -> String {
    file.strip_suffix(".py")
        .unwrap_or(file)
        .trim_start_matches("./")
        .replace('/', ".")
}

fn narrow_go_command(base_cmd: &str, covering: &CoveringTests) -> String {
    if covering.names.is_empty() || covering.names.len() > 12 {
        return base_cmd.to_string();
    }
    let dirs: BTreeSet<String> = covering
        .files
        .iter()
        .map(|f| {
            f.rsplit_once('/')
                .map(|(d, _)| format!("./{d}"))
                .unwrap_or_else(|| "./".into())
        })
        .collect();
    let tests = covering
        .names
        .iter()
        .filter(|n| n.starts_with("Test"))
        .cloned()
        .collect::<Vec<_>>();
    if tests.is_empty() {
        return base_cmd.to_string();
    }
    let dir_args = dirs.into_iter().collect::<Vec<_>>().join(" ");
    let base = if base_cmd.contains("./...") {
        base_cmd.replace("./...", &dir_args)
    } else {
        format!("{base_cmd} {dir_args}")
    };
    format!("{base} -run '^({})$'", tests.join("|"))
}

fn append_files(base_cmd: &str, files: &BTreeSet<String>) -> String {
    if files.is_empty() {
        return base_cmd.to_string();
    }
    format!(
        "{} {}",
        base_cmd,
        files.iter().cloned().collect::<Vec<_>>().join(" ")
    )
}

fn short_test_name(name: &str) -> String {
    name.rsplit([':', '.']).next().unwrap_or(name).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn go_narrowing_replaces_recursive_package_wildcard() {
        let covering = CoveringTests {
            names: ["TestAlpha".to_string()].into_iter().collect(),
            files: ["pkg/alpha_test.go".to_string()].into_iter().collect(),
        };
        let narrowed = narrow_go_command("go test ./...", &covering);
        assert!(!narrowed.contains("./..."), "{narrowed}");
        assert!(narrowed.contains("./pkg"), "{narrowed}");
    }
}
