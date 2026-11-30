//! Blast-scoped smart test selector and runner (`codeknife test`).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::path::Path;

use anyhow::Result;
use codeknife_blast::{BlastOptions, analyze as analyze_blast};
use codeknife_core::graph::Graph;
use codeknife_core::model::{CodeModel, FileId, Language, NodeId, TestUnit};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default)]
pub struct SmartTestOptions {
    pub dry_run: bool,
    pub test_cmd_override: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SmartTestPlan {
    pub changed_files: Vec<String>,
    pub targeted_tests: Vec<String>,
    pub commands: Vec<String>,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SmartTestOutcome {
    pub plan: SmartTestPlan,
    pub passed: bool,
    pub failed_commands: Vec<(String, String)>,
}

/// Computes minimal test commands covering `changed_files` using blast cones and reverse module imports.
#[must_use]
pub fn plan_smart_tests(
    model: &CodeModel,
    graph: &Graph,
    changed_files: &BTreeSet<String>,
) -> SmartTestPlan {
    let mut plan = SmartTestPlan {
        changed_files: changed_files.iter().cloned().collect(),
        ..Default::default()
    };
    if changed_files.is_empty() {
        plan.notes.push("no changed files detected".into());
        return plan;
    }
    let impacted = collect_impacted_tests(model, graph, changed_files);
    plan.targeted_tests = impacted
        .iter()
        .map(|tu| format!("{}::{}", model.file(tu.file).path, tu.name))
        .collect();
    plan.commands = build_test_commands(model, changed_files, &impacted);
    if plan.commands.is_empty()
        && has_code_changes(model, changed_files)
        && let Some(cmd) = crate::patch::detect_verify_command(&model.root)
    {
        plan.commands.push(cmd);
        plan.notes
            .push("no direct test unit match; using fallback repo verify command".into());
    }
    plan
}

/// Executes (or previews with `dry_run`) smart blast-scoped tests for `changed_files`.
pub fn run_smart_tests(
    model: &CodeModel,
    graph: &Graph,
    changed_files: &BTreeSet<String>,
    opts: &SmartTestOptions,
) -> Result<SmartTestOutcome> {
    let mut plan = plan_smart_tests(model, graph, changed_files);
    if let Some(ref custom) = opts.test_cmd_override {
        plan.commands = vec![custom.clone()];
    }
    if opts.dry_run || plan.commands.is_empty() {
        return Ok(SmartTestOutcome {
            plan,
            passed: true,
            failed_commands: Vec::new(),
        });
    }
    let mut failed_commands = Vec::new();
    for cmd in &plan.commands {
        if let Err(detail) = exec_test_cmd(&model.root, cmd) {
            failed_commands.push((cmd.clone(), detail));
        }
    }
    Ok(SmartTestOutcome {
        passed: failed_commands.is_empty(),
        failed_commands,
        plan,
    })
}

fn collect_impacted_tests<'a>(
    model: &'a CodeModel,
    graph: &Graph,
    changed: &BTreeSet<String>,
) -> Vec<&'a TestUnit> {
    let mut hit_names = BTreeSet::new();
    if let Ok(blast) = analyze_blast(model, graph, Some(changed), &BlastOptions::default()) {
        for cone in blast.symbol_cones.values() {
            hit_names.extend(cone.tests.iter().cloned());
        }
    }
    let reached_mods = reverse_module_cone(model, changed);
    let mut selected = Vec::new();
    for tu in &model.tests {
        let f = model.file(tu.file);
        let qname = &model.item(tu.id).qual_name;
        if changed.contains(&f.path)
            || hit_names.contains(&tu.name)
            || hit_names.contains(qname)
            || (f.is_test_file && reached_mods.contains(&f.module))
        {
            selected.push(tu);
        }
    }
    selected.sort_by(|a, b| {
        model
            .file(a.file)
            .path
            .cmp(&model.file(b.file).path)
            .then_with(|| a.name.cmp(&b.name))
    });
    selected
}

fn reverse_module_cone(model: &CodeModel, changed: &BTreeSet<String>) -> HashSet<NodeId> {
    let mut rev: HashMap<NodeId, Vec<NodeId>> = HashMap::new();
    for imp in &model.imports {
        rev.entry(imp.to_module).or_default().push(imp.from_module);
    }
    let mut visited = HashSet::new();
    let mut queue = VecDeque::new();
    for rel in changed {
        if let Some(&fid) = model.files_by_path.get(rel) {
            let mid = model.file(fid).module;
            if visited.insert(mid) {
                queue.push_back(mid);
            }
        }
    }
    while let Some(cur) = queue.pop_front() {
        for &caller_mod in rev.get(&cur).into_iter().flatten() {
            if visited.insert(caller_mod) {
                queue.push_back(caller_mod);
            }
        }
    }
    visited
}

fn build_test_commands(
    model: &CodeModel,
    _changed: &BTreeSet<String>,
    impacted: &[&TestUnit],
) -> Vec<String> {
    let mut cmds = Vec::new();
    let by_lang = group_tests_by_lang(model, impacted);
    if let Some(tests) = by_lang.get(&Language::Rust) {
        build_rust_test_cmds(&model.root, model, tests, &mut cmds);
    }
    if let Some(tests) = by_lang.get(&Language::Python) {
        let files: BTreeSet<&str> = tests
            .iter()
            .map(|t| model.file(t.file).path.as_str())
            .collect();
        cmds.push(format!(
            "pytest -q {}",
            files.into_iter().collect::<Vec<_>>().join(" ")
        ));
    }
    if let Some(tests) = by_lang.get(&Language::Go) {
        let dirs: BTreeSet<String> = tests
            .iter()
            .map(|t| go_pkg_dir(&model.file(t.file).path))
            .collect();
        cmds.push(format!(
            "go test {}",
            dirs.into_iter().collect::<Vec<_>>().join(" ")
        ));
    }
    let js_files: BTreeSet<&str> = [Language::TypeScript, Language::JavaScript]
        .iter()
        .filter_map(|l| by_lang.get(l))
        .flat_map(|v| v.iter().map(|t| model.file(t.file).path.as_str()))
        .collect();
    if !js_files.is_empty() {
        cmds.push(js_test_cmd(&model.root, js_files));
    }
    cmds
}

fn group_tests_by_lang<'a>(
    model: &CodeModel,
    impacted: &[&'a TestUnit],
) -> BTreeMap<Language, Vec<&'a TestUnit>> {
    let mut map: BTreeMap<Language, Vec<&'a TestUnit>> = BTreeMap::new();
    for &tu in impacted {
        map.entry(model.file(tu.file).language)
            .or_default()
            .push(tu);
    }
    map
}

fn build_rust_test_cmds(
    root: &Path,
    model: &CodeModel,
    tests: &[&TestUnit],
    cmds: &mut Vec<String>,
) {
    let mut by_pkg: BTreeMap<Option<String>, BTreeSet<&str>> = BTreeMap::new();
    for &tu in tests {
        let pkg = find_cargo_package(root, model.file(tu.file).id, model);
        by_pkg.entry(pkg).or_default().insert(tu.name.as_str());
    }
    for (pkg, names) in by_pkg {
        let pkg_flag = pkg.map(|p| format!(" -p {p}")).unwrap_or_default();
        if names.len() == 1 {
            let only = names.into_iter().next().unwrap_or("");
            cmds.push(format!("cargo test{pkg_flag} {only}"));
        } else {
            cmds.push(format!("cargo test{pkg_flag}"));
        }
    }
}

fn find_cargo_package(root: &Path, fid: FileId, model: &CodeModel) -> Option<String> {
    let mut dir = root.join(&model.file(fid).path).parent()?.to_path_buf();
    loop {
        let cargo = dir.join("Cargo.toml");
        if cargo.is_file()
            && let Some(name) = parse_cargo_pkg_name(&cargo)
        {
            return Some(name);
        }
        if dir == root || !dir.pop() {
            return None;
        }
    }
}

fn parse_cargo_pkg_name(cargo: &Path) -> Option<String> {
    let raw = std::fs::read_to_string(cargo).ok()?;
    let mut in_pkg = false;
    for line in raw.lines().map(str::trim) {
        if line.starts_with('[') {
            in_pkg = line == "[package]";
        } else if in_pkg
            && let Some((k, v)) = line.split_once('=')
            && k.trim() == "name"
        {
            let clean = v.trim().trim_matches(['"', '\'']);
            if !clean.is_empty() {
                return Some(clean.to_string());
            }
        }
    }
    None
}

fn go_pkg_dir(rel_file: &str) -> String {
    match Path::new(rel_file).parent().and_then(|p| p.to_str()) {
        Some("") | None => ".".into(),
        Some(d) => format!("./{d}"),
    }
}

fn js_test_cmd(root: &Path, files: BTreeSet<&str>) -> String {
    let list = files.into_iter().collect::<Vec<_>>().join(" ");
    let raw = std::fs::read_to_string(root.join("package.json")).unwrap_or_default();
    if raw.contains("vitest") {
        format!("npx vitest run {list}")
    } else if raw.contains("jest") {
        format!("npx jest {list}")
    } else {
        "npm test".into()
    }
}

fn has_code_changes(model: &CodeModel, changed: &BTreeSet<String>) -> bool {
    changed.iter().any(|p| model.files_by_path.contains_key(p))
}

fn exec_test_cmd(root: &Path, cmd: &str) -> std::result::Result<(), String> {
    let out = crate::patch::run_shell_cmd(root, cmd)
        .map_err(|e| format!("failed to launch `{cmd}`: {e}"))?;
    if out.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&out.stderr);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let msg = if stderr.trim().is_empty() {
        stdout
    } else {
        stderr
    };
    Err(msg
        .lines()
        .rev()
        .take(5)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect::<Vec<_>>()
        .join(" | "))
}
