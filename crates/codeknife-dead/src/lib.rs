//! Blade 4: Whole-repo reachability, dead symbols/files, test-only prod code, 1-caller wrappers, and single-impl traits.

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};

use anyhow::Result;
use codeknife_core::finding::{Blade, Finding, Severity, Span, TextEdit};
use codeknife_core::graph::Graph;
use codeknife_core::model::{CodeModel, ItemId, ItemKind, RefKind, Visibility};
use codeknife_lang::parse_source;

#[derive(Debug, Clone, Copy, Default)]
pub struct DeadOptions {
    pub fix: bool,
    pub write: bool,
}

#[derive(Debug, Clone, Default)]
pub struct DeadResult {
    pub findings: Vec<Finding>,
    pub files_modified: usize,
    pub notes: Vec<String>,
}

/// Analyzes dead code, test-only production helpers, 1-caller wrappers, and single-impl traits.
pub fn analyze(
    model: &CodeModel,
    graph: &Graph,
    changed_files: Option<&BTreeSet<String>>,
    opts: DeadOptions,
) -> Result<DeadResult> {
    let non_test_reach = bfs_reachable(model, graph, false);
    let test_reach = bfs_reachable(model, graph, true);

    let mut findings = Vec::new();
    let mut fix_edits: HashMap<String, Vec<TextEdit>> = HashMap::new();

    // 1. Dead symbols & Test-only production symbols
    for item in &model.items {
        if item.is_test
            || !matches!(
                item.kind,
                ItemKind::Function | ItemKind::Method | ItemKind::Const
            )
        {
            continue;
        }
        let file = model.file(item.file);
        if file.is_test_file {
            continue;
        }
        if let Some(filter) = changed_files
            && !filter.contains(&file.path)
        {
            continue;
        }

        if !non_test_reach.contains(&item.id) {
            let span = Span::lines(&file.path, item.start_line, item.end_line)
                .with_symbol(item.qual_name.clone());
            if test_reach.contains(&item.id) && item.visibility != Visibility::Public {
                findings.push(
                    Finding::new(
                        "CK_DEAD_TEST_ONLY_PROD",
                        Blade::Dead,
                        Severity::Warning,
                        span,
                        format!("production symbol `{}` is only called by tests", item.name),
                        "Move this helper into test code or delete it if the production feature was removed.",
                    )
                    .with_impact(50.0),
                );
            } else if item.visibility != Visibility::Public && !item.trait_impl {
                let is_private_fn =
                    item.visibility == Visibility::Private && item.kind == ItemKind::Function;
                if is_private_fn {
                    fix_edits
                        .entry(file.path.clone())
                        .or_default()
                        .push(TextEdit {
                            file: file.path.clone(),
                            start_byte: item.start_byte,
                            end_byte: item.end_byte,
                            replacement: String::new(),
                        });
                }
                findings.push(
                    Finding::new(
                        "CK_DEAD_SYMBOL",
                        Blade::Dead,
                        Severity::Warning,
                        span,
                        format!("unreachable internal symbol `{}`", item.name),
                        if is_private_fn {
                            "Delete this unused function (or run `codeknife dead --fix --write`)."
                        } else {
                            "Delete this unused symbol or wire it into an active execution path."
                        },
                    )
                    .with_impact(55.0),
                );
            }
        }
    }

    // 2. Orphan files (non-test, non-entry files with no incoming references or imports from outside)
    check_orphan_files(model, &non_test_reach, changed_files, &mut findings);

    // 3. One-caller pass-through wrappers (`minimize-reader-load`)
    for &wid in model.wrappers.keys() {
        let item = model.item(wid);
        if item.is_test || item.trait_impl || item.visibility == Visibility::Public {
            continue;
        }
        let file = model.file(item.file);
        if let Some(filter) = changed_files
            && !filter.contains(&file.path)
        {
            continue;
        }
        let callers = model
            .references
            .iter()
            .filter(|r| !r.in_test && r.target_item == Some(wid))
            .count();
        if callers == 1 {
            findings.push(
                Finding::new(
                    "CK_DEAD_ONE_CALLER_WRAPPER",
                    Blade::Dead,
                    Severity::Info,
                    Span::lines(&file.path, item.start_line, item.end_line)
                        .with_symbol(item.qual_name.clone()),
                    format!("one-caller pass-through wrapper `{}` adds indirection with zero depth", item.name),
                    "Inline this single-caller wrapper directly at its call site to minimize reader load.",
                )
                .with_impact(35.0),
            );
        }
    }

    // 4. Single-implementation speculative traits/interfaces
    let mut impls_per_trait: HashMap<String, usize> = HashMap::new();
    for r in &model.references {
        if r.kind == RefKind::ImplTrait {
            *impls_per_trait.entry(r.target_name.clone()).or_insert(0) += 1;
        }
    }
    for item in &model.items {
        if !matches!(item.kind, ItemKind::Trait | ItemKind::Interface)
            || item.is_test
            || item.visibility == Visibility::Public
        {
            continue;
        }
        let file = model.file(item.file);
        if let Some(filter) = changed_files
            && !filter.contains(&file.path)
        {
            continue;
        }
        let count = impls_per_trait.get(&item.name).copied().unwrap_or(0);
        if count <= 1 {
            findings.push(
                Finding::new(
                    "CK_DEAD_SINGLE_IMPL_TRAIT",
                    Blade::Dead,
                    Severity::Info,
                    Span::lines(&file.path, item.start_line, item.end_line)
                        .with_symbol(item.qual_name.clone()),
                    format!("internal trait/interface `{}` has {count} implementation(s)", item.name),
                    "Collapse single-implementation abstractions into concrete types until a second implementation exists.",
                )
                .with_impact(30.0),
            );
        }
    }

    let mut res = DeadResult {
        findings,
        files_modified: 0,
        notes: Vec::new(),
    };

    if opts.fix {
        let total_fixable: usize = fix_edits.values().map(Vec::len).sum();
        if opts.write {
            for (rel_path, mut edits) in fix_edits {
                let Some(&fid) = model.files_by_path.get(&rel_path) else {
                    continue;
                };
                let file = model.file(fid);
                edits.sort_by_key(|e| (e.start_byte, e.end_byte));
                let mut updated = file.source.clone();
                for e in edits.iter().rev() {
                    if e.end_byte <= updated.len() && e.start_byte <= e.end_byte {
                        updated.replace_range(e.start_byte..e.end_byte, &e.replacement);
                    }
                }
                if let Some(tree) = parse_source(file.language, &file.path, &updated)
                    && !tree.root_node().has_error()
                    && std::fs::write(model.root.join(&rel_path), updated).is_ok()
                {
                    res.files_modified += 1;
                }
            }
            res.notes.push(format!(
                "removed unreachable private symbols across {} file(s)",
                res.files_modified
            ));
        } else if total_fixable > 0 {
            res.notes.push(format!(
                "dry-run: {total_fixable} strictly private dead symbol(s) can be removed with `--fix --write`"
            ));
        }
    }

    Ok(res)
}

fn bfs_reachable(model: &CodeModel, _graph: &Graph, include_tests: bool) -> HashSet<ItemId> {
    let mut visited = HashSet::new();
    let mut queue = VecDeque::new();

    let mut adj: HashMap<ItemId, Vec<ItemId>> = HashMap::new();
    for r in &model.references {
        if (include_tests || !r.in_test)
            && let (Some(from_id), Some(to_id)) = (r.from_item, r.target_item)
        {
            adj.entry(from_id).or_default().push(to_id);
        }
    }

    for item in &model.items {
        let file = model.file(item.file);
        let mod_node = model.tree.get(item.module);
        let is_root = item.is_entrypoint
            || item.trait_impl
            || (item.visibility == Visibility::Public
                && (file.is_entry_file || mod_node.is_some_and(|n| n.is_library_root)))
            || (include_tests && item.is_test);

        if is_root && visited.insert(item.id) {
            queue.push_back(item.id);
        }
    }

    // Also mark items referenced at file/top-level (`from_item == None`) as reachable.
    for r in &model.references {
        if (include_tests || !r.in_test)
            && r.from_item.is_none()
            && let Some(tid) = r.target_item
            && visited.insert(tid)
        {
            queue.push_back(tid);
        }
    }

    while let Some(cur) = queue.pop_front() {
        if let Some(callees) = adj.get(&cur) {
            for &nxt in callees {
                if visited.insert(nxt) {
                    queue.push_back(nxt);
                }
            }
        }
    }

    visited
}

fn check_orphan_files(
    model: &CodeModel,
    reachable: &HashSet<ItemId>,
    changed_files: Option<&BTreeSet<String>>,
    out: &mut Vec<Finding>,
) {
    let mut imported_modules: HashSet<_> = model.imports.iter().map(|i| i.to_module).collect();
    for r in &model.references {
        if !r.in_test
            && let Some(tm) = r.target_module
            && tm != r.from_module
        {
            imported_modules.insert(tm);
        }
    }

    for file in &model.files {
        if file.is_test_file || file.is_entry_file {
            continue;
        }
        if let Some(filter) = changed_files
            && !filter.contains(&file.path)
        {
            continue;
        }
        let file_items: Vec<_> = model
            .items
            .iter()
            .filter(|i| i.file == file.id && !i.is_test)
            .collect();
        if file_items.is_empty() {
            continue;
        }
        let any_reachable = file_items.iter().any(|i| reachable.contains(&i.id));
        if !imported_modules.contains(&file.module) && !any_reachable {
            out.push(
                Finding::new(
                    "CK_DEAD_FILE",
                    Blade::Dead,
                    Severity::Warning,
                    Span::lines(&file.path, 1, file.total_lines).with_symbol(&file.path),
                    format!(
                        "orphan file `{}` has no inbound imports or reachable symbols",
                        file.path
                    ),
                    "Delete this unreferenced file or wire its module into an entrypoint.",
                )
                .with_impact(60.0),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use codeknife_core::config::Config;
    use codeknife_lang::build_code_model;
    use tempfile::TempDir;

    #[test]
    fn finds_dead_symbol_test_only_prod_and_one_caller_wrapper() {
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(
            root.join("Cargo.toml"),
            "[package]\nname=\"deaddemo\"\nversion=\"0.1.0\"\n",
        )
        .unwrap();
        std::fs::write(
            root.join("src/main.rs"),
            r#"
fn main() {
    let _ = thin_wrap(2);
}
fn thin_wrap(x: i32) -> i32 {
    real_work(x)
}
fn real_work(x: i32) -> i32 {
    x + 1
}
fn unused_dead_fn() -> i32 {
    42
}
fn test_only_helper() -> i32 {
    99
}
#[test]
fn check_helper() {
    assert_eq!(test_only_helper(), 99);
}
"#,
        )
        .unwrap();

        let cfg = Config::default();
        let model = build_code_model(root, &cfg).unwrap();
        let graph = Graph::build(&model);
        let res = analyze(&model, &graph, None, DeadOptions::default()).unwrap();

        assert!(
            res.findings
                .iter()
                .any(|f| f.rule == "CK_DEAD_SYMBOL" && f.message.contains("unused_dead_fn"))
        );
        assert!(
            res.findings
                .iter()
                .any(|f| f.rule == "CK_DEAD_TEST_ONLY_PROD"
                    && f.message.contains("test_only_helper"))
        );
        assert!(
            res.findings
                .iter()
                .any(|f| f.rule == "CK_DEAD_ONE_CALLER_WRAPPER" && f.message.contains("thin_wrap"))
        );
    }
}
