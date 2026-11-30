//! Blade 4: Whole-repo reachability, dead symbols/files, test-only prod code, 1-caller wrappers, and single-impl traits.

mod edits;
mod reach;
mod tokens;

use std::collections::{BTreeSet, HashMap, HashSet};

use anyhow::Result;
use codeknife_core::finding::{Blade, Finding, Severity, Span, TextEdit};
use codeknife_core::graph::Graph;
use codeknife_core::model::{CodeModel, Item, ItemId, ItemKind, Language, RefKind, Visibility};
use codeknife_lang::parse_source;

use self::edits::expand_item_deletion_span;
use self::reach::{bfs_reachable, check_orphan_files};
use self::tokens::is_referenced_as_value_token;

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

/// Plans byte-span deletions for strictly private unreachable functions across `model`.
#[must_use]
pub fn plan_dead_edits(
    model: &CodeModel,
    graph: &Graph,
    changed_files: Option<&BTreeSet<String>>,
) -> Vec<TextEdit> {
    let _ = graph;
    let non_test_reach = bfs_reachable(model, false);
    let test_reach = bfs_reachable(model, true);
    let mut analyzer = DeadAnalyzer {
        model,
        changed_files,
        non_test_reach: &non_test_reach,
        test_reach: &test_reach,
        findings: Vec::new(),
        fix_edits: HashMap::new(),
    };
    analyzer.check_unreachable_symbols();
    let mut out: Vec<TextEdit> = analyzer.fix_edits.into_values().flatten().collect();
    out.sort_by(|a, b| {
        a.file
            .cmp(&b.file)
            .then_with(|| a.start_byte.cmp(&b.start_byte))
    });
    out
}

/// Analyzes dead code, test-only production helpers, 1-caller wrappers, and single-impl traits.
pub fn analyze(
    model: &CodeModel,
    _graph: &Graph,
    changed_files: Option<&BTreeSet<String>>,
    opts: DeadOptions,
) -> Result<DeadResult> {
    let non_test_reach = bfs_reachable(model, false);
    let test_reach = bfs_reachable(model, true);
    let mut analyzer = DeadAnalyzer {
        model,
        changed_files,
        non_test_reach: &non_test_reach,
        test_reach: &test_reach,
        findings: Vec::new(),
        fix_edits: HashMap::new(),
    };
    analyzer.check_unreachable_symbols();
    check_orphan_files(
        model,
        &non_test_reach,
        changed_files,
        &mut analyzer.findings,
    );
    analyzer.check_one_caller_wrappers();
    analyzer.check_single_impl_traits();
    Ok(analyzer.finish(opts))
}

struct DeadAnalyzer<'a> {
    model: &'a CodeModel,
    changed_files: Option<&'a BTreeSet<String>>,
    non_test_reach: &'a HashSet<ItemId>,
    test_reach: &'a HashSet<ItemId>,
    findings: Vec<Finding>,
    fix_edits: HashMap<String, Vec<TextEdit>>,
}

impl DeadAnalyzer<'_> {
    fn check_unreachable_symbols(&mut self) {
        for item in &self.model.items {
            if !self.is_checkable_symbol(item) || self.non_test_reach.contains(&item.id) {
                continue;
            }
            if item.visibility != Visibility::Public
                && !item.trait_impl
                && !is_referenced_as_value_token(self.model, item)
            {
                self.record_unreachable_item(item);
            }
        }
    }

    fn is_checkable_symbol(&self, item: &Item) -> bool {
        if item.is_test
            || !matches!(
                item.kind,
                ItemKind::Function | ItemKind::Method | ItemKind::Const
            )
        {
            return false;
        }
        let file = self.model.file(item.file);
        !file.is_test_file && self.changed_files.is_none_or(|f| f.contains(&file.path))
    }

    fn record_unreachable_item(&mut self, item: &Item) {
        let file = self.model.file(item.file);
        let span = Span::lines(&file.path, item.start_line, item.end_line)
            .with_symbol(item.qual_name.clone());
        if self.test_reach.contains(&item.id) {
            self.findings.push(
                Finding::new("CK_DEAD_TEST_ONLY_PROD", Blade::Dead, Severity::Warning, span)
                    .with_advice(
                        format!("production symbol `{}` is only called by tests", item.name),
                        "Move this helper into test code or delete it if the production feature was removed.",
                    )
                    .with_impact(50.0),
            );
            return;
        }
        let is_private_fn =
            item.visibility == Visibility::Private && item.kind == ItemKind::Function;
        if is_private_fn {
            let (start_byte, end_byte) = expand_item_deletion_span(file, item);
            self.fix_edits
                .entry(file.path.clone())
                .or_default()
                .push(TextEdit {
                    file: file.path.clone(),
                    start_byte,
                    end_byte,
                    replacement: String::new(),
                });
        }
        let hint = if is_private_fn {
            "Delete this unused function (or run `codeknife dead --fix --write`)."
        } else {
            "Delete this unused symbol or wire it into an active execution path."
        };
        self.findings.push(
            Finding::new("CK_DEAD_SYMBOL", Blade::Dead, Severity::Warning, span)
                .with_advice(format!("unreachable internal symbol `{}`", item.name), hint)
                .with_impact(55.0),
        );
    }

    fn check_one_caller_wrappers(&mut self) {
        for &wid in self.model.wrappers.keys() {
            let item = self.model.item(wid);
            let file = self.model.file(item.file);
            if item.is_test
                || item.trait_impl
                || item.visibility == Visibility::Public
                || self.changed_files.is_some_and(|f| !f.contains(&file.path))
            {
                continue;
            }
            let callers = self
                .model
                .references
                .iter()
                .filter(|r| !r.in_test && r.target_item == Some(wid))
                .count();
            if callers == 1 {
                let span = Span::lines(&file.path, item.start_line, item.end_line)
                    .with_symbol(item.qual_name.clone());
                self.findings.push(
                    Finding::new("CK_DEAD_ONE_CALLER_WRAPPER", Blade::Dead, Severity::Info, span)
                        .with_advice(
                            format!("one-caller pass-through wrapper `{}` adds indirection with zero depth", item.name),
                            "Inline this single-caller wrapper directly at its call site to minimize reader load.",
                        )
                        .with_impact(35.0),
                );
            }
        }
    }

    fn check_single_impl_traits(&mut self) {
        let mut impls_per_trait: HashMap<String, usize> = HashMap::new();
        for r in &self.model.references {
            if r.kind == RefKind::ImplTrait {
                *impls_per_trait.entry(r.target_name.clone()).or_insert(0) += 1;
            }
        }
        for item in &self.model.items {
            let file = self.model.file(item.file);
            if !matches!(item.kind, ItemKind::Trait | ItemKind::Interface)
                || item.is_test
                || item.visibility == Visibility::Public
                || self.changed_files.is_some_and(|f| !f.contains(&file.path))
            {
                continue;
            }
            let count = impls_per_trait.get(&item.name).copied().unwrap_or(0);
            if single_impl_trait_suspect(file.language, count) {
                let span = Span::lines(&file.path, item.start_line, item.end_line)
                    .with_symbol(item.qual_name.clone());
                self.findings.push(
                    Finding::new("CK_DEAD_SINGLE_IMPL_TRAIT", Blade::Dead, Severity::Info, span)
                        .with_advice(
                            format!("internal trait/interface `{}` has {count} implementation(s)", item.name),
                            "Collapse single-implementation abstractions into concrete types until a second implementation exists.",
                        )
                        .with_impact(30.0),
                );
            }
        }
    }

    fn finish(self, opts: DeadOptions) -> DeadResult {
        let mut res = DeadResult {
            findings: self.findings,
            files_modified: 0,
            notes: Vec::new(),
        };
        if !opts.fix {
            return res;
        }
        let total_fixable: usize = self.fix_edits.values().map(Vec::len).sum();
        if opts.write {
            res.files_modified = apply_fix_edits(self.model, self.fix_edits);
            res.notes.push(format!(
                "removed unreachable private symbols across {} file(s)",
                res.files_modified
            ));
        } else if total_fixable > 0 {
            res.notes.push(format!(
                "dry-run: {total_fixable} strictly private dead symbol(s) can be removed with `--fix --write`"
            ));
        }
        res
    }
}

fn single_impl_trait_suspect(lang: Language, count: usize) -> bool {
    match lang {
        Language::Go => false,
        Language::TypeScript | Language::JavaScript => count == 1,
        Language::Rust | Language::Python => count <= 1,
    }
}

fn apply_fix_edits(model: &CodeModel, fix_edits: HashMap<String, Vec<TextEdit>>) -> usize {
    let mut modified = 0usize;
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
            modified += 1;
        }
    }
    modified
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

    #[test]
    fn recognizes_const_and_function_value_references_without_false_dead_symbol() {
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("pkg")).unwrap();
        std::fs::write(root.join("go.mod"), "module example.com/demo\ngo 1.22\n").unwrap();
        std::fs::write(
            root.join("pkg/router.go"),
            "package pkg\nfunc securityHeaders(next int) int { return next }\nfunc Use(h func(int) int) {}\nfunc Mount() { Use(securityHeaders) }\n",
        )
        .unwrap();
        std::fs::create_dir_all(root.join("rs/src")).unwrap();
        std::fs::write(
            root.join("rs/Cargo.toml"),
            "[package]\nname=\"constdemo\"\nversion=\"0.1.0\"\n",
        )
        .unwrap();
        std::fs::write(
            root.join("rs/src/main.rs"),
            "const MAX_LIMIT: usize = 5;\nfn main() { let _x = [0usize; MAX_LIMIT]; }\n",
        )
        .unwrap();

        let cfg = Config::default();
        let model = build_code_model(root, &cfg).unwrap();
        let graph = Graph::build(&model);
        let res = analyze(&model, &graph, None, DeadOptions::default()).unwrap();

        assert!(
            !res.findings.iter().any(|f| f.rule == "CK_DEAD_SYMBOL"
                && (f.message.contains("securityHeaders") || f.message.contains("MAX_LIMIT"))),
            "function value & const refs must not be flagged dead: {:?}",
            res.findings
        );
    }

    #[test]
    fn resolves_submodule_qualified_calls_and_super_consts() {
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("src/complete")).unwrap();
        std::fs::write(
            root.join("Cargo.toml"),
            "[package]\nname=\"submod\"\nversion=\"0.1.0\"\n",
        )
        .unwrap();
        std::fs::write(
            root.join("src/main.rs"),
            "mod complete;\nfn main() { let _ = complete::bash::generate(); }\n",
        )
        .unwrap();
        std::fs::write(
            root.join("src/complete/mod.rs"),
            "static ENCODINGS: &str = \"utf8\";\npub(crate) mod bash;\n",
        )
        .unwrap();
        std::fs::write(
            root.join("src/complete/bash.rs"),
            "pub(crate) fn generate() -> &'static str { super::ENCODINGS }\n",
        )
        .unwrap();

        let cfg = Config::default();
        let model = build_code_model(root, &cfg).unwrap();
        let graph = Graph::build(&model);
        let res = analyze(&model, &graph, None, DeadOptions::default()).unwrap();
        assert!(
            !res.findings.iter().any(|f| f.rule == "CK_DEAD_SYMBOL"),
            "qualified submodule call & super const must not be flagged dead: {:?}",
            res.findings
        );
    }

    #[test]
    fn fix_write_removes_attached_docs_attributes_decorators_and_spares_ffi_entrypoints() {
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("rs/src")).unwrap();
        std::fs::write(
            root.join("rs/Cargo.toml"),
            "[package]\nname=\"deadfix\"\nversion=\"0.1.0\"\n",
        )
        .unwrap();
        std::fs::write(
            root.join("rs/src/lib.rs"),
            r#"pub fn active() -> i32 { 1 }

/// Unused helper docs
#[inline]
#[must_use]
fn dead_with_attrs() -> i32 {
    42
}

#[no_mangle]
extern "C" fn exported_cb() -> i32 {
    7
}
"#,
        )
        .unwrap();

        std::fs::create_dir_all(root.join("py")).unwrap();
        std::fs::write(
            root.join("py/util.py"),
            "from functools import lru_cache\n\ndef live():\n    return 1\n\n@lru_cache\ndef _dead_top():\n    return 3\n",
        )
        .unwrap();

        let cfg = Config::default();
        let model = build_code_model(root, &cfg).unwrap();
        let graph = Graph::build(&model);
        let res = analyze(
            &model,
            &graph,
            None,
            DeadOptions {
                fix: true,
                write: true,
            },
        )
        .unwrap();

        assert!(
            !res.findings
                .iter()
                .any(|f| f.message.contains("exported_cb")),
            "#[no_mangle] FFI callback must not be flagged dead: {:?}",
            res.findings
        );

        let rs_after = std::fs::read_to_string(root.join("rs/src/lib.rs")).unwrap();
        assert!(!rs_after.contains("dead_with_attrs"));
        assert!(!rs_after.contains("Unused helper docs"));
        assert!(!rs_after.contains("#[inline]"));
        assert!(!rs_after.contains("#[must_use]"));
        assert!(rs_after.contains("exported_cb"));

        let py_after = std::fs::read_to_string(root.join("py/util.py")).unwrap();
        assert!(!py_after.contains("_dead_top"));
        assert!(!py_after.contains("@lru_cache"));
        assert!(py_after.contains("def live()"));
    }
    #[test]
    fn single_impl_trait_respects_language_semantics() {
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(root.join("go.mod"), "module example.com/traits\ngo 1.22\n").unwrap();
        std::fs::write(
            root.join("src/foo.go"),
            "package src\ntype foo interface { Run() int }\n",
        )
        .unwrap();
        std::fs::write(
            root.join("src/types.ts"),
            "interface Props { a: string }\ninterface Svc { run(): void }\nclass Impl implements Svc { run(): void {} }\n",
        )
        .unwrap();
        std::fs::write(
            root.join("Cargo.toml"),
            "[package]\nname=\"traitsem\"\nversion=\"0.1.0\"\n",
        )
        .unwrap();
        std::fs::write(
            root.join("src/lib.rs"),
            "trait Foo { fn run(&self) -> i32; }\n",
        )
        .unwrap();

        let cfg = Config::default();
        let model = build_code_model(root, &cfg).unwrap();
        let graph = Graph::build(&model);
        let res = analyze(&model, &graph, None, DeadOptions::default()).unwrap();
        assert!(
            !res.findings.iter().any(|f| f.message.contains("`foo`")),
            "{:?}",
            res.findings
        );
        assert!(
            !res.findings.iter().any(|f| f.message.contains("`Props`")),
            "{:?}",
            res.findings
        );
        assert!(
            res.findings.iter().any(|f| f.message.contains("`Svc`")),
            "{:?}",
            res.findings
        );
        assert!(
            res.findings.iter().any(|f| f.message.contains("`Foo`")),
            "{:?}",
            res.findings
        );
    }
}
