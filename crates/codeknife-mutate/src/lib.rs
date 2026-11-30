//! Blade 8: Surgical diff-scoped, coverage-gated, CoW-parallel mutation testing.

pub mod cache;
mod campaign;
mod report;
mod runner;
mod schemata;
mod test_scope;
pub mod worker;

use std::collections::BTreeSet;
use std::path::PathBuf;

use anyhow::Result;
use codeknife_core::config::Config;
use codeknife_core::finding::Finding;
use codeknife_core::model::CodeModel;

use crate::campaign::MutateRunner;

#[derive(Debug, Clone, Default)]
pub struct MutateOptions {
    pub scan_only: bool,
    pub top_crap: Option<usize>,
    pub test_command: Option<String>,
    pub coverage_path: Option<PathBuf>,
    pub jobs: Option<usize>,
    pub mutate_all: bool,
    pub no_cache: bool,
    pub disable_schemata: bool,
}

#[derive(Debug, Clone, Default)]
pub struct MutateResult {
    pub findings: Vec<Finding>,
    pub total_sites: usize,
    pub executed: usize,
    pub killed: usize,
    pub survived: usize,
    pub unviable: usize,
    pub cached_killed: usize,
    pub skipped_uncovered: usize,
    pub schemata_compiled: usize,
    pub blast_filtered: usize,
    pub notes: Vec<String>,
}

/// Runs `--scan` listing or executes surgical diff/CRAP-scoped mutation testing.
pub fn analyze(
    model: &CodeModel,
    cfg: &Config,
    changed_files: Option<&BTreeSet<String>>,
    opts: &MutateOptions,
) -> Result<MutateResult> {
    let runner = MutateRunner {
        model,
        cfg,
        changed_files,
        opts,
    };
    runner.run()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cache::MutateCache;
    use codeknife_core::graph::Graph;
    use codeknife_lang::{adapter_for, build_code_model, parse_source};
    use tempfile::TempDir;

    #[test]
    fn python_e2e_mutation_detects_survivor_kills_covered_and_caches() {
        let has_py = std::process::Command::new("python3")
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success());
        if !has_py {
            return;
        }

        let dir = TempDir::new().unwrap();
        std::fs::write(
            dir.path().join("math_mod.py"),
            "def is_adult(age: int) -> bool:\n    return age >= 18\n\ndef extra_branch(x: int) -> bool:\n    return x > 10\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("test_math_mod.py"),
            "import unittest\nfrom math_mod import is_adult, extra_branch\nclass T(unittest.TestCase):\n    def test_adult(self):\n        self.assertTrue(is_adult(20))\n        self.assertFalse(is_adult(17))\n        # Note: boundary 18 is NOT tested, so >= vs > survives!\n    def test_extra(self):\n        self.assertTrue(extra_branch(100))\n",
        )
        .unwrap();

        let cfg = Config::default();
        let model = build_code_model(dir.path(), &cfg).unwrap();
        let opts = MutateOptions {
            test_command: Some("python3 -m unittest -q".into()),
            jobs: Some(2),
            ..Default::default()
        };

        let first = analyze(&model, &cfg, None, &opts).unwrap();
        assert!(first.executed >= 2);
        assert!(first.killed >= 1);
        assert!(first.survived >= 1);
        assert!(
            first
                .findings
                .iter()
                .any(|f| f.rule == "CK_MUTATE_SURVIVOR")
        );

        let second = analyze(&model, &cfg, None, &opts).unwrap();
        assert_eq!(second.cached_killed, first.killed);
    }

    #[test]
    fn rust_e2e_mutation_detects_survivor_and_kills_covered() {
        let dir = TempDir::new().unwrap();
        std::fs::create_dir_all(dir.path().join("src")).unwrap();
        std::fs::write(
            dir.path().join("Cargo.toml"),
            "[package]\nname = \"mutdemo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("src/lib.rs"),
            "pub fn is_adult(age: i32) -> bool {\n    age >= 18\n}\n#[cfg(test)]\nmod tests {\n    use super::is_adult;\n    #[test]\n    fn checks_bounds() {\n        assert!(is_adult(25));\n        assert!(!is_adult(10));\n    }\n}\n",
        )
        .unwrap();

        let cfg = Config::default();
        let model = build_code_model(dir.path(), &cfg).unwrap();
        let res = analyze(
            &model,
            &cfg,
            None,
            &MutateOptions {
                test_command: Some("cargo test --offline".into()),
                jobs: Some(1),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(res.executed >= 1);
        assert!(
            res.survived >= 1,
            "age >= 18 -> age > 18 survives when 18 is untested"
        );
    }

    #[test]
    fn no_cache_skips_dot_codeknife_classifies_compile_errors_and_avoids_ts_in_js() {
        let dir = TempDir::new().unwrap();
        std::fs::write(
            dir.path().join("calc.js"),
            "export function add(a, b) {\n  if (a > 0) {\n    return a + b;\n  }\n  return b;\n}\n",
        )
        .unwrap();
        let cfg = Config::default();
        let model = build_code_model(dir.path(), &cfg).unwrap();
        let res = analyze(
            &model,
            &cfg,
            None,
            &MutateOptions {
                test_command: Some("true".into()),
                no_cache: true,
                jobs: Some(1),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(!dir.path().join(".codeknife").exists());
        assert!(res.total_sites >= 1);

        let sf = &model.files[0];
        let tree = parse_source(sf.language, &sf.path, &sf.source).unwrap();
        let sites = adapter_for(sf.language).mutation_sites(sf, &tree, &model.items);
        assert!(
            sites.iter().all(|s| !s.replacement.contains("as any")),
            "JS sites must never emit TypeScript `as any`: {:?}",
            sites
        );
        assert!(crate::runner::is_compile_or_syntax_error(
            "error[E0308]: mismatched types"
        ));
        assert!(!crate::runner::is_compile_or_syntax_error(
            "FAILED. 1 assertion failed"
        ));
    }

    #[test]
    fn blast_filtering_narrows_to_covering_tests_and_falls_back_when_uncovered() {
        let dir = TempDir::new().unwrap();
        std::fs::create_dir_all(dir.path().join("src")).unwrap();
        std::fs::write(
            dir.path().join("Cargo.toml"),
            "[package]\nname=\"blastmut\"\nversion=\"0.1.0\"\nedition=\"2024\"\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("src/lib.rs"),
            "pub fn alpha(x: i32) -> bool { x > 10 }\npub fn beta(x: i32) -> bool { x < 3 }\n#[cfg(test)]\nmod tests {\n    use super::{alpha, beta};\n    #[test]\n    fn test_alpha() { assert!(alpha(11)); }\n    #[test]\n    fn test_beta() { assert!(beta(2)); }\n}\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("src/uncovered.rs"),
            "pub fn uncovered(x: i32) -> bool { x > 0 }\n",
        )
        .unwrap();
        let cfg = Config::default();
        let model = build_code_model(dir.path(), &cfg).unwrap();
        let graph = Graph::build(&model);
        let mut tuples = Vec::new();
        for file in &model.files {
            let Some(tree) = parse_source(file.language, &file.path, &file.source) else {
                continue;
            };
            for site in adapter_for(file.language).mutation_sites(file, &tree, &model.items) {
                let key = MutateCache::site_key(&site);
                tuples.push((key, site, "sha".to_string()));
            }
        }
        let cmds = crate::test_scope::plan_mutant_commands(
            &model,
            &graph,
            "cargo test --offline",
            &tuples,
        );
        let alpha = tuples
            .iter()
            .find(|(_, s, _)| s.fn_symbol.contains("alpha"))
            .unwrap();
        let uncovered = tuples
            .iter()
            .find(|(_, s, _)| s.fn_symbol.contains("uncovered"))
            .unwrap();
        let alpha_cmd = &cmds[&alpha.0];
        assert!(alpha_cmd.contains("test_alpha"), "{alpha_cmd}");
        assert!(!alpha_cmd.contains("test_beta"), "{alpha_cmd}");
        assert_eq!(cmds[&uncovered.0], "cargo test --offline");
    }

    #[test]
    fn rust_schemata_compiles_wave_once_and_uses_blast_filtered_commands() {
        let dir = TempDir::new().unwrap();
        std::fs::create_dir_all(dir.path().join("src")).unwrap();
        std::fs::write(
            dir.path().join("Cargo.toml"),
            "[package]\nname=\"schemademo\"\nversion=\"0.1.0\"\nedition=\"2024\"\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("src/lib.rs"),
            "pub fn is_adult(age: i32) -> bool { age >= 18 }\npub fn big(x: i32) -> bool { x > 10 }\n#[cfg(test)]\nmod tests {\n    use super::{big, is_adult};\n    #[test]\n    fn checks_age() { assert!(is_adult(25)); assert!(!is_adult(10)); }\n    #[test]\n    fn checks_big() { assert!(!big(10)); assert!(big(11)); }\n}\n",
        )
        .unwrap();
        let cfg = Config::default();
        let model = build_code_model(dir.path(), &cfg).unwrap();
        let res = analyze(
            &model,
            &cfg,
            None,
            &MutateOptions {
                test_command: Some("cargo test --offline".into()),
                jobs: Some(1),
                no_cache: true,
                ..Default::default()
            },
        )
        .unwrap();
        assert!(res.schemata_compiled >= 2, "{res:?}");
        assert!(res.blast_filtered >= 1, "{res:?}");
        assert!(res.killed >= 1, "{res:?}");
        assert!(res.survived >= 1, "{res:?}");
        assert!(!dir.path().join(".codeknife").exists());
    }

    #[test]
    fn python_schemata_and_disable_flag_have_equivalent_outcomes() {
        let dir = TempDir::new().unwrap();
        std::fs::write(
            dir.path().join("math_mod.py"),
            "def is_adult(age: int) -> bool:\n    return age >= 18\n\ndef extra_branch(x: int) -> bool:\n    return x > 10\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("test_math_mod.py"),
            "import unittest\nfrom math_mod import is_adult, extra_branch\nclass T(unittest.TestCase):\n    def test_adult(self):\n        self.assertTrue(is_adult(20))\n        self.assertFalse(is_adult(17))\n    def test_extra(self):\n        self.assertFalse(extra_branch(10))\n        self.assertTrue(extra_branch(11))\n",
        )
        .unwrap();
        let cfg = Config::default();
        let model = build_code_model(dir.path(), &cfg).unwrap();
        let base = MutateOptions {
            test_command: Some("python3 -m unittest -q".into()),
            jobs: Some(1),
            no_cache: true,
            mutate_all: true,
            ..Default::default()
        };
        let schemata = analyze(&model, &cfg, None, &base).unwrap();
        let isolated = analyze(
            &model,
            &cfg,
            None,
            &MutateOptions {
                disable_schemata: true,
                ..base.clone()
            },
        )
        .unwrap();
        assert!(schemata.schemata_compiled >= 2, "{schemata:?}");
        assert_eq!(isolated.schemata_compiled, 0);
        assert_eq!(schemata.killed, isolated.killed);
        assert_eq!(schemata.survived, isolated.survived);
    }

    #[test]
    fn const_context_schema_compile_error_falls_back_to_isolated_workers() {
        let dir = TempDir::new().unwrap();
        std::fs::create_dir_all(dir.path().join("src")).unwrap();
        std::fs::write(
            dir.path().join("Cargo.toml"),
            "[package]\nname=\"constmut\"\nversion=\"0.1.0\"\nedition=\"2024\"\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("src/lib.rs"),
            "pub const fn adult(age: i32) -> bool { age >= 18 }\npub const fn big(x: i32) -> bool { x > 10 }\n#[cfg(test)]\nmod tests {\n    use super::{adult, big};\n    #[test]\n    fn checks() { assert!(adult(20)); assert!(big(11)); }\n}\n",
        )
        .unwrap();
        let cfg = Config::default();
        let model = build_code_model(dir.path(), &cfg).unwrap();
        let res = analyze(
            &model,
            &cfg,
            None,
            &MutateOptions {
                test_command: Some("cargo test --offline".into()),
                jobs: Some(1),
                no_cache: true,
                mutate_all: true,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(res.schemata_compiled, 0, "{res:?}");
        assert!(res.executed >= 2, "{res:?}");
    }
}
