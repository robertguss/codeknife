//! Blade 8: Surgical diff-scoped, coverage-gated, CoW-parallel mutation testing.

pub mod cache;
mod runner;
mod schemata;
mod test_scope;
pub mod worker;

use std::collections::{BTreeSet, HashMap};
use std::path::PathBuf;

use anyhow::Result;
use codeknife_core::config::Config;
use codeknife_core::coverage::CoverageReport;
use codeknife_core::finding::{Blade, Finding, Severity, Span};
use codeknife_core::graph::Graph;
use codeknife_core::model::{CodeModel, ItemKind};
use codeknife_lang::{MutationSite, adapter_for, parse_source};

use crate::cache::{CachedMutant, MutantOutcome, MutateCache};
use crate::worker::{
    ParallelMutateSpec, measure_baseline_timeout, resolve_test_command, run_mutants_parallel,
    worker_base_dir,
};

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

type CampaignExecution = (
    Vec<(String, MutationSite, String, MutantOutcome)>,
    usize,
    usize,
);

struct MutateRunner<'a> {
    model: &'a CodeModel,
    cfg: &'a Config,
    changed_files: Option<&'a BTreeSet<String>>,
    opts: &'a MutateOptions,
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

impl MutateRunner<'_> {
    fn run(&self) -> Result<MutateResult> {
        let cov_report = load_coverage(self.model, self.cfg, self.opts)?;
        let target_fns = self.select_target_functions(cov_report.as_ref());
        let (all_sites, skipped_uncovered) =
            self.collect_covered_sites(&target_fns, cov_report.as_ref());
        let total_sites = all_sites.len();
        if self.opts.scan_only {
            return Ok(scan_only_result(&all_sites, skipped_uncovered));
        }
        self.execute_mutation_campaign(all_sites, total_sites, skipped_uncovered)
    }

    fn select_target_functions(&self, cov: Option<&CoverageReport>) -> HashMap<String, String> {
        let mut scored: Vec<(f64, String, String)> = self
            .model
            .items
            .iter()
            .filter(|i| !i.is_test && matches!(i.kind, ItemKind::Function | ItemKind::Method))
            .filter_map(|i| self.score_target_item(i, cov))
            .collect();
        scored.sort_by(|a, b| b.0.partial_cmp(&a.0).unwrap_or(std::cmp::Ordering::Equal));
        let limit = if self.changed_files.is_some() && self.opts.top_crap.is_none() {
            scored.len()
        } else {
            self.opts.top_crap.unwrap_or(self.cfg.mutate.top_crap)
        };
        scored
            .into_iter()
            .take(limit)
            .map(|(_, sym, sha)| (sym, sha))
            .collect()
    }

    fn score_target_item(
        &self,
        item: &codeknife_core::model::Item,
        cov: Option<&CoverageReport>,
    ) -> Option<(f64, String, String)> {
        let file = self.model.file(item.file);
        if file.is_test_file || self.changed_files.is_some_and(|f| !f.contains(&file.path)) {
            return None;
        }
        let cc = item.metrics.cyclomatic.max(1) as f64;
        let c_frac = cov
            .and_then(|rep| rep.lookup(&file.path))
            .and_then(|fc| fc.function_coverage(item.start_line, item.end_line))
            .unwrap_or(0.0);
        let crap = cc * cc * (1.0 - c_frac).powi(3) + cc;
        Some((crap, item.qual_name.clone(), item.body_sha256.clone()))
    }

    fn collect_covered_sites(
        &self,
        target_fns: &HashMap<String, String>,
        cov: Option<&CoverageReport>,
    ) -> (Vec<(MutationSite, String)>, usize) {
        let mut all_sites = Vec::new();
        let mut skipped_uncovered = 0usize;
        for file in &self.model.files {
            if file.is_test_file || self.changed_files.is_some_and(|f| !f.contains(&file.path)) {
                continue;
            }
            let Some(tree) = parse_source(file.language, &file.path, &file.source) else {
                continue;
            };
            let sites = adapter_for(file.language).mutation_sites(file, &tree, &self.model.items);
            let file_cov = cov.and_then(|c| c.lookup(&file.path));
            for site in sites {
                let Some(sha) = target_fns.get(&site.fn_symbol) else {
                    continue;
                };
                if file_cov.is_some_and(|fc| !fc.is_line_covered(site.line)) {
                    skipped_uncovered += 1;
                    continue;
                }
                all_sites.push((site, sha.clone()));
            }
        }
        (all_sites, skipped_uncovered)
    }

    fn execute_mutation_campaign(
        &self,
        all_sites: Vec<(MutationSite, String)>,
        total_sites: usize,
        skipped_uncovered: usize,
    ) -> Result<MutateResult> {
        let (test_cmd, timeout) = self.resolve_campaign_env()?;
        let mut cache = load_cache(self.model, self.opts.no_cache)?;
        let (to_run, cached_killed) = split_cached_sites(all_sites, &cache, self.opts.mutate_all);
        let exec = self.execute_sites(to_run, (&test_cmd, timeout))?;
        let (results, schemata_compiled, blast_filtered) = exec;
        let base_dir = worker_base_dir(&self.model.root, self.opts.no_cache);
        let _ = std::fs::remove_dir(base_dir);
        let mut res = summarize_results(
            results,
            &mut cache,
            (total_sites, cached_killed, skipped_uncovered),
        );
        if !self.opts.no_cache {
            cache.save(&self.model.root)?;
        }
        res.schemata_compiled = schemata_compiled;
        res.blast_filtered = blast_filtered;
        res.notes = vec![format_score_note(&res)];
        Ok(res)
    }

    fn execute_sites(
        &self,
        to_run: Vec<(String, MutationSite, String)>,
        (test_cmd, timeout): (&str, std::time::Duration),
    ) -> Result<CampaignExecution> {
        let graph = Graph::build(self.model);
        let site_cmds = test_scope::plan_mutant_commands(self.model, &graph, test_cmd, &to_run);
        let blast_filtered = to_run
            .iter()
            .filter(|(key, _, _)| site_cmds.get(key).is_some_and(|cmd| cmd != test_cmd))
            .count();
        let spec = ParallelMutateSpec {
            root: &self.model.root,
            test_cmd,
            timeout,
            max_jobs: self.opts.jobs.unwrap_or(self.cfg.mutate.max_jobs),
            no_cache: self.opts.no_cache,
            site_cmds: &site_cmds,
        };
        let (schema_results, remaining, schemata_compiled) = if self.opts.disable_schemata {
            (Vec::new(), to_run, 0)
        } else {
            let executed = schemata::run_schemata(self.model, &spec, to_run, &site_cmds)?;
            (executed.results, executed.fallback, executed.compiled)
        };
        let mut results = run_mutants_parallel(&spec, remaining)?;
        results.extend(schema_results);
        Ok((results, schemata_compiled, blast_filtered))
    }

    fn resolve_campaign_env(&self) -> Result<(String, std::time::Duration)> {
        let explicit = self.opts.test_command.as_deref().or(self
            .cfg
            .mutate
            .test_command
            .as_deref());
        let test_cmd = resolve_test_command(self.model, explicit)?;
        let timeout = measure_baseline_timeout(
            &self.model.root,
            &test_cmd,
            u64::from(self.cfg.mutate.timeout_multiplier),
            self.cfg.mutate.min_timeout_secs,
        )?;
        Ok((test_cmd, timeout))
    }
}

fn load_coverage(
    model: &CodeModel,
    cfg: &Config,
    opts: &MutateOptions,
) -> Result<Option<CoverageReport>> {
    match &opts.coverage_path {
        Some(p) => Ok(Some(CoverageReport::load_file(p, &model.root)?)),
        None => CoverageReport::discover(&model.root, &cfg.coverage.paths),
    }
}

fn scan_only_result(
    all_sites: &[(MutationSite, String)],
    skipped_uncovered: usize,
) -> MutateResult {
    let findings = all_sites
        .iter()
        .map(|(site, _)| {
            Finding::new(
                "CK_MUTATE_SITE",
                Blade::Mutate,
                Severity::Info,
                Span::lines(&site.file, site.line, site.line).with_symbol(&site.fn_symbol),
            )
            .with_advice(
                format!("candidate mutant: {}", site.description),
                "Run `codeknife mutate` without `--scan` to test whether tests kill this mutant.",
            )
            .with_impact(10.0)
        })
        .collect();
    MutateResult {
        findings,
        total_sites: all_sites.len(),
        skipped_uncovered,
        notes: vec![format!(
            "scan: {} covered candidate mutation sites ({skipped_uncovered} uncovered skipped)",
            all_sites.len()
        )],
        ..Default::default()
    }
}

fn load_cache(model: &CodeModel, no_cache: bool) -> Result<MutateCache> {
    if no_cache {
        Ok(MutateCache::default())
    } else {
        MutateCache::load(&model.root)
    }
}

fn split_cached_sites(
    all_sites: Vec<(MutationSite, String)>,
    cache: &MutateCache,
    mutate_all: bool,
) -> (Vec<(String, MutationSite, String)>, usize) {
    let mut to_run = Vec::new();
    let mut cached_killed = 0usize;
    for (site, sha) in all_sites {
        let key = MutateCache::site_key(&site);
        if !mutate_all && cache.was_killed_for_unchanged_fn(&key, &sha) {
            cached_killed += 1;
        } else {
            to_run.push((key, site, sha));
        }
    }
    (to_run, cached_killed)
}

fn summarize_results(
    results: Vec<(String, MutationSite, String, MutantOutcome)>,
    cache: &mut MutateCache,
    (total_sites, cached_killed, skipped_uncovered): (usize, usize, usize),
) -> MutateResult {
    let mut findings = Vec::new();
    let (mut killed, mut survived, mut unviable) = (0usize, 0usize, 0usize);
    let executed = results.len();
    for (key, site, sha, outcome) in results {
        cache.record(
            key,
            CachedMutant {
                fn_symbol: site.fn_symbol.clone(),
                body_sha256: sha,
                outcome,
            },
        );
        match outcome {
            MutantOutcome::Killed | MutantOutcome::Timeout => killed += 1,
            MutantOutcome::Unviable => unviable += 1,
            MutantOutcome::Survived => {
                survived += 1;
                findings.push(survivor_finding(&site));
            }
        }
    }
    MutateResult {
        findings,
        total_sites,
        executed,
        killed,
        survived,
        unviable,
        cached_killed,
        skipped_uncovered,
        schemata_compiled: 0,
        blast_filtered: 0,
        notes: Vec::new(),
    }
}

fn survivor_finding(site: &MutationSite) -> Finding {
    Finding::new(
        "CK_MUTATE_SURVIVOR",
        Blade::Mutate,
        Severity::Error,
        Span::lines(&site.file, site.line, site.line).with_symbol(&site.fn_symbol),
    )
    .with_advice(
        format!(
            "mutant survived in `{}`: {}",
            site.fn_symbol, site.description
        ),
        format!(
            "Add a test verifying behavior around `{}` -> `{}` so this mutant fails tests.",
            site.original, site.replacement
        ),
    )
    .with_impact(85.0)
}

fn format_score_note(res: &MutateResult) -> String {
    let total_killed = res.killed + res.cached_killed;
    let denom = total_killed + res.survived;
    let pct = if denom == 0 {
        100.0
    } else {
        (total_killed as f64 / denom as f64) * 100.0
    };
    let base = format!(
        "mutation score: {pct:.1}% ({} killed, {} cached, {} survived, {} unviable, {} uncovered skipped)",
        res.killed, res.cached_killed, res.survived, res.unviable, res.skipped_uncovered
    );
    if res.schemata_compiled == 0 && res.blast_filtered == 0 {
        return base;
    }
    format!(
        "{base}; schemata: {} mutant(s) compiled once; blast-filtered tests: {}/{}",
        res.schemata_compiled, res.blast_filtered, res.executed
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use codeknife_lang::build_code_model;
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
