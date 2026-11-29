//! Blade 8: Surgical diff-scoped, coverage-gated, CoW-parallel mutation testing.

pub mod cache;
pub mod worker;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use anyhow::{Result, bail};
use codeknife_core::config::Config;
use codeknife_core::coverage::CoverageReport;
use codeknife_core::finding::{Blade, Finding, Severity, Span};
use codeknife_core::model::{CodeModel, ItemKind};
use codeknife_lang::{MutationSite, adapter_for, parse_source};
use rayon::prelude::*;

use crate::cache::{CachedMutant, MutantOutcome, MutateCache};
use crate::worker::{CommandStatus, WorkerWorkspace, run_test_with_timeout};

#[derive(Debug, Clone, Default)]
pub struct MutateOptions {
    pub scan_only: bool,
    pub top_crap: Option<usize>,
    pub test_command: Option<String>,
    pub coverage_path: Option<PathBuf>,
    pub jobs: Option<usize>,
    pub mutate_all: bool,
    pub no_cache: bool,
}

#[derive(Debug, Clone, Default)]
pub struct MutateResult {
    pub findings: Vec<Finding>,
    pub total_sites: usize,
    pub executed: usize,
    pub killed: usize,
    pub survived: usize,
    pub cached_killed: usize,
    pub skipped_uncovered: usize,
    pub notes: Vec<String>,
}

/// Runs `--scan` listing or executes surgical diff/CRAP-scoped mutation testing.
pub fn analyze(
    model: &CodeModel,
    cfg: &Config,
    changed_files: Option<&BTreeSet<String>>,
    opts: &MutateOptions,
) -> Result<MutateResult> {
    let cov_report = match &opts.coverage_path {
        Some(p) => Some(CoverageReport::load_file(p, &model.root)?),
        None => CoverageReport::discover(&model.root, &cfg.coverage.paths)?,
    };

    let target_fns = select_target_functions(model, cfg, changed_files, cov_report.as_ref(), opts);
    let mut all_sites: Vec<(MutationSite, String)> = Vec::new();
    let mut skipped_uncovered = 0usize;

    for file in &model.files {
        if file.is_test_file {
            continue;
        }
        if let Some(filter) = changed_files
            && !filter.contains(&file.path)
        {
            continue;
        }
        let Some(tree) = parse_source(file.language, &file.path, &file.source) else {
            continue;
        };
        let sites = adapter_for(file.language).mutation_sites(file, &tree, &model.items);
        let file_cov = cov_report.as_ref().and_then(|c| c.lookup(&file.path));

        for site in sites {
            if !target_fns.contains_key(&site.fn_symbol) {
                continue;
            }
            if let Some(fc) = file_cov
                && !fc.is_line_covered(site.line)
            {
                skipped_uncovered += 1;
                continue;
            }
            let body_sha = target_fns[&site.fn_symbol].clone();
            all_sites.push((site, body_sha));
        }
    }

    let total_sites = all_sites.len();
    if opts.scan_only {
        let mut findings = Vec::new();
        for (site, _) in &all_sites {
            findings.push(
                Finding::new(
                    "CK_MUTATE_SITE",
                    Blade::Mutate,
                    Severity::Info,
                    Span::lines(&site.file, site.line, site.line).with_symbol(&site.fn_symbol),
                    format!("candidate mutant: {}", site.description),
                    "Run `codeknife mutate` without `--scan` to test whether tests kill this mutant.",
                )
                .with_impact(10.0),
            );
        }
        return Ok(MutateResult {
            findings,
            total_sites,
            skipped_uncovered,
            notes: vec![format!(
                "scan: {total_sites} covered candidate mutation sites ({skipped_uncovered} uncovered skipped)"
            )],
            ..Default::default()
        });
    }

    let test_cmd = resolve_test_command(model, cfg, opts)?;
    let (base_status, base_elapsed) =
        run_test_with_timeout(&model.root, &test_cmd, Duration::from_secs(120))?;
    if base_status != CommandStatus::Passed {
        bail!(
            "baseline tests failed (`{test_cmd}`); fix baseline tests before running `codeknife mutate`"
        );
    }

    let timeout = Duration::from_secs(
        (base_elapsed
            .as_secs()
            .saturating_mul(u64::from(cfg.mutate.timeout_multiplier)))
        .max(cfg.mutate.min_timeout_secs),
    );

    let mut cache = if opts.no_cache {
        MutateCache::default()
    } else {
        MutateCache::load(&model.root)?
    };

    let mut to_run = Vec::new();
    let mut cached_killed = 0usize;
    for (site, sha) in all_sites {
        let key = MutateCache::site_key(
            &site.file,
            &site.fn_symbol,
            site.line,
            &site.original,
            &site.replacement,
        );
        if !opts.mutate_all && cache.was_killed_for_unchanged_fn(&key, &sha) {
            cached_killed += 1;
        } else {
            to_run.push((key, site, sha));
        }
    }

    let jobs = opts
        .jobs
        .unwrap_or(cfg.mutate.max_jobs)
        .max(1)
        .min(to_run.len().max(1));

    let pool = rayon::ThreadPoolBuilder::new().num_threads(jobs).build()?;
    let next_wid = AtomicUsize::new(0);
    let results: Vec<(String, MutationSite, String, MutantOutcome)> = pool.install(|| {
        to_run
            .into_par_iter()
            .map(|(key, site, sha)| {
                let wid = next_wid.fetch_add(1, Ordering::Relaxed);
                let outcome = execute_single_mutant(&model.root, &site, &test_cmd, timeout, wid);
                (key, site, sha, outcome)
            })
            .collect()
    });

    // Clean up empty `.codeknife/workers` parent dir if left over.
    let _ = std::fs::remove_dir(model.root.join(".codeknife").join("workers"));

    let mut findings = Vec::new();
    let mut killed = 0usize;
    let mut survived = 0usize;
    let executed = results.len();

    for (key, site, sha, outcome) in results {
        cache.entries.insert(
            key,
            CachedMutant {
                fn_symbol: site.fn_symbol.clone(),
                body_sha256: sha,
                outcome,
            },
        );
        match outcome {
            MutantOutcome::Killed | MutantOutcome::Timeout => killed += 1,
            MutantOutcome::Survived => {
                survived += 1;
                findings.push(
                    Finding::new(
                        "CK_MUTATE_SURVIVOR",
                        Blade::Mutate,
                        Severity::Error,
                        Span::lines(&site.file, site.line, site.line).with_symbol(&site.fn_symbol),
                        format!("mutant survived in `{}`: {}", site.fn_symbol, site.description),
                        format!(
                            "Add a test verifying behavior around `{}` -> `{}` so this mutant fails tests.",
                            site.original, site.replacement
                        ),
                    )
                    .with_impact(85.0),
                );
            }
        }
    }

    if !opts.no_cache {
        cache.save(&model.root)?;
    }

    let total_killed = killed + cached_killed;
    let score_denom = total_killed + survived;
    let score_pct = if score_denom == 0 {
        100.0
    } else {
        (total_killed as f64 / score_denom as f64) * 100.0
    };

    Ok(MutateResult {
        findings,
        total_sites,
        executed,
        killed,
        survived,
        cached_killed,
        skipped_uncovered,
        notes: vec![format!(
            "mutation score: {score_pct:.1}% ({killed} killed, {cached_killed} cached, {survived} survived, {skipped_uncovered} uncovered skipped)"
        )],
    })
}

fn select_target_functions(
    model: &CodeModel,
    cfg: &Config,
    changed_files: Option<&BTreeSet<String>>,
    cov: Option<&CoverageReport>,
    opts: &MutateOptions,
) -> HashMap<String, String> {
    let mut scored: Vec<(f64, String, String)> = Vec::new();
    for item in &model.items {
        if item.is_test || !matches!(item.kind, ItemKind::Function | ItemKind::Method) {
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
        let cc = item.metrics.cyclomatic.max(1) as f64;
        let c_frac = cov
            .and_then(|rep| rep.lookup(&file.path))
            .and_then(|fc| fc.function_coverage(item.start_line, item.end_line))
            .unwrap_or(0.0);
        let crap = cc * cc * (1.0 - c_frac).powi(3) + cc;
        scored.push((crap, item.qual_name.clone(), item.body_sha256.clone()));
    }

    scored.sort_by(|a, b| b.0.partial_cmp(&a.0).unwrap_or(std::cmp::Ordering::Equal));
    let limit = if changed_files.is_some() && opts.top_crap.is_none() {
        scored.len()
    } else {
        opts.top_crap.unwrap_or(cfg.mutate.top_crap)
    };

    scored
        .into_iter()
        .take(limit)
        .map(|(_, sym, sha)| (sym, sha))
        .collect()
}

fn resolve_test_command(model: &CodeModel, cfg: &Config, opts: &MutateOptions) -> Result<String> {
    if let Some(cmd) = &opts.test_command {
        return Ok(cmd.clone());
    }
    if let Some(cmd) = &cfg.mutate.test_command {
        return Ok(cmd.clone());
    }
    let mut counts: BTreeMap<codeknife_core::model::Language, usize> = BTreeMap::new();
    for f in &model.files {
        *counts.entry(f.language).or_insert(0) += 1;
    }
    if let Some((&dominant, _)) = counts.iter().max_by_key(|(_, c)| *c)
        && let Some(spec) = adapter_for(dominant).test_runner_defaults(&model.root)
    {
        return Ok(spec.command);
    }
    bail!(
        "no test command discovered; pass `--test-command` or configure `[mutate]` in codeknife.toml"
    )
}

fn execute_single_mutant(
    repo_root: &std::path::Path,
    site: &MutationSite,
    test_cmd: &str,
    timeout: Duration,
    worker_id: usize,
) -> MutantOutcome {
    let Ok(ws) = WorkerWorkspace::create(repo_root, worker_id) else {
        return MutantOutcome::Survived;
    };
    let target_file = ws.dir.join(&site.file);
    let Ok(src) = std::fs::read_to_string(&target_file) else {
        return MutantOutcome::Survived;
    };
    if site.end_byte > src.len() || site.start_byte > site.end_byte {
        return MutantOutcome::Survived;
    }
    let mut mutated = src;
    mutated.replace_range(site.start_byte..site.end_byte, &site.replacement);
    if std::fs::write(&target_file, mutated).is_err() {
        return MutantOutcome::Survived;
    }

    match run_test_with_timeout(&ws.dir, test_cmd, timeout) {
        Ok((CommandStatus::Passed, _)) => MutantOutcome::Survived,
        Ok((CommandStatus::Failed, _)) => MutantOutcome::Killed,
        Ok((CommandStatus::TimedOut, _)) => MutantOutcome::Timeout,
        Err(_) => MutantOutcome::Survived,
    }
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

        // Second run with unchanged functions should reuse cached kills.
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
}
