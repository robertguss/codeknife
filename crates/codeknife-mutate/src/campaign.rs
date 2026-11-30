//! Campaign orchestration: target selection, coverage filtering, schemata, and worker execution.

use std::collections::{BTreeSet, HashMap};

use anyhow::Result;
use codeknife_core::config::Config;
use codeknife_core::coverage::CoverageReport;
use codeknife_core::graph::Graph;
use codeknife_core::model::{CodeModel, ItemKind};
use codeknife_lang::{MutationSite, adapter_for, parse_source};

use crate::cache::{MutantOutcome, MutateCache};
use crate::report::{format_score_note, scan_only_result, summarize_results};
use crate::worker::{
    ParallelMutateSpec, measure_baseline_timeout, resolve_test_command, run_mutants_parallel,
    worker_base_dir,
};
use crate::{MutateOptions, MutateResult};

type CampaignExecution = (
    Vec<(String, MutationSite, String, MutantOutcome)>,
    usize,
    usize,
);

pub(crate) struct MutateRunner<'a> {
    pub model: &'a CodeModel,
    pub cfg: &'a Config,
    pub changed_files: Option<&'a BTreeSet<String>>,
    pub opts: &'a MutateOptions,
}

impl MutateRunner<'_> {
    pub(crate) fn run(&self) -> Result<MutateResult> {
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
        let site_cmds =
            crate::test_scope::plan_mutant_commands(self.model, &graph, test_cmd, &to_run);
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
            let executed = crate::schemata::run_schemata(self.model, &spec, to_run, &site_cmds)?;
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
