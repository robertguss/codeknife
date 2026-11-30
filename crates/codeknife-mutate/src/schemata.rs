//! Compile-once mutant schemata execution using `CK_MUT` runtime selection.

use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};

use anyhow::Result;
use codeknife_core::model::{CodeModel, Language, SourceFile};
use codeknife_lang::MutationSite;
use rayon::prelude::*;

use crate::cache::MutantOutcome;
use crate::runner::{CommandStatus, ExecEnv, run_test_with_env};
use crate::worker::{ParallelMutateSpec, WorkerWorkspace};

static NEXT_SCHEMA_WID: AtomicUsize = AtomicUsize::new(1_000_000);

type MutantTuple = (String, MutationSite, String);
type MutantResult = (String, MutationSite, String, MutantOutcome);

pub(crate) struct SchemaExecution {
    pub results: Vec<MutantResult>,
    pub fallback: Vec<MutantTuple>,
    pub compiled: usize,
}

struct SchemaMutant {
    key: String,
    site: MutationSite,
    sha: String,
    id: String,
}

struct WaveCtx<'a> {
    model: &'a CodeModel,
    spec: &'a ParallelMutateSpec<'a>,
    site_cmds: &'a HashMap<String, String>,
}

struct SchemaRunCtx<'a> {
    spec: &'a ParallelMutateSpec<'a>,
    root: &'a Path,
    target: &'a Path,
    site_cmds: &'a HashMap<String, String>,
}

/// Executes non-overlapping schema waves, returning fallback mutants when schema compilation fails.
pub(crate) fn run_schemata(
    model: &CodeModel,
    spec: &ParallelMutateSpec<'_>,
    sites: Vec<MutantTuple>,
    site_cmds: &HashMap<String, String>,
) -> Result<SchemaExecution> {
    let (candidates, mut fallback) = split_candidates(model, sites);
    let waves = partition_waves(candidates);
    let mut execution = SchemaExecution {
        results: Vec::new(),
        fallback: Vec::new(),
        compiled: 0,
    };
    execution.fallback.append(&mut fallback);
    for (wave_idx, wave) in waves {
        if wave.len() < 2 {
            execution
                .fallback
                .extend(wave.into_iter().map(schema_to_tuple));
            continue;
        }
        let (mut results, mut failed, compiled) = execute_wave(
            &WaveCtx {
                model,
                spec,
                site_cmds,
            },
            wave,
            wave_idx,
        );
        execution.results.append(&mut results);
        execution.fallback.append(&mut failed);
        execution.compiled += compiled;
    }
    Ok(execution)
}

fn split_candidates(
    model: &CodeModel,
    sites: Vec<MutantTuple>,
) -> (Vec<SchemaMutant>, Vec<MutantTuple>) {
    let mut candidates = Vec::new();
    let mut fallback = Vec::new();
    for (idx, (key, site, sha)) in sites.into_iter().enumerate() {
        if schematizable(model, &site) {
            candidates.push(SchemaMutant {
                key,
                site,
                sha,
                id: format!("M{idx}"),
            });
        } else {
            fallback.push((key, site, sha));
        }
    }
    (candidates, fallback)
}

fn schematizable(model: &CodeModel, site: &MutationSite) -> bool {
    let Some((es, ee)) = site.expr_span else {
        return false;
    };
    let Some(file_id) = model.files_by_path.get(&site.file) else {
        return false;
    };
    let file = model.file(*file_id);
    if file.language == Language::Go || ee > file.source.len() || es > site.start_byte {
        return false;
    }
    site.end_byte <= ee && balanced_expression(&file.source[es..ee])
}

fn balanced_expression(expr: &str) -> bool {
    let mut stack = Vec::new();
    for ch in expr.chars() {
        match ch {
            '(' | '[' | '{' => stack.push(ch),
            ')' | ']' | '}' => {
                let expected = match ch {
                    ')' => '(',
                    ']' => '[',
                    _ => '{',
                };
                if stack.pop() != Some(expected) {
                    return false;
                }
            }
            _ => {}
        }
    }
    stack.is_empty()
}

fn partition_waves(candidates: Vec<SchemaMutant>) -> BTreeMap<usize, Vec<SchemaMutant>> {
    let mut ordered = candidates;
    ordered.sort_by_key(|m| (m.site.file.clone(), m.site.expr_span.unwrap_or_default().0));
    let mut file_spans: HashMap<String, Vec<Vec<(usize, usize)>>> = HashMap::new();
    let mut waves: BTreeMap<usize, Vec<SchemaMutant>> = BTreeMap::new();
    for mutant in ordered {
        let span = mutant.site.expr_span.unwrap_or_default();
        let spans = file_spans.entry(mutant.site.file.clone()).or_default();
        let wave_idx = spans
            .iter()
            .position(|wave| wave.iter().all(|s| !overlaps(span, *s)))
            .unwrap_or(spans.len());
        if wave_idx == spans.len() {
            spans.push(Vec::new());
        }
        spans[wave_idx].push(span);
        waves.entry(wave_idx).or_default().push(mutant);
    }
    waves
}

fn overlaps(a: (usize, usize), b: (usize, usize)) -> bool {
    a.0 < b.1 && b.0 < a.1
}

fn execute_wave(
    ctx: &WaveCtx<'_>,
    wave: Vec<SchemaMutant>,
    wave_idx: usize,
) -> (Vec<MutantResult>, Vec<MutantTuple>, usize) {
    let wid = NEXT_SCHEMA_WID.fetch_add(1, Ordering::Relaxed) + wave_idx;
    let Ok(ws) = WorkerWorkspace::create(ctx.spec.root, wid, ctx.spec.no_cache) else {
        return fallback_wave(wave);
    };
    if write_schema_files(ctx.model, &ws.dir, &wave).is_err() {
        return fallback_wave(wave);
    }
    let target = ws.dir.join("target");
    if !schema_baseline_passes(ctx, &ws.dir, &target) {
        return fallback_wave(wave);
    }
    let compiled = wave.len();
    let run_ctx = SchemaRunCtx {
        spec: ctx.spec,
        root: &ws.dir,
        target: &target,
        site_cmds: ctx.site_cmds,
    };
    let results = run_wave_mutants(ctx.spec, &run_ctx, wave);
    (results, Vec::new(), compiled)
}

fn fallback_wave(wave: Vec<SchemaMutant>) -> (Vec<MutantResult>, Vec<MutantTuple>, usize) {
    (
        Vec::new(),
        wave.into_iter().map(schema_to_tuple).collect(),
        0,
    )
}

fn schema_baseline_passes(ctx: &WaveCtx<'_>, root: &Path, target: &Path) -> bool {
    let baseline = run_test_with_env(
        root,
        ctx.spec.test_cmd,
        ctx.spec.timeout,
        ExecEnv {
            cargo_target: Some(target),
            extra_env: Some(("CK_MUT", "0")),
        },
    );
    matches!(baseline, Ok((CommandStatus::Passed, _)))
}

fn run_wave_mutants(
    spec: &ParallelMutateSpec<'_>,
    ctx: &SchemaRunCtx<'_>,
    wave: Vec<SchemaMutant>,
) -> Vec<MutantResult> {
    let cargo_wave = wave.iter().any(|mutant| {
        ctx.site_cmds
            .get(&mutant.key)
            .map_or(spec.test_cmd, String::as_str)
            .starts_with("cargo ")
    });
    let jobs = spec.max_jobs.max(1).min(wave.len().max(1));
    if cargo_wave || jobs <= 1 {
        return wave
            .into_iter()
            .map(|mutant| schema_mutant_result(ctx, mutant))
            .collect();
    }
    let Ok(pool) = rayon::ThreadPoolBuilder::new().num_threads(jobs).build() else {
        return wave
            .into_iter()
            .map(|mutant| schema_mutant_result(ctx, mutant))
            .collect();
    };
    pool.install(|| {
        wave.into_par_iter()
            .map(|mutant| schema_mutant_result(ctx, mutant))
            .collect()
    })
}

fn schema_mutant_result(ctx: &SchemaRunCtx<'_>, mutant: SchemaMutant) -> MutantResult {
    let outcome = execute_schema_mutant(ctx, &mutant);
    (mutant.key, mutant.site, mutant.sha, outcome)
}

fn write_schema_files(model: &CodeModel, root: &Path, wave: &[SchemaMutant]) -> Result<()> {
    let mut by_file: BTreeMap<String, Vec<&SchemaMutant>> = BTreeMap::new();
    for mutant in wave {
        by_file
            .entry(mutant.site.file.clone())
            .or_default()
            .push(mutant);
    }
    for (path, mutants) in by_file {
        let Some(file_id) = model.files_by_path.get(&path) else {
            continue;
        };
        let file = model.file(*file_id);
        let edits = schema_edits(file, &mutants);
        let mut source = file.source.clone();
        for (es, ee, text) in edits.into_iter().rev() {
            source.replace_range(es..ee, &text);
        }
        std::fs::write(root.join(&path), source)?;
    }
    Ok(())
}

fn schema_edits(file: &SourceFile, mutants: &[&SchemaMutant]) -> Vec<(usize, usize, String)> {
    let mut edits: Vec<(usize, usize, String)> = mutants
        .iter()
        .filter_map(|m| schema_edit(file, m))
        .collect();
    edits.sort_by_key(|(es, _, _)| *es);
    edits
}

fn schema_edit(file: &SourceFile, mutant: &SchemaMutant) -> Option<(usize, usize, String)> {
    let (es, ee) = mutant.site.expr_span?;
    let orig = file.source.get(es..ee)?;
    let rel_start = mutant.site.start_byte.checked_sub(es)?;
    let rel_end = mutant.site.end_byte.checked_sub(es)?;
    let mut mutated = orig.to_string();
    mutated.replace_range(rel_start..rel_end, &mutant.site.replacement);
    let wrapped = match file.language {
        Language::Rust => format!(
            "(if ::std::env::var(\"CK_MUT\").as_deref() == Ok(\"{}\") {{ {mutated} }} else {{ {orig} }})",
            mutant.id
        ),
        Language::TypeScript | Language::JavaScript => format!(
            "((typeof process !== \"undefined\" && process.env && process.env.CK_MUT === \"{}\") ? ({mutated}) : ({orig}))",
            mutant.id
        ),
        Language::Python => format!(
            "(({mutated}) if __import__(\"os\").environ.get(\"CK_MUT\") == \"{}\" else ({orig}))",
            mutant.id
        ),
        Language::Go => return None,
    };
    Some((es, ee, wrapped))
}

fn execute_schema_mutant(ctx: &SchemaRunCtx<'_>, mutant: &SchemaMutant) -> MutantOutcome {
    let cmd = ctx
        .site_cmds
        .get(&mutant.key)
        .map_or(ctx.spec.test_cmd, String::as_str);
    let env = ExecEnv {
        cargo_target: Some(ctx.target),
        extra_env: Some(("CK_MUT", mutant.id.as_str())),
    };
    match run_test_with_env(ctx.root, cmd, ctx.spec.timeout, env) {
        Ok((CommandStatus::Passed, _)) => MutantOutcome::Survived,
        Ok((CommandStatus::Failed, _)) => MutantOutcome::Killed,
        Ok((CommandStatus::TimedOut, _)) => MutantOutcome::Timeout,
        Ok((CommandStatus::CompileError, _)) => MutantOutcome::Unviable,
        Err(_) => MutantOutcome::Survived,
    }
}

fn schema_to_tuple(mutant: SchemaMutant) -> MutantTuple {
    (mutant.key, mutant.site, mutant.sha)
}
