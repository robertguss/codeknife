//! CoW-isolated worker overlays (`cp -cR` on macOS APFS / `cp --reflink=auto` on Linux) and timeout runner.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use codeknife_core::model::{CodeModel, Language};
use codeknife_lang::{MutationSite, adapter_for};
use rayon::prelude::*;

use crate::cache::MutantOutcome;
use crate::runner::{ExecEnv, run_test_with_env};

pub(crate) use crate::runner::CommandStatus;
pub use crate::runner::run_test_with_timeout;

const SKIP_DIRS: &[&str] = &[
    ".git",
    ".codeknife",
    "target",
    "dist",
    "build",
    ".next",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
];

/// Guarded temporary worker workspace deleted automatically on drop.
pub struct WorkerWorkspace {
    pub dir: PathBuf,
}

impl WorkerWorkspace {
    /// Materializes an isolated lightweight copy of `repo_root` (in `/tmp` when `no_cache` is true).
    pub fn create(repo_root: &Path, worker_id: usize, no_cache: bool) -> Result<Self> {
        let base = worker_base_dir(repo_root, no_cache);
        std::fs::create_dir_all(&base)?;
        let dir = base.join(format!("w_{worker_id}_{}", std::process::id()));
        if dir.exists() {
            let _ = std::fs::remove_dir_all(&dir);
        }
        std::fs::create_dir_all(&dir)?;

        for entry in std::fs::read_dir(repo_root)? {
            let Ok(entry) = entry else { continue };
            let name = entry.file_name();
            let name_s = name.to_string_lossy();
            if SKIP_DIRS.contains(&name_s.as_ref()) {
                continue;
            }
            copy_top_entry(&entry.path(), &dir.join(&name), &name_s)?;
        }
        Ok(Self { dir })
    }
}

impl Drop for WorkerWorkspace {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

pub(crate) fn worker_base_dir(repo_root: &Path, no_cache: bool) -> PathBuf {
    if no_cache {
        std::env::temp_dir().join(format!("codeknife-mutate-workers-{}", std::process::id()))
    } else {
        repo_root.join(".codeknife").join("workers")
    }
}

fn copy_top_entry(src: &Path, dst: &Path, name_s: &str) -> Result<()> {
    if matches!(name_s, "node_modules" | ".venv" | "venv") {
        #[cfg(unix)]
        if std::os::unix::fs::symlink(src, dst).is_ok() {
            return Ok(());
        }
    }
    cow_copy(src, dst)
}

fn cow_copy(src: &Path, dst: &Path) -> Result<()> {
    #[cfg(target_os = "macos")]
    {
        let status = Command::new("cp")
            .arg("-cR")
            .args([src, dst])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        if status.is_ok_and(|s| s.success()) {
            return Ok(());
        }
    }
    #[cfg(target_os = "linux")]
    {
        let status = Command::new("cp")
            .args(["-R", "--reflink=auto"])
            .args([src, dst])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        if status.is_ok_and(|s| s.success()) {
            return Ok(());
        }
    }
    copy_dir_recursive(src, dst)
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> Result<()> {
    if src.is_file() {
        std::fs::copy(src, dst)
            .with_context(|| format!("copying {} -> {}", src.display(), dst.display()))?;
        return Ok(());
    }
    if src.is_dir() {
        std::fs::create_dir_all(dst)?;
        for entry in std::fs::read_dir(src)? {
            let entry = entry?;
            copy_dir_recursive(&entry.path(), &dst.join(entry.file_name()))?;
        }
    }
    Ok(())
}

static NEXT_WORKER_ID: AtomicUsize = AtomicUsize::new(0);

pub(crate) struct ParallelMutateSpec<'a> {
    pub root: &'a Path,
    pub test_cmd: &'a str,
    pub timeout: Duration,
    pub max_jobs: usize,
    pub no_cache: bool,
    pub site_cmds: &'a HashMap<String, String>,
}

pub(crate) fn run_mutants_parallel(
    spec: &ParallelMutateSpec<'_>,
    to_run: Vec<(String, MutationSite, String)>,
) -> Result<Vec<(String, MutationSite, String, MutantOutcome)>> {
    let jobs = spec.max_jobs.max(1).min(to_run.len().max(1));
    let pool = rayon::ThreadPoolBuilder::new().num_threads(jobs).build()?;
    Ok(pool.install(|| {
        to_run
            .into_par_iter()
            .map(|(key, site, sha)| {
                let wid = NEXT_WORKER_ID.fetch_add(1, Ordering::Relaxed);
                let cmd = spec
                    .site_cmds
                    .get(&key)
                    .map_or(spec.test_cmd, String::as_str);
                let outcome = execute_single_mutant(spec, &site, (wid, jobs), cmd);
                (key, site, sha, outcome)
            })
            .collect()
    }))
}

pub(crate) fn measure_baseline_timeout(
    root: &Path,
    test_cmd: &str,
    multiplier: u64,
    min_secs: u64,
) -> Result<Duration> {
    let (base_status, base_elapsed) =
        run_test_with_timeout(root, test_cmd, Duration::from_secs(120))?;
    if base_status != CommandStatus::Passed {
        bail!(
            "baseline tests failed (`{test_cmd}`); fix baseline tests before running `codeknife mutate`"
        );
    }
    Ok(Duration::from_secs(
        base_elapsed
            .as_secs()
            .saturating_mul(multiplier)
            .max(min_secs),
    ))
}

pub(crate) fn resolve_test_command(model: &CodeModel, explicit: Option<&str>) -> Result<String> {
    if let Some(cmd) = explicit {
        return Ok(cmd.to_string());
    }
    let mut counts: BTreeMap<Language, usize> = BTreeMap::new();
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
    spec: &ParallelMutateSpec<'_>,
    site: &MutationSite,
    (wid, jobs): (usize, usize),
    test_cmd: &str,
) -> MutantOutcome {
    let Ok(ws) = WorkerWorkspace::create(spec.root, wid, spec.no_cache) else {
        return MutantOutcome::Survived;
    };
    let target_file = ws.dir.join(&site.file);
    let Ok(mut mutated) = std::fs::read_to_string(&target_file) else {
        return MutantOutcome::Survived;
    };
    if site.end_byte > mutated.len() || site.start_byte > site.end_byte {
        return MutantOutcome::Survived;
    }
    mutated.replace_range(site.start_byte..site.end_byte, &site.replacement);
    if std::fs::write(&target_file, mutated).is_err() {
        return MutantOutcome::Survived;
    }
    let cargo_target = resolve_cargo_target(spec, wid, jobs);
    match run_test_with_env(
        &ws.dir,
        test_cmd,
        spec.timeout,
        ExecEnv {
            cargo_target: Some(&cargo_target),
            extra_env: None,
        },
    ) {
        Ok((CommandStatus::Passed, _)) => MutantOutcome::Survived,
        Ok((CommandStatus::Failed, _)) => MutantOutcome::Killed,
        Ok((CommandStatus::TimedOut, _)) => MutantOutcome::Timeout,
        Ok((CommandStatus::CompileError, _)) => MutantOutcome::Unviable,
        Err(_) => MutantOutcome::Survived,
    }
}

fn resolve_cargo_target(spec: &ParallelMutateSpec<'_>, wid: usize, jobs: usize) -> PathBuf {
    if jobs <= 1 {
        spec.root.join("target")
    } else {
        worker_base_dir(spec.root, spec.no_cache).join(format!("cargo_target_{}", wid % jobs))
    }
}
