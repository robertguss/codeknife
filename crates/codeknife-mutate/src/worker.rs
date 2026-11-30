//! CoW-isolated worker overlays (`cp -cR` on macOS APFS / `cp --reflink=auto` on Linux) and timeout runner.

use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use codeknife_core::model::{CodeModel, Language};
use codeknife_lang::{MutationSite, adapter_for};
use rayon::prelude::*;

use crate::cache::MutantOutcome;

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommandStatus {
    Passed,
    Failed,
    CompileError,
    TimedOut,
}

/// Runs a test command directly inside `workdir` with an explicit wall-clock timeout.
pub fn run_test_with_timeout(
    workdir: &Path,
    cmd_str: &str,
    timeout: Duration,
) -> Result<(CommandStatus, Duration)> {
    run_test_with_env(workdir, cmd_str, timeout, None)
}

fn run_test_with_env(
    workdir: &Path,
    cmd_str: &str,
    timeout: Duration,
    cargo_target: Option<&Path>,
) -> Result<(CommandStatus, Duration)> {
    let parts = split_shell_words(cmd_str);
    let parsed = parse_command_parts(&parts)?;
    let started = Instant::now();
    let mut cmd = Command::new(parsed.program);
    cmd.args(parsed.args)
        .envs(parsed.env_vars)
        .current_dir(workdir)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if parsed.program == "cargo"
        && let Some(target_dir) = cargo_target
    {
        cmd.env("CARGO_TARGET_DIR", target_dir);
    }
    let mut child = cmd
        .spawn()
        .with_context(|| format!("spawning test command `{cmd_str}`"))?;
    let out_h = spawn_reader(child.stdout.take());
    let err_h = spawn_reader(child.stderr.take());
    wait_child_with_timeout(child, (out_h, err_h), started, timeout)
}

fn spawn_reader<R: Read + Send + 'static>(pipe: Option<R>) -> JoinHandle<String> {
    std::thread::spawn(move || {
        let Some(r) = pipe else {
            return String::new();
        };
        let mut buf = Vec::new();
        let _ = r.take(65_536).read_to_end(&mut buf);
        String::from_utf8_lossy(&buf).into_owned()
    })
}

struct ParsedCommand<'a> {
    env_vars: Vec<(&'a str, &'a str)>,
    program: &'a str,
    args: &'a [String],
}

fn parse_command_parts(parts: &[String]) -> Result<ParsedCommand<'_>> {
    let mut env_vars = Vec::new();
    let mut idx = 0usize;
    while idx < parts.len() {
        if let Some((k, v)) = parts[idx].split_once('=')
            && !k.is_empty()
            && k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        {
            env_vars.push((k, v));
            idx += 1;
        } else {
            break;
        }
    }
    let Some(program) = parts.get(idx) else {
        anyhow::bail!("empty test command");
    };
    Ok(ParsedCommand {
        env_vars,
        program: program.as_str(),
        args: &parts[idx + 1..],
    })
}

fn wait_child_with_timeout(
    mut child: std::process::Child,
    (out_h, err_h): (JoinHandle<String>, JoinHandle<String>),
    started: Instant,
    timeout: Duration,
) -> Result<(CommandStatus, Duration)> {
    loop {
        if let Some(status) = child.try_wait()? {
            let elapsed = started.elapsed();
            let stdout = out_h.join().unwrap_or_default();
            let stderr = err_h.join().unwrap_or_default();
            let outcome = classify_exit_status(status.success(), &stdout, &stderr);
            return Ok((outcome, elapsed));
        }
        if started.elapsed() >= timeout {
            let _ = child.kill();
            let _ = child.wait();
            let _ = out_h.join();
            let _ = err_h.join();
            return Ok((CommandStatus::TimedOut, started.elapsed()));
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn classify_exit_status(success: bool, stdout: &str, stderr: &str) -> CommandStatus {
    if success {
        return CommandStatus::Passed;
    }
    if is_compile_or_syntax_error(stdout) || is_compile_or_syntax_error(stderr) {
        CommandStatus::CompileError
    } else {
        CommandStatus::Failed
    }
}

pub(crate) fn is_compile_or_syntax_error(output: &str) -> bool {
    const NEEDLES: &[&str] = &[
        "error[E",
        "could not compile",
        "error TS",
        "SyntaxError",
        "IndentationError",
        "[build failed]",
        "cannot use ",
        "undefined: ",
    ];
    NEEDLES.iter().any(|n| output.contains(n))
}

fn split_shell_words(input: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut in_token = false;

    for ch in input.chars() {
        match (quote, ch) {
            (Some(q), c) if c == q => quote = None,
            (Some(_), c) => cur.push(c),
            (None, '\'' | '"') => {
                quote = Some(ch);
                in_token = true;
            }
            (None, c) if c.is_whitespace() => {
                if in_token {
                    tokens.push(std::mem::take(&mut cur));
                    in_token = false;
                }
            }
            (None, c) => {
                cur.push(c);
                in_token = true;
            }
        }
    }
    if in_token {
        tokens.push(cur);
    }
    tokens
}

pub(crate) struct ParallelMutateSpec<'a> {
    pub root: &'a Path,
    pub test_cmd: &'a str,
    pub timeout: Duration,
    pub max_jobs: usize,
    pub no_cache: bool,
}

pub(crate) fn run_mutants_parallel(
    spec: &ParallelMutateSpec<'_>,
    to_run: Vec<(String, MutationSite, String)>,
) -> Result<Vec<(String, MutationSite, String, MutantOutcome)>> {
    let jobs = spec.max_jobs.max(1).min(to_run.len().max(1));
    let pool = rayon::ThreadPoolBuilder::new().num_threads(jobs).build()?;
    let next_wid = AtomicUsize::new(0);
    Ok(pool.install(|| {
        to_run
            .into_par_iter()
            .map(|(key, site, sha)| {
                let wid = next_wid.fetch_add(1, Ordering::Relaxed);
                let outcome = execute_single_mutant(spec, &site, (wid, jobs));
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
    match run_test_with_env(&ws.dir, spec.test_cmd, spec.timeout, Some(&cargo_target)) {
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
