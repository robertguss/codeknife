//! CoW-isolated worker overlays (`cp -cR` on macOS APFS / `cp --reflink=auto` on Linux / symlink fallback) and timeout runner.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};

/// Guarded temporary worker workspace deleted automatically on drop.
pub struct WorkerWorkspace {
    pub dir: PathBuf,
}

impl WorkerWorkspace {
    /// Materializes an isolated copy of `repo_root` inside `.codeknife/workers/w_<id>`.
    pub fn create(repo_root: &Path, worker_id: usize) -> Result<Self> {
        let base = repo_root.join(".codeknife").join("workers");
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
            if matches!(name_s.as_ref(), ".git" | ".codeknife") {
                continue;
            }
            let src = entry.path();
            let dst = dir.join(&name);

            // Symlink heavy read-only dependency caches where safe (node_modules, .venv),
            // and clone source/build trees via CoW extents so Rust/Go/TS/Py compile cleanly in isolation.
            if matches!(name_s.as_ref(), "node_modules" | ".venv" | "venv") {
                #[cfg(unix)]
                {
                    if std::os::unix::fs::symlink(&src, &dst).is_ok() {
                        continue;
                    }
                }
            }
            cow_copy(&src, &dst)?;
        }

        Ok(Self { dir })
    }
}

impl Drop for WorkerWorkspace {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn cow_copy(src: &Path, dst: &Path) -> Result<()> {
    #[cfg(target_os = "macos")]
    {
        let status = Command::new("cp")
            .arg("-cR")
            .arg(src)
            .arg(dst)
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
            .arg(src)
            .arg(dst)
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
    TimedOut,
}

/// Runs a shell test command inside `workdir` with an explicit wall-clock timeout.
pub fn run_test_with_timeout(
    workdir: &Path,
    cmd_str: &str,
    timeout: Duration,
) -> Result<(CommandStatus, Duration)> {
    let started = Instant::now();
    let mut child = Command::new("sh")
        .arg("-c")
        .arg(cmd_str)
        .current_dir(workdir)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .with_context(|| format!("spawning test command `{cmd_str}`"))?;

    loop {
        if let Some(status) = child.try_wait()? {
            let elapsed = started.elapsed();
            return Ok((
                if status.success() {
                    CommandStatus::Passed
                } else {
                    CommandStatus::Failed
                },
                elapsed,
            ));
        }
        if started.elapsed() >= timeout {
            let _ = child.kill();
            let _ = child.wait();
            return Ok((CommandStatus::TimedOut, started.elapsed()));
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}
