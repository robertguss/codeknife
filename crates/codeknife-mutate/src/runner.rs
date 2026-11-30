//! Shared test-command process execution, timeout handling, and failure classification.

use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};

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
    run_test_with_env(workdir, cmd_str, timeout, ExecEnv::default())
}

#[derive(Default, Clone, Copy)]
pub(crate) struct ExecEnv<'a> {
    pub cargo_target: Option<&'a Path>,
    pub extra_env: Option<(&'a str, &'a str)>,
}

pub(crate) fn run_test_with_env(
    workdir: &Path,
    cmd_str: &str,
    timeout: Duration,
    exec_env: ExecEnv<'_>,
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
        && let Some(target_dir) = exec_env.cargo_target
    {
        cmd.env("CARGO_TARGET_DIR", target_dir);
    }
    if let Some((key, value)) = exec_env.extra_env {
        cmd.env(key, value);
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
