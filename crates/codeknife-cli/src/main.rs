//! Binary entry point for `codeknife`.

mod blades;
mod cli;
mod commands;
mod context;
mod groups;
mod hook;
mod metrics;
mod report;
mod runner;
mod skill;

use std::process::ExitCode;

use anyhow::Result;
use clap::{CommandFactory, Parser};

use crate::cli::Cli;
use crate::commands::dispatch_command;
use crate::report::{CliEnv, collect_cli_flags, map_format};

fn main() -> ExitCode {
    match run() {
        Ok(code) => ExitCode::from(code),
        Err(err) => {
            eprintln!("codeknife error: {err:#}");
            ExitCode::from(2)
        }
    }
}

fn run() -> Result<u8> {
    let cli = Cli::parse();
    let format = map_format(cli.format).resolve();
    let root = cli.path.canonicalize().unwrap_or_else(|_| cli.path.clone());
    let flags = collect_cli_flags(&Cli::command());
    let env = CliEnv {
        cli: &cli,
        root: &root,
        format,
        flags: &flags,
    };
    dispatch_command(&env)
}
