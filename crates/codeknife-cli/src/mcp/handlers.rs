//! Tool execution handlers for `codeknife mcp` (never writes non-JSON-RPC output to stdout).

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::time::Instant;

use anyhow::{Result, anyhow, bail};
use codeknife_blast::{BlastOptions, analyze as analyze_blast};
use codeknife_core::config::Config;
use codeknife_fix::smart_test::{SmartTestOptions, run_smart_tests};
use codeknife_fix::{FixOptions, run_fixes};
use codeknife_format::ResolvedFormat;
use codeknife_intel::ReuseQuery;
use serde_json::Value;

use crate::context::{RunScope, load_context_scoped, resolve_changed_or_all};
use crate::intel_cmd::{DossierOpts, generate_dossier, generate_reuse, parse_lang};
use crate::report::{ReportParams, assemble_run_report};
use crate::runner::{SuiteRequest, run_static_suite};
use crate::verify_cmd::{VerifyOpts, run_verify};

pub(crate) struct McpDefaults<'a> {
    pub root: &'a Path,
    pub no_cache: bool,
    pub strict: bool,
    pub flags: &'a BTreeSet<String>,
}

/// Dispatches one MCP `tools/call` invocation and returns a serialized JSON payload string.
pub(crate) fn call_tool(name: &str, args: &Value, defaults: &McpDefaults<'_>) -> Result<String> {
    match name {
        "codeknife_check" => handle_check(args, defaults),
        "codeknife_fix" => handle_fix(args, defaults),
        "codeknife_dossier" => handle_dossier(args, defaults),
        "codeknife_reuse" => handle_reuse(args, defaults),
        "codeknife_blast" => handle_blast(args, defaults),
        "codeknife_test" => handle_test(args, defaults),
        "codeknife_verify" => handle_verify(args, defaults),
        other => bail!("unknown MCP tool `{other}`"),
    }
}

fn handle_check(args: &Value, defaults: &McpDefaults<'_>) -> Result<String> {
    let started = Instant::now();
    let root = resolve_root(args, defaults.root);
    let scope = build_scope(args, defaults);
    let ctx = load_context_scoped(&scope, &root)?;
    let suite = run_static_suite(
        &ctx,
        &SuiteRequest {
            scope: &scope,
            root: &root,
            coverage_override: None,
            known_cli_flags: defaults.flags,
            use_changed_scope: scope.changed,
        },
    )?;
    let report = assemble_run_report(ReportParams {
        command: "check",
        root: &root,
        model: &ctx.model,
        format: ResolvedFormat::Json,
        max_items: arg_usize(args, "max_items"),
        raw_findings: suite.findings,
        notes: suite.notes,
        loosenings: suite.loosenings,
        pr_brief: suite.pr_brief,
        ignore_baseline: false,
        force_exit_zero: false,
        started,
    })?;
    Ok(serde_json::to_string_pretty(&report)?)
}

fn handle_fix(args: &Value, defaults: &McpDefaults<'_>) -> Result<String> {
    let root = resolve_root(args, defaults.root);
    let scope = build_scope(args, defaults);
    let cfg = Config::load(&root, scope.strict)?;
    let report = run_fixes(
        &root,
        &cfg,
        &FixOptions {
            write: arg_bool(args, "write").unwrap_or(false),
            verify: arg_bool(args, "verify").unwrap_or(false),
            verify_cmd: arg_str(args, "verify_cmd"),
            aggressive: arg_bool(args, "aggressive").unwrap_or(false),
            toolchains: arg_bool(args, "toolchains").unwrap_or(false),
            max_passes: arg_usize(args, "max_passes").unwrap_or(3),
            no_cache: scope.no_cache,
        },
    )?;
    Ok(serde_json::to_string_pretty(&report)?)
}

fn handle_dossier(args: &Value, defaults: &McpDefaults<'_>) -> Result<String> {
    let root = resolve_root(args, defaults.root);
    let scope = build_scope(args, defaults);
    let target = arg_str(args, "target");
    let dossier = generate_dossier(
        &root,
        &scope,
        defaults.flags,
        &DossierOpts {
            target: target.as_deref(),
            top: arg_usize(args, "top").unwrap_or(8),
            budget: arg_usize(args, "budget").unwrap_or(12_000),
            coverage: None,
        },
    )?;
    dossier.to_json()
}

fn handle_reuse(args: &Value, defaults: &McpDefaults<'_>) -> Result<String> {
    let query = arg_str(args, "query")
        .ok_or_else(|| anyhow!("missing required string parameter `query`"))?;
    let root = resolve_root(args, defaults.root);
    let scope = build_scope(args, defaults);
    let lang = arg_str(args, "lang")
        .as_deref()
        .map(parse_lang)
        .transpose()?;
    let snippet = arg_str(args, "snippet");
    let report = generate_reuse(
        &root,
        &scope,
        &ReuseQuery {
            query: &query,
            lang,
            snippet: snippet.as_deref(),
            exclude_file: None,
            top: arg_usize(args, "top").unwrap_or(8),
        },
    )?;
    Ok(serde_json::to_string_pretty(&report)?)
}

fn handle_blast(args: &Value, defaults: &McpDefaults<'_>) -> Result<String> {
    let started = Instant::now();
    let root = resolve_root(args, defaults.root);
    let scope = build_scope(args, defaults);
    let ctx = load_context_scoped(&scope, &root)?;
    let res = analyze_blast(
        &ctx.model,
        &ctx.graph,
        ctx.changed.as_ref(),
        &BlastOptions {
            symbol: arg_str(args, "symbol"),
        },
    )?;
    let report = assemble_run_report(ReportParams {
        command: "blast",
        root: &root,
        model: &ctx.model,
        format: ResolvedFormat::Json,
        max_items: None,
        raw_findings: res.findings,
        notes: res.notes,
        loosenings: Vec::new(),
        pr_brief: None,
        ignore_baseline: false,
        force_exit_zero: false,
        started,
    })?;
    Ok(serde_json::to_string_pretty(&report)?)
}

fn handle_test(args: &Value, defaults: &McpDefaults<'_>) -> Result<String> {
    let root = resolve_root(args, defaults.root);
    let scope = build_scope(args, defaults);
    let ctx = load_context_scoped(&scope, &root)?;
    let targets = resolve_changed_or_all(&root, &scope, &ctx)?;
    let outcome = run_smart_tests(
        &ctx.model,
        &ctx.graph,
        &targets,
        &SmartTestOptions {
            dry_run: arg_bool(args, "dry_run").unwrap_or(true),
            test_cmd_override: arg_str(args, "test_cmd"),
        },
    )?;
    Ok(serde_json::to_string_pretty(&outcome)?)
}

fn handle_verify(args: &Value, defaults: &McpDefaults<'_>) -> Result<String> {
    let root = resolve_root(args, defaults.root);
    let scope = build_scope(args, defaults);
    let report = run_verify(
        &root,
        &scope,
        defaults.flags,
        &VerifyOpts {
            fix: arg_bool(args, "fix").unwrap_or(false),
            aggressive: arg_bool(args, "aggressive").unwrap_or(false),
            toolchains: arg_bool(args, "toolchains").unwrap_or(false),
            skip_tests: arg_bool(args, "skip_tests").unwrap_or(false),
            test_cmd: arg_str(args, "test_cmd"),
            coverage: None,
        },
    )?;
    Ok(serde_json::to_string_pretty(&report)?)
}

fn resolve_root(args: &Value, default_root: &Path) -> PathBuf {
    let Some(raw) = arg_str(args, "path") else {
        return default_root.to_path_buf();
    };
    let candidate = PathBuf::from(&raw);
    let abs = if candidate.is_absolute() {
        candidate
    } else {
        default_root.join(candidate)
    };
    abs.canonicalize().unwrap_or(abs)
}

fn build_scope(args: &Value, defaults: &McpDefaults<'_>) -> RunScope {
    RunScope {
        strict: arg_bool(args, "strict").unwrap_or(defaults.strict),
        no_cache: arg_bool(args, "no_cache").unwrap_or(defaults.no_cache),
        changed: arg_bool(args, "changed").unwrap_or(false),
        since: arg_str(args, "since"),
    }
}

fn arg_str(args: &Value, key: &str) -> Option<String> {
    args.get(key).and_then(Value::as_str).map(str::to_string)
}

fn arg_bool(args: &Value, key: &str) -> Option<bool> {
    args.get(key).and_then(Value::as_bool)
}

fn arg_usize(args: &Value, key: &str) -> Option<usize> {
    args.get(key)
        .and_then(Value::as_u64)
        .and_then(|n| usize::try_from(n).ok())
}
