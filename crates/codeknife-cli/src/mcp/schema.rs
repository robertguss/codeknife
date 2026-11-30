//! JSON Schema definitions for all MCP tools exposed by `codeknife mcp`.

use serde_json::{Map, Value, json};

/// Returns all 7 CodeKnife MCP tool definitions for `tools/list`.
pub(crate) fn tool_definitions() -> Vec<Value> {
    vec![
        tool_check(),
        tool_fix(),
        tool_dossier(),
        tool_reuse(),
        tool_blast(),
        tool_test(),
        tool_verify(),
    ]
}

fn tool_check() -> Value {
    let mut p = base_scope_props();
    p.insert(
        "strict".into(),
        bool_prop("Enable strict Uncle Bob / greenfield thresholds."),
    );
    p.insert(
        "max_items".into(),
        int_prop("Maximum findings to emphasize."),
    );
    tool_spec(
        "codeknife_check",
        "Run deterministic multi-blade static analysis quality gate (arch, clones, dead, slop, sec, tests, churn, deps, docs, guard).",
        p,
        &[],
    )
}

fn tool_fix() -> Value {
    let mut p = base_path_props();
    p.insert(
        "write".into(),
        bool_prop("Write edits to disk (defaults to false / dry-run)."),
    );
    p.insert(
        "verify".into(),
        bool_prop("Run verify_cmd and bisect-rollback breaking patches."),
    );
    p.insert(
        "verify_cmd".into(),
        str_prop("Custom shell command used for transactional rollback."),
    );
    p.insert("aggressive".into(), bool_prop("Also inline 1-caller wrappers, inject HTTP timeouts, and prune unused package.json deps."));
    p.insert(
        "toolchains".into(),
        bool_prop("Also run native ecosystem formatters/fixers when write=true."),
    );
    p.insert(
        "max_passes".into(),
        int_prop("Maximum cascading autofix passes (default 3)."),
    );
    tool_spec(
        "codeknife_fix",
        "Run deterministic zero-LLM cascading autofix engine (dry-run unless write=true).",
        p,
        &[],
    )
}

fn tool_dossier() -> Value {
    let mut p = base_scope_props();
    p.insert(
        "target".into(),
        str_prop("Optional file path, suffix, or symbol name to focus on."),
    );
    p.insert("strict".into(), bool_prop("Use strict thresholds."));
    p.insert(
        "top".into(),
        int_prop("Maximum root-cause work orders to include (default 8)."),
    );
    p.insert(
        "budget".into(),
        int_prop("Excerpt character budget (default 12000)."),
    );
    tool_spec(
        "codeknife_dossier",
        "Synthesize grouped Root-Cause Work Orders, blast radius, arch rules, reuse peers, and budgeted source excerpts.",
        p,
        &[],
    )
}

fn tool_reuse() -> Value {
    let mut p = base_path_props();
    p.insert(
        "query".into(),
        str_prop("Natural-language intent or keyword query describing needed functionality."),
    );
    p.insert(
        "lang".into(),
        str_prop("Optional language filter: rust, ts, js, python, go."),
    );
    p.insert(
        "snippet".into(),
        str_prop("Optional code snippet for structural overlap matching."),
    );
    p.insert(
        "top".into(),
        int_prop("Maximum reuse candidates to return (default 8)."),
    );
    tool_spec(
        "codeknife_reuse",
        "Pre-write Reuse Oracle: search existing codebase helpers, types, and import paths before writing new code.",
        p,
        &["query"],
    )
}

fn tool_blast() -> Value {
    let mut p = base_scope_props();
    p.insert(
        "symbol".into(),
        str_prop("Target symbol name or qualified name to trace."),
    );
    tool_spec(
        "codeknife_blast",
        "Trace transitive caller cone, covering tests, entrypoints, and cross-language SQL/HTTP/env boundary contracts.",
        p,
        &[],
    )
}

fn tool_test() -> Value {
    let mut p = base_scope_props();
    p.insert(
        "dry_run".into(),
        bool_prop("Return affected test plan and commands without executing (default true)."),
    );
    p.insert(
        "test_cmd".into(),
        str_prop("Explicit test command override."),
    );
    tool_spec(
        "codeknife_test",
        "Select and optionally execute blast-scoped minimal test commands covering changed files.",
        p,
        &[],
    )
}

fn tool_verify() -> Value {
    let mut p = base_scope_props();
    p.insert("strict".into(), bool_prop("Use strict thresholds."));
    p.insert(
        "fix".into(),
        bool_prop("Apply deterministic zero-LLM autofixes before verifying."),
    );
    p.insert(
        "aggressive".into(),
        bool_prop("Include aggressive fixes when fix=true."),
    );
    p.insert(
        "toolchains".into(),
        bool_prop("Run native formatters/fixers when fix=true."),
    );
    p.insert("skip_tests".into(), bool_prop("Skip smart test execution."));
    p.insert(
        "test_cmd".into(),
        str_prop("Explicit test command override."),
    );
    tool_spec(
        "codeknife_verify",
        "Single-call end-to-end verification: optional deterministic autofix, strict static check, smart tests, and work orders.",
        p,
        &[],
    )
}

fn base_path_props() -> Map<String, Value> {
    let mut p = Map::new();
    p.insert(
        "path".into(),
        str_prop("Repository root path override (defaults to server cwd)."),
    );
    p.insert(
        "no_cache".into(),
        bool_prop("Disable reading/writing `.codeknife/` caches."),
    );
    p
}

fn base_scope_props() -> Map<String, Value> {
    let mut p = base_path_props();
    p.insert(
        "changed".into(),
        bool_prop("Scope checks to git working-tree/since diff."),
    );
    p.insert(
        "since".into(),
        str_prop("Base git ref for changed diff and loosening checks."),
    );
    p
}

fn str_prop(desc: &str) -> Value {
    json!({ "type": "string", "description": desc })
}

fn bool_prop(desc: &str) -> Value {
    json!({ "type": "boolean", "description": desc })
}

fn int_prop(desc: &str) -> Value {
    json!({ "type": "integer", "description": desc })
}

fn tool_spec(name: &str, desc: &str, props: Map<String, Value>, required: &[&str]) -> Value {
    json!({
        "name": name,
        "description": desc,
        "inputSchema": {
            "type": "object",
            "properties": Value::Object(props),
            "required": required
        }
    })
}
