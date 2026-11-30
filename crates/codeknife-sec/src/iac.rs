//! GitHub Actions workflow and Dockerfile static security scanner.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use codeknife_core::finding::{Blade, Finding, Severity, Span};
use codeknife_core::model::CodeModel;
use ignore::WalkBuilder;

const UNTRUSTED_EVENT_FIELDS: &[&str] = &[
    "github.event.issue.title",
    "github.event.issue.body",
    "github.event.pull_request.title",
    "github.event.pull_request.body",
    "github.event.comment.body",
    "github.event.review.body",
    "github.event.discussion.title",
    "github.event.discussion.body",
    "github.event.head_ref",
    "github.event.commits",
];

/// Scans `.github/workflows/*.{yml,yaml}` and `Dockerfile*` in the repository root.
pub(crate) fn scan_iac(
    model: &CodeModel,
    changed_files: Option<&BTreeSet<String>>,
    out: &mut Vec<Finding>,
) {
    scan_workflows(&model.root, changed_files, out);
    scan_dockerfiles(&model.root, changed_files, out);
}

fn scan_workflows(root: &Path, changed: Option<&BTreeSet<String>>, out: &mut Vec<Finding>) {
    let wf_dir = root.join(".github/workflows");
    let Ok(entries) = std::fs::read_dir(&wf_dir) else {
        return;
    };
    let mut paths: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    paths.sort();
    for abs in paths {
        let Some(ext) = abs.extension().and_then(|s| s.to_str()) else {
            continue;
        };
        if !matches!(ext, "yml" | "yaml") {
            continue;
        }
        let Ok(rel) = abs.strip_prefix(root) else {
            continue;
        };
        let rel_str = rel.to_string_lossy().replace('\\', "/");
        if changed.is_some_and(|f| !f.contains(&rel_str)) {
            continue;
        }
        if let Ok(raw) = std::fs::read_to_string(&abs) {
            inspect_workflow(&rel_str, &raw, out);
        }
    }
}

fn inspect_workflow(rel: &str, raw: &str, out: &mut Vec<Finding>) {
    let mut run_indent: Option<usize> = None;
    for (idx, line) in raw.lines().enumerate() {
        step_workflow_line((rel, idx + 1), line, &mut run_indent, out);
    }
}

fn step_workflow_line(
    (rel, ln): (&str, usize),
    line: &str,
    run_indent: &mut Option<usize>,
    out: &mut Vec<Finding>,
) {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return;
    }
    let indent = line.len() - line.trim_start().len();
    if run_indent.is_some_and(|ri| indent <= ri) {
        *run_indent = None;
    }
    let stripped = trimmed.trim_start_matches('-').trim_start();
    if let Some(after_run) = stripped.strip_prefix("run:") {
        check_workflow_untrusted_interp(rel, ln, after_run, out);
        if after_run.trim().starts_with(['|', '>']) {
            *run_indent = Some(indent);
        }
    } else if run_indent.is_some() {
        check_workflow_untrusted_interp(rel, ln, trimmed, out);
    } else if let Some(uses_val) = stripped.strip_prefix("uses:") {
        check_uses_pinning((rel, ln), uses_val.trim(), out);
    }
}

fn check_workflow_untrusted_interp(rel: &str, ln: usize, txt: &str, out: &mut Vec<Finding>) {
    for expr in UNTRUSTED_EVENT_FIELDS {
        if txt.contains(expr) {
            out.push(
                Finding::new(
                    "CK_SEC_WORKFLOW_INJECTION",
                    Blade::Sec,
                    Severity::Error,
                    Span::lines(rel, ln, ln).with_symbol((*expr).to_string()),
                )
                .with_advice(
                    format!("untrusted `{expr}` interpolated directly in GitHub Actions `run:` script"),
                    "Pass untrusted event fields through an intermediate `env:` variable instead of `${{ ... }}` in `run:`.",
                )
                .with_impact(90.0),
            );
            break;
        }
    }
}

fn check_uses_pinning((rel, ln): (&str, usize), spec: &str, out: &mut Vec<Finding>) {
    let clean = spec
        .split('#')
        .next()
        .unwrap_or(spec)
        .trim()
        .trim_matches(['"', '\'']);
    if clean.starts_with("./") || clean.starts_with("docker://") {
        return;
    }
    let Some((action, git_ref)) = clean.split_once('@') else {
        return;
    };
    if is_full_git_sha(git_ref) {
        return;
    }
    let is_mutable_branch = matches!(
        git_ref,
        "main" | "master" | "latest" | "HEAD" | "dev" | "develop"
    );
    let is_official = action.starts_with("actions/") || action.starts_with("github/");
    if !is_mutable_branch && is_official && git_ref.starts_with('v') {
        return;
    }
    out.push(unpinned_action_finding((rel, ln), clean, is_mutable_branch));
}

fn unpinned_action_finding(
    (rel, ln): (&str, usize),
    clean: &str,
    is_mutable_branch: bool,
) -> Finding {
    let sev = if is_mutable_branch {
        Severity::Warning
    } else {
        Severity::Info
    };
    Finding::new(
        "CK_SEC_UNPINNED_ACTION",
        Blade::Sec,
        sev,
        Span::lines(rel, ln, ln).with_symbol(clean.to_string()),
    )
    .with_advice(
        format!("GitHub Action `{clean}` is not pinned to a full commit SHA"),
        "Pin workflow `uses:` references to an immutable 40-character commit SHA.",
    )
    .with_impact(if is_mutable_branch { 70.0 } else { 35.0 })
}

fn is_full_git_sha(s: &str) -> bool {
    s.len() == 40 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn scan_dockerfiles(root: &Path, changed: Option<&BTreeSet<String>>, out: &mut Vec<Finding>) {
    for abs in discover_dockerfiles(root) {
        let Ok(rel) = abs.strip_prefix(root) else {
            continue;
        };
        let rel_str = rel.to_string_lossy().replace('\\', "/");
        if rel_str.starts_with("tests/fixtures/") || changed.is_some_and(|f| !f.contains(&rel_str))
        {
            continue;
        }
        if let Ok(raw) = std::fs::read_to_string(&abs) {
            inspect_dockerfile(&rel_str, &raw, out);
        }
    }
}

fn discover_dockerfiles(root: &Path) -> Vec<PathBuf> {
    let walker = WalkBuilder::new(root)
        .hidden(true)
        .git_ignore(true)
        .filter_entry(|e| {
            let n = e.file_name().to_string_lossy();
            !matches!(
                n.as_ref(),
                "target" | "node_modules" | ".git" | "vendor" | "dist" | "build" | ".codeknife"
            )
        })
        .build();
    let mut out = Vec::new();
    for entry in walker.flatten() {
        let fname = entry.file_name().to_string_lossy();
        let is_df = entry.file_type().is_some_and(|ft| ft.is_file())
            && (fname == "Dockerfile"
                || fname.starts_with("Dockerfile.")
                || fname.ends_with(".Dockerfile"));
        if is_df {
            out.push(entry.into_path());
        }
    }
    out.sort();
    out
}

#[derive(Default)]
struct DockerStageState {
    has_from: bool,
    has_runtime_cmd: bool,
    last_user: Option<String>,
}

fn inspect_dockerfile(rel: &str, raw: &str, out: &mut Vec<Finding>) {
    let mut state = DockerStageState::default();
    for (idx, line) in raw.lines().enumerate() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        process_dockerfile_line((rel, idx + 1), &t.to_ascii_uppercase(), &mut state, out);
    }
    let runs_as_root = state
        .last_user
        .as_deref()
        .is_none_or(|u| u == "root" || u == "0");
    if state.has_from && state.has_runtime_cmd && runs_as_root {
        out.push(
            Finding::new(
                "CK_SEC_DOCKER_ROOT",
                Blade::Sec,
                Severity::Warning,
                Span::lines(rel, 1, 1),
            )
            .with_advice(
                "Dockerfile runs final container stage as root (no non-root `USER`)",
                "Create a dedicated unprivileged user and switch with `USER <non-root>` before CMD/ENTRYPOINT.",
            )
            .with_impact(55.0),
        );
    }
}

fn process_dockerfile_line(
    (rel, ln): (&str, usize),
    upper: &str,
    state: &mut DockerStageState,
    out: &mut Vec<Finding>,
) {
    if upper.starts_with("FROM ") {
        state.has_from = true;
        state.last_user = None;
    } else if upper.starts_with("CMD ")
        || upper.starts_with("CMD[")
        || upper.starts_with("ENTRYPOINT")
    {
        state.has_runtime_cmd = true;
    } else if let Some(user) = upper.strip_prefix("USER ") {
        state.last_user = Some(user.trim().to_ascii_lowercase());
    } else if upper.starts_with("RUN ") && has_pipe_to_shell(upper) {
        out.push(
            Finding::new(
                "CK_SEC_DOCKER_PIPE_SH",
                Blade::Sec,
                Severity::Error,
                Span::lines(rel, ln, ln),
            )
            .with_advice(
                "Dockerfile `RUN` pipes remote download directly into `sh`/`bash`",
                "Download the artifact, verify its SHA-256 checksum/signature, then execute.",
            )
            .with_impact(85.0),
        );
    }
}

fn has_pipe_to_shell(upper: &str) -> bool {
    (upper.contains("CURL ") || upper.contains("WGET "))
        && (upper.contains("| SH")
            || upper.contains("|SH")
            || upper.contains("| BASH")
            || upper.contains("|BASH"))
}
