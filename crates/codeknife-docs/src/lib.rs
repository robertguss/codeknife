//! Blade 12: Deterministic Markdown, AGENTS.md & Docstring Drift Detector.

use std::collections::BTreeSet;
use std::path::Path;

use anyhow::Result;
use codeknife_core::finding::{Blade, Finding, Severity, Span};
use codeknife_core::model::CodeModel;
use ignore::WalkBuilder;
use regex::Regex;

#[derive(Debug, Clone, Default)]
pub struct DocsOptions {
    pub known_cli_flags: BTreeSet<String>,
}

/// Verifies file paths, symbol references, CLI flags, and documented commands in Markdown files.
pub fn analyze(
    model: &CodeModel,
    changed_files: Option<&BTreeSet<String>>,
    opts: &DocsOptions,
) -> Result<Vec<Finding>> {
    let md_files = collect_markdown_files(&model.root);
    let scripts = collect_project_scripts(&model.root);
    let mut findings = Vec::new();

    let link_re = Regex::new(r"\[[^\]]+\]\(([^)#\s]+)")?;
    let code_re = Regex::new(r"`([^`\n]+)`")?;

    for (abs, rel) in md_files {
        if let Some(filter) = changed_files
            && !filter.contains(&rel)
        {
            continue;
        }
        let Ok(raw) = std::fs::read_to_string(&abs) else {
            continue;
        };
        let doc_dir = abs.parent().unwrap_or(&model.root);
        let mut in_fence = false;
        let mut skip_fence = false;

        for (idx, line) in raw.lines().enumerate() {
            let ln = idx + 1;
            let trimmed = line.trim();
            if trimmed.starts_with("```") {
                if !in_fence {
                    in_fence = true;
                    let lang = trimmed.trim_start_matches('`').trim().to_ascii_lowercase();
                    skip_fence = matches!(
                        lang.as_str(),
                        "text" | "output" | "json" | "mermaid" | "csv" | "console" | ""
                    );
                } else {
                    in_fence = false;
                    skip_fence = false;
                }
                continue;
            }
            if in_fence && skip_fence {
                continue;
            }

            // 1. Markdown links `[label](path)`
            if !in_fence {
                for cap in link_re.captures_iter(line) {
                    let target = cap[1].trim();
                    if is_ignorable_link(target) {
                        continue;
                    }
                    if !path_exists_in_repo(&model.root, doc_dir, target) {
                        findings.push(
                            Finding::new(
                                "CK_DOC_DEAD_PATH",
                                Blade::Docs,
                                Severity::Warning,
                                Span::lines(&rel, ln, ln).with_symbol(target),
                                format!("broken markdown link target `{target}`"),
                                "Update or remove the broken path reference in documentation.",
                            )
                            .with_impact(45.0),
                        );
                    }
                }
            }

            // 2. Inline code spans: paths, qualified symbols, CLI flags, and project commands
            for cap in code_re.captures_iter(line) {
                let span_txt = cap[1].trim();
                if span_txt.is_empty()
                    || span_txt.contains(' ')
                        && !span_txt.starts_with("npm run ")
                        && !span_txt.starts_with("just ")
                        && !span_txt.starts_with("make ")
                {
                    check_cli_command_flags(span_txt, &rel, ln, opts, &mut findings);
                    continue;
                }

                if looks_like_repo_path(span_txt)
                    && !is_placeholder_path(span_txt)
                    && !path_exists_in_repo(&model.root, doc_dir, span_txt)
                {
                    findings.push(
                        Finding::new(
                            "CK_DOC_DEAD_PATH",
                            Blade::Docs,
                            Severity::Warning,
                            Span::lines(&rel, ln, ln).with_symbol(span_txt),
                            format!("documented file/directory path `{span_txt}` does not exist"),
                            "Fix the path to match current repository layout.",
                        )
                        .with_impact(40.0),
                    );
                } else if span_txt.contains("::")
                    && !span_txt.contains('*')
                    && !span_txt.contains('<')
                    && !span_txt.starts_with("std::")
                    && !span_txt.starts_with("tokio::")
                    && !symbol_exists_in_model(model, span_txt)
                {
                    findings.push(
                        Finding::new(
                            "CK_DOC_DEAD_SYMBOL",
                            Blade::Docs,
                            Severity::Warning,
                            Span::lines(&rel, ln, ln).with_symbol(span_txt),
                            format!("documented symbol `{span_txt}` was not found in codebase"),
                            "Update documentation to match renamed or removed symbol.",
                        )
                        .with_impact(40.0),
                    );
                } else {
                    check_script_ref(span_txt, &rel, ln, &scripts, &mut findings);
                }
            }
        }
    }

    Ok(findings)
}

fn collect_markdown_files(root: &Path) -> Vec<(std::path::PathBuf, String)> {
    let mut out = Vec::new();
    let walker = WalkBuilder::new(root)
        .hidden(true)
        .git_ignore(true)
        .filter_entry(|e| {
            let n = e.file_name().to_string_lossy();
            !matches!(
                n.as_ref(),
                "target" | "node_modules" | ".git" | "vendor" | ".codeknife"
            )
        })
        .build();
    for entry in walker.flatten() {
        if entry.file_type().is_some_and(|ft| ft.is_file())
            && entry.path().extension().and_then(|s| s.to_str()) == Some("md")
            && let Ok(rel) = entry.path().strip_prefix(root)
        {
            out.push((
                entry.path().to_path_buf(),
                rel.to_string_lossy().replace('\\', "/"),
            ));
        }
    }
    out.sort_by(|a, b| a.1.cmp(&b.1));
    out
}

#[derive(Default)]
struct ProjectScripts {
    npm_scripts: BTreeSet<String>,
    has_package_json: bool,
    just_targets: BTreeSet<String>,
    has_justfile: bool,
    make_targets: BTreeSet<String>,
    has_makefile: bool,
}

fn collect_project_scripts(root: &Path) -> ProjectScripts {
    let mut ps = ProjectScripts::default();
    if let Ok(raw) = std::fs::read_to_string(root.join("package.json"))
        && let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw)
    {
        ps.has_package_json = true;
        if let Some(obj) = val.get("scripts").and_then(|v| v.as_object()) {
            for k in obj.keys() {
                ps.npm_scripts.insert(k.clone());
            }
        }
    }
    if let Ok(raw) = std::fs::read_to_string(root.join("justfile")) {
        ps.has_justfile = true;
        for line in raw.lines() {
            if !line.starts_with(' ')
                && !line.starts_with('\t')
                && !line.starts_with('#')
                && let Some((name, _)) = line.split_once(':')
            {
                let clean = name.split_whitespace().next().unwrap_or("");
                if !clean.is_empty() && !clean.contains('=') {
                    ps.just_targets.insert(clean.to_string());
                }
            }
        }
    }
    if let Ok(raw) = std::fs::read_to_string(root.join("Makefile")) {
        ps.has_makefile = true;
        for line in raw.lines() {
            if !line.starts_with('\t')
                && !line.starts_with('#')
                && !line.starts_with('.')
                && let Some((name, _)) = line.split_once(':')
            {
                let clean = name.trim();
                if !clean.is_empty() && !clean.contains(' ') {
                    ps.make_targets.insert(clean.to_string());
                }
            }
        }
    }
    ps
}

fn check_cli_command_flags(
    cmd: &str,
    rel: &str,
    ln: usize,
    opts: &DocsOptions,
    out: &mut Vec<Finding>,
) {
    if opts.known_cli_flags.is_empty() || !cmd.starts_with("codeknife ") {
        return;
    }
    for tok in cmd.split_whitespace() {
        if tok.starts_with("--") {
            let flag = tok.split('=').next().unwrap_or(tok);
            if !opts.known_cli_flags.contains(flag) {
                out.push(
                    Finding::new(
                        "CK_DOC_DEAD_FLAG",
                        Blade::Docs,
                        Severity::Warning,
                        Span::lines(rel, ln, ln).with_symbol(flag),
                        format!("documented CLI flag `{flag}` is not defined by `codeknife`"),
                        "Update the documented flag to match the current CLI interface.",
                    )
                    .with_impact(40.0),
                );
            }
        }
    }
}

fn check_script_ref(
    txt: &str,
    rel: &str,
    ln: usize,
    scripts: &ProjectScripts,
    out: &mut Vec<Finding>,
) {
    if let Some(rest) = txt.strip_prefix("npm run ")
        && scripts.has_package_json
        && let Some(target) = rest.split_whitespace().next()
        && !scripts.npm_scripts.contains(target)
    {
        out.push(
            Finding::new(
                "CK_DOC_STALE_COMMAND",
                Blade::Docs,
                Severity::Warning,
                Span::lines(rel, ln, ln).with_symbol(txt),
                format!("documented `npm run {target}` script missing from package.json"),
                "Update docs or restore the missing npm script.",
            )
            .with_impact(35.0),
        );
    } else if let Some(rest) = txt.strip_prefix("just ")
        && scripts.has_justfile
        && let Some(target) = rest.split_whitespace().next()
        && !target.starts_with('-')
        && !scripts.just_targets.contains(target)
    {
        out.push(
            Finding::new(
                "CK_DOC_STALE_COMMAND",
                Blade::Docs,
                Severity::Warning,
                Span::lines(rel, ln, ln).with_symbol(txt),
                format!("documented `just {target}` recipe missing from justfile"),
                "Update docs or add the missing just recipe.",
            )
            .with_impact(35.0),
        );
    } else if let Some(rest) = txt.strip_prefix("make ")
        && scripts.has_makefile
        && let Some(target) = rest.split_whitespace().next()
        && !target.starts_with('-')
        && !scripts.make_targets.contains(target)
    {
        out.push(
            Finding::new(
                "CK_DOC_STALE_COMMAND",
                Blade::Docs,
                Severity::Warning,
                Span::lines(rel, ln, ln).with_symbol(txt),
                format!("documented `make {target}` target missing from Makefile"),
                "Update docs or add the missing Makefile target.",
            )
            .with_impact(35.0),
        );
    }
}

fn is_ignorable_link(target: &str) -> bool {
    target.starts_with("http://")
        || target.starts_with("https://")
        || target.starts_with("mailto:")
        || target.starts_with('#')
}

fn path_exists_in_repo(root: &Path, doc_dir: &Path, raw: &str) -> bool {
    let clean = raw.split('#').next().unwrap_or(raw).trim_end_matches('/');
    root.join(clean).exists() || doc_dir.join(clean).exists()
}

fn looks_like_repo_path(s: &str) -> bool {
    (s.starts_with("src/")
        || s.starts_with("crates/")
        || s.starts_with("tests/")
        || s.starts_with("./"))
        && (s.contains('/')
            || s.ends_with(".rs")
            || s.ends_with(".ts")
            || s.ends_with(".py")
            || s.ends_with(".go"))
}

fn is_placeholder_path(s: &str) -> bool {
    s.contains("path/to")
        || s.contains('<')
        || s.contains('*')
        || s.contains("...")
        || s.contains("foo")
        || s.contains("example")
}

fn symbol_exists_in_model(model: &CodeModel, sym: &str) -> bool {
    if model.items_by_qual.contains_key(sym) {
        return true;
    }
    let last = sym.rsplit("::").next().unwrap_or(sym);
    if model.items_by_name.contains_key(last) {
        return true;
    }
    model.items.iter().any(|i| i.qual_name.ends_with(sym))
}

#[cfg(test)]
mod tests {
    use super::*;
    use codeknife_core::config::Config;
    use codeknife_lang::build_code_model;
    use tempfile::TempDir;

    #[test]
    fn flags_dead_path_symbol_flag_and_stale_command() {
        let dir = TempDir::new().unwrap();
        std::fs::create_dir_all(dir.path().join("src")).unwrap();
        std::fs::write(dir.path().join("src/lib.rs"), "pub fn active_fn() {}\n").unwrap();
        std::fs::write(
            dir.path().join("package.json"),
            r#"{"scripts":{"test":"vitest"}}"#,
        )
        .unwrap();
        std::fs::write(
            dir.path().join("README.md"),
            "See `src/missing_file.rs` and `Ghost::old_fn` or run `npm run nonexistent` or `codeknife check --bad-flag`.\n",
        )
        .unwrap();

        let model = build_code_model(dir.path(), &Config::default()).unwrap();
        let mut flags = BTreeSet::new();
        flags.insert("--format".into());
        let findings = analyze(
            &model,
            None,
            &DocsOptions {
                known_cli_flags: flags,
            },
        )
        .unwrap();

        assert!(findings.iter().any(|f| f.rule == "CK_DOC_DEAD_PATH"));
        assert!(findings.iter().any(|f| f.rule == "CK_DOC_DEAD_SYMBOL"));
        assert!(findings.iter().any(|f| f.rule == "CK_DOC_STALE_COMMAND"));
        assert!(findings.iter().any(|f| f.rule == "CK_DOC_DEAD_FLAG"));
    }
}
