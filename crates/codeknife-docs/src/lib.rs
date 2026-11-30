//! Blade 12: Deterministic Markdown, AGENTS.md & Docstring Drift Detector.

mod scripts;

use std::collections::BTreeSet;
use std::path::Path;

use anyhow::Result;
use codeknife_core::finding::{Blade, Finding, Severity, Span};
use codeknife_core::model::CodeModel;
use regex::Regex;

use self::scripts::{
    ProjectScripts, check_cli_command_flags, check_script_ref, collect_markdown_files,
    collect_project_scripts,
};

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
    let checker = DocChecker {
        model,
        opts,
        scripts: collect_project_scripts(&model.root),
        link_re: Regex::new(r"\[[^\]]+\]\(([^)#\s]+)")?,
        code_re: Regex::new(r"`([^`\n]+)`")?,
    };
    let mut findings = Vec::new();
    for (abs, rel) in collect_markdown_files(&model.root) {
        if changed_files.is_some_and(|f| !f.contains(&rel)) {
            continue;
        }
        checker.scan_file(&abs, &rel, &mut findings);
    }
    Ok(findings)
}

struct DocChecker<'a> {
    model: &'a CodeModel,
    opts: &'a DocsOptions,
    scripts: ProjectScripts,
    link_re: Regex,
    code_re: Regex,
}

impl DocChecker<'_> {
    fn scan_file(&self, abs: &Path, rel: &str, out: &mut Vec<Finding>) {
        let Ok(raw) = std::fs::read_to_string(abs) else {
            return;
        };
        let doc_dir = abs.parent().unwrap_or(&self.model.root);
        let mut fence = FenceState::default();
        for (idx, line) in raw.lines().enumerate() {
            if fence.update_and_should_skip(line) {
                continue;
            }
            if !fence.in_fence {
                self.scan_markdown_links(line, (doc_dir, rel, idx + 1), out);
            }
            self.scan_inline_code_spans(line, (doc_dir, rel, idx + 1), out);
        }
    }

    fn scan_markdown_links(
        &self,
        line: &str,
        (doc_dir, rel, ln): (&Path, &str, usize),
        out: &mut Vec<Finding>,
    ) {
        for cap in self.link_re.captures_iter(line) {
            let target = cap[1].trim();
            if !is_ignorable_link(target) && !path_exists_in_repo(&self.model.root, doc_dir, target)
            {
                out.push(
                    Finding::new(
                        "CK_DOC_DEAD_PATH",
                        Blade::Docs,
                        Severity::Warning,
                        Span::lines(rel, ln, ln).with_symbol(target),
                    )
                    .with_advice(
                        format!("broken markdown link target `{target}`"),
                        "Update or remove the broken path reference in documentation.",
                    )
                    .with_impact(45.0),
                );
            }
        }
    }

    fn scan_inline_code_spans(
        &self,
        line: &str,
        (doc_dir, rel, ln): (&Path, &str, usize),
        out: &mut Vec<Finding>,
    ) {
        for cap in self.code_re.captures_iter(line) {
            let txt = cap[1].trim();
            if is_multiword_command(txt) {
                check_cli_command_flags((txt, &self.opts.known_cli_flags), (rel, ln), out);
                continue;
            }
            self.eval_inline_token(txt, (doc_dir, rel, ln), out);
        }
    }

    fn eval_inline_token(
        &self,
        txt: &str,
        (doc_dir, rel, ln): (&Path, &str, usize),
        out: &mut Vec<Finding>,
    ) {
        if looks_like_repo_path(txt)
            && !is_placeholder_path(txt)
            && !path_exists_in_repo(&self.model.root, doc_dir, txt)
        {
            out.push(doc_warning(
                "CK_DOC_DEAD_PATH",
                Span::lines(rel, ln, ln).with_symbol(txt),
                format!("documented file/directory path `{txt}` does not exist"),
                "Fix the path to match current repository layout.",
            ));
        } else if is_checkable_symbol(txt) && !symbol_exists_in_model(self.model, txt) {
            out.push(doc_warning(
                "CK_DOC_DEAD_SYMBOL",
                Span::lines(rel, ln, ln).with_symbol(txt),
                format!("documented symbol `{txt}` was not found in codebase"),
                "Update documentation to match renamed or removed symbol.",
            ));
        } else {
            check_script_ref((txt, &self.scripts), (rel, ln), out);
        }
    }
}

fn doc_warning(rule: &str, span: Span, msg: String, hint: &str) -> Finding {
    Finding::new(rule, Blade::Docs, Severity::Warning, span)
        .with_advice(msg, hint)
        .with_impact(40.0)
}

#[derive(Default)]
struct FenceState {
    in_fence: bool,
    skip_fence: bool,
}

impl FenceState {
    fn update_and_should_skip(&mut self, line: &str) -> bool {
        let trimmed = line.trim();
        if trimmed.starts_with("```") {
            if !self.in_fence {
                self.in_fence = true;
                let lang = trimmed.trim_start_matches('`').trim().to_ascii_lowercase();
                self.skip_fence = matches!(
                    lang.as_str(),
                    "text" | "output" | "json" | "mermaid" | "csv" | "console" | ""
                );
            } else {
                self.in_fence = false;
                self.skip_fence = false;
            }
            return true;
        }
        self.in_fence && self.skip_fence
    }
}

fn is_multiword_command(txt: &str) -> bool {
    txt.is_empty()
        || (txt.contains(' ')
            && !txt.starts_with("npm run ")
            && !txt.starts_with("just ")
            && !txt.starts_with("make "))
}

fn is_checkable_symbol(txt: &str) -> bool {
    txt.contains("::")
        && !txt.contains('*')
        && !txt.contains('<')
        && !txt.starts_with("std::")
        && !txt.starts_with("tokio::")
}

fn is_ignorable_link(target: &str) -> bool {
    target.starts_with("http://")
        || target.starts_with("https://")
        || target.starts_with("mailto:")
        || target.starts_with('#')
}

fn path_exists_in_repo(root: &Path, doc_dir: &Path, raw: &str) -> bool {
    let clean = raw.split('#').next().unwrap_or(raw).trim_end_matches('/');
    let rel_from_root = clean.trim_start_matches('/');
    root.join(rel_from_root).exists() || doc_dir.join(clean).exists()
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
    [
        "path/to", "<", ">", "{", "}", "[", "$", "*", "...", "foo", "example",
    ]
    .iter()
    .any(|p| s.contains(p))
}

fn symbol_exists_in_model(model: &CodeModel, sym: &str) -> bool {
    if model.items_by_qual.contains_key(sym) {
        return true;
    }
    let last = sym.rsplit("::").next().unwrap_or(sym);
    model.items_by_name.contains_key(last) || model.items.iter().any(|i| i.qual_name.ends_with(sym))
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
