//! Blade 12: Deterministic Markdown, AGENTS.md & Docstring Drift Detector.

mod project_cli;
mod scripts;

use std::collections::BTreeSet;
use std::path::Path;

use anyhow::Result;
use codeknife_core::finding::{Blade, Finding, Severity, Span};
use codeknife_core::model::{BoundaryKind, CodeModel};
use regex::Regex;

use self::project_cli::{ProjectCli, discover_project_cli};
use self::scripts::{
    ProjectScripts, check_cli_command_flags, check_script_ref, collect_markdown_files,
    collect_project_scripts,
};

#[derive(Debug, Clone, Default)]
pub struct DocsOptions {
    pub known_cli_flags: BTreeSet<String>,
}

/// Verifies file paths, symbol references, CLI flags, HTTP routes, and documented commands in Markdown files.
pub fn analyze(
    model: &CodeModel,
    changed_files: Option<&BTreeSet<String>>,
    opts: &DocsOptions,
) -> Result<Vec<Finding>> {
    let known_routes: BTreeSet<String> = model
        .contracts
        .iter()
        .filter(|c| c.kind == BoundaryKind::HttpRoute)
        .map(|c| normalize_route(&c.token))
        .collect();
    let checker = DocChecker {
        model,
        project_cli: discover_project_cli(model, &opts.known_cli_flags),
        known_routes,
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
    project_cli: ProjectCli,
    known_routes: BTreeSet<String>,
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
                check_cli_command_flags((txt, &self.project_cli), (rel, ln), out);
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
        } else if self.known_routes.len() >= 2 && is_checkable_api_route(txt) {
            check_dead_route(txt, &self.known_routes, (rel, ln), out);
        } else {
            check_script_ref((txt, &self.scripts), (rel, ln), out);
        }
    }
}

fn check_dead_route(
    txt: &str,
    known_routes: &BTreeSet<String>,
    (rel, ln): (&str, usize),
    out: &mut Vec<Finding>,
) {
    let norm = normalize_route(txt);
    if !known_routes.contains(&norm) {
        out.push(
            Finding::new(
                "CK_DOC_DEAD_ROUTE",
                Blade::Docs,
                Severity::Info,
                Span::lines(rel, ln, ln).with_symbol(txt),
            )
            .with_advice(
                format!("documented HTTP route `{txt}` was not found in registered routes"),
                "Update documentation or verify the route path matches your router handlers.",
            )
            .with_impact(35.0),
        );
    }
}

fn normalize_route(route: &str) -> String {
    let no_q = route.split('?').next().unwrap_or(route).trim();
    if no_q.len() > 1 {
        no_q.trim_end_matches('/').to_string()
    } else {
        no_q.to_string()
    }
}

fn is_checkable_api_route(txt: &str) -> bool {
    (txt.starts_with("/api/") || txt.starts_with("/v1/") || txt.starts_with("/v2/"))
        && !is_placeholder_path(txt)
        && !txt.contains('.')
        && !txt.contains(' ')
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
    target.contains("://")
        || target.starts_with("mailto:")
        || target.starts_with("tel:")
        || target.starts_with("data:")
        || target.starts_with('#')
        || is_all_caps_placeholder(target)
}

fn is_all_caps_placeholder(target: &str) -> bool {
    target.len() >= 4
        && !target.contains(['/', '.'])
        && target
            .chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
}

fn path_exists_in_repo(root: &Path, doc_dir: &Path, raw: &str) -> bool {
    let clean = raw.split('#').next().unwrap_or(raw).trim_end_matches('/');
    let rel_from_root = clean.trim_start_matches('/');
    if root.join(rel_from_root).exists() || doc_dir.join(clean).exists() {
        return true;
    }
    extensionless_doc_path_exists(root, doc_dir, (clean, rel_from_root))
}

fn extensionless_doc_path_exists(root: &Path, doc_dir: &Path, paths: (&str, &str)) -> bool {
    let (clean, rel_from_root) = paths;
    if Path::new(clean).extension().is_some() {
        return false;
    }
    [
        format!("{clean}.md"),
        format!("{clean}/index.md"),
        format!("{clean}/README.md"),
    ]
    .iter()
    .any(|candidate| {
        doc_dir.join(candidate).exists()
            || root
                .join(candidate.replacen(clean, rel_from_root, 1))
                .exists()
    })
}

fn looks_like_repo_path(s: &str) -> bool {
    if let Some(rest) = s.strip_prefix("./") {
        let segments: Vec<&str> = rest.split('/').filter(|p| !p.is_empty()).collect();
        return segments.len() >= 2 || segments.last().is_some_and(|last| last.contains('.'));
    }
    (s.starts_with("src/") || s.starts_with("crates/") || s.starts_with("tests/"))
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

    #[test]
    fn validates_generic_project_cli_flags_and_documented_http_routes() {
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("cli")).unwrap();
        std::fs::write(
            root.join("pyproject.toml"),
            "[project]\nname = \"mycli\"\n\n[project.scripts]\nmycli = \"cli.main:main\"\n",
        )
        .unwrap();
        std::fs::write(
            root.join("cli/main.py"),
            "import argparse\np = argparse.ArgumentParser()\np.add_argument(\"--dry-run\")\ndef routes(app):\n    app.get(\"/api/users\", lambda: None)\n    app.get(\"/api/health\", lambda: None)\n",
        )
        .unwrap();
        std::fs::write(
            root.join("README.md"),
            "Run `mycli --dry-run` or `mycli --bogus-flag` and call `/api/users` or `/api/removed`.\n",
        )
        .unwrap();

        let model = build_code_model(root, &Config::default()).unwrap();
        let findings = analyze(&model, None, &DocsOptions::default()).unwrap();
        let flag_hits: Vec<_> = findings
            .iter()
            .filter(|f| f.rule == "CK_DOC_DEAD_FLAG")
            .collect();
        assert_eq!(flag_hits.len(), 1);
        assert_eq!(
            flag_hits[0].location.symbol.as_deref(),
            Some("--bogus-flag")
        );

        let route_hits: Vec<_> = findings
            .iter()
            .filter(|f| f.rule == "CK_DOC_DEAD_ROUTE")
            .collect();
        assert_eq!(route_hits.len(), 1);
        assert_eq!(
            route_hits[0].location.symbol.as_deref(),
            Some("/api/removed")
        );
    }
    #[test]
    fn ignores_schemes_placeholders_extensionless_docs_and_package_subpaths() {
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("docs/guide")).unwrap();
        std::fs::create_dir_all(root.join("docs/home")).unwrap();
        std::fs::write(root.join("docs/guide/intro.md"), "# Intro\n").unwrap();
        std::fs::write(
            root.join("docs/home/index.md"),
            "[ctx](t3-context://v1/a/b) [ver](ENGLISH_VERSION_URL) [intro](../guide/intro) `./client` `./server`\n",
        )
        .unwrap();

        let model = build_code_model(root, &Config::default()).unwrap();
        let findings = analyze(&model, None, &DocsOptions::default()).unwrap();
        assert!(
            !findings.iter().any(|f| f.rule == "CK_DOC_DEAD_PATH"),
            "unexpected dead paths: {findings:?}"
        );
    }
}
