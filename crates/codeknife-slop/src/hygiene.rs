//! Hygiene, stub/placeholder, guard-scatter, and `.env.example` wiring checks.

use std::collections::{BTreeSet, HashMap};

use codeknife_core::config::{Config, Strictness};
use codeknife_core::finding::{Blade, Finding, Severity, Span};
use codeknife_core::graph::Graph;
use codeknife_core::model::{BoundaryKind, CodeModel, SourceFile};
use tree_sitter::Node;

pub(crate) struct FileHygieneCtx<'a> {
    pub file: &'a SourceFile,
    pub cfg: &'a Config,
}

impl FileHygieneCtx<'_> {
    pub(crate) fn check_node(
        &self,
        node: Node<'_>,
        txt: &str,
        line: usize,
        out: &mut Vec<Finding>,
    ) {
        let kind = node.kind();
        let span = Span::lines(&self.file.path, line, line);
        if kind == "macro_invocation"
            && (txt.starts_with("todo!") || txt.starts_with("unimplemented!"))
        {
            out.push(
                Finding::new("CK_SLOP_STUB_HANDLER", Blade::Slop, Severity::Error, span)
                    .with_advice(
                        "unfinished `todo!()` / `unimplemented!()` stub in production code",
                        "Implement the branch or return an explicit typed error.",
                    )
                    .with_impact(75.0),
            );
            return;
        }
        if is_debug_leftover(kind, txt) {
            out.push(
                Finding::new(
                    "CK_SLOP_DEBUG_LEFTOVER",
                    Blade::Slop,
                    Severity::Warning,
                    span,
                )
                .with_advice(
                    "leftover debug macro/breakpoint in production code",
                    "Remove debugging calls before committing.",
                )
                .with_impact(45.0),
            );
            return;
        }
        self.check_placeholder_string(node, txt, line, out);
    }

    fn check_placeholder_string(
        &self,
        node: Node<'_>,
        txt: &str,
        line: usize,
        out: &mut Vec<Finding>,
    ) {
        if !matches!(
            node.kind(),
            "string_literal" | "string" | "interpreted_string_literal" | "raw_string_literal"
        ) {
            return;
        }
        let unquoted = txt
            .trim_matches(['"', '\'', '`'])
            .trim()
            .to_ascii_lowercase();
        let is_placeholder = ["changeme", "lorem ipsum", "replace_me"].contains(&unquoted.as_str())
            || unquoted.starts_with("your-api-key")
            || (self.cfg.strictness == Strictness::Strict
                && ["placeholder", "todo"].contains(&unquoted.as_str()));
        if is_placeholder && !inside_detector_comparison(node, self.file.source.as_bytes()) {
            out.push(
                Finding::new(
                    "CK_SLOP_PLACEHOLDER",
                    Blade::Slop,
                    Severity::Warning,
                    Span::lines(&self.file.path, line, line),
                )
                .with_advice(
                    "placeholder string literal left in production code",
                    "Replace placeholder text with real configuration or fixture data.",
                )
                .with_impact(50.0),
            );
        }
    }
}

fn is_debug_leftover(kind: &str, txt: &str) -> bool {
    (kind == "macro_invocation" && txt.starts_with("dbg!"))
        || (matches!(kind, "call_expression" | "call")
            && (txt.starts_with("breakpoint(") || txt.starts_with("pdb.set_trace(")))
}

fn inside_detector_comparison(node: Node<'_>, bytes: &[u8]) -> bool {
    node.parent()
        .into_iter()
        .chain(node.parent().and_then(|p| p.parent()))
        .chain(
            node.parent()
                .and_then(|p| p.parent())
                .and_then(|p| p.parent()),
        )
        .filter_map(|n| n.utf8_text(bytes).ok())
        .any(|p| p.contains("==") || p.contains(".contains(") || p.contains(".starts_with("))
}

pub(crate) fn check_guard_scatter(
    model: &CodeModel,
    graph: &Graph,
    changed_files: Option<&BTreeSet<String>>,
    out: &mut Vec<Finding>,
) {
    for item in &model.items {
        if item.guarded_params.is_empty() || item.is_test {
            continue;
        }
        let file = model.file(item.file);
        if changed_files.is_some_and(|f| !f.contains(&file.path)) {
            continue;
        }
        let guarded_callers = graph.inbound_calls.get(&item.id).map_or(0, |callers| {
            callers
                .iter()
                .filter(|&&cid| !model.item(cid).guarded_params.is_empty())
                .count()
        });
        if guarded_callers >= 2 {
            out.push(guard_scatter_finding(&file.path, item, guarded_callers));
        }
    }
}

fn guard_scatter_finding(
    path: &str,
    item: &codeknife_core::model::Item,
    guarded_callers: usize,
) -> Finding {
    Finding::new(
        "CK_SLOP_GUARD_SCATTER",
        Blade::Slop,
        Severity::Info,
        Span::lines(path, item.start_line, item.end_line).with_symbol(item.qual_name.clone()),
    )
    .with_advice(
        format!(
            "`{}` re-validates parameter(s) [{}] already guarded by {guarded_callers} callers",
            item.name,
            item.guarded_params.join(", ")
        ),
        "Parse and validate once at the system boundary (`boundary-discipline`), then trust internal types.",
    )
    .with_impact(35.0)
}

pub(crate) fn check_unwired_env(
    model: &CodeModel,
    changed_files: Option<&BTreeSet<String>>,
    out: &mut Vec<Finding>,
) {
    let Ok(raw) = std::fs::read_to_string(model.root.join(".env.example")) else {
        return;
    };
    let declared: BTreeSet<String> = raw
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .filter_map(|l| l.split_once('=').map(|(k, _)| k.trim().to_string()))
        .collect();
    let mut seen = HashMap::new();
    for tok in &model.contracts {
        if tok.kind != BoundaryKind::EnvVar {
            continue;
        }
        let file = model.file(tok.file);
        if !file.is_test_file
            && changed_files.is_none_or(|f| f.contains(&file.path))
            && !declared.contains(&tok.token)
            && seen.insert(tok.token.clone(), ()).is_none()
        {
            out.push(unwired_env_finding(&file.path, tok.line, &tok.token));
        }
    }
}

fn unwired_env_finding(path: &str, line: usize, token: &str) -> Finding {
    Finding::new(
        "CK_SLOP_UNWIRED_ENV",
        Blade::Slop,
        Severity::Info,
        Span::lines(path, line, line).with_symbol(token.to_string()),
    )
    .with_advice(
        format!("env var `{token}` read in code is missing from `.env.example`"),
        "Document the required/optional env variable in `.env.example`.",
    )
    .with_impact(25.0)
}
