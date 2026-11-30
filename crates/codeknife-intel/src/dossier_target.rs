//! Target symbol/file resolution, blast enrichment, arch rules, and budgeted source excerpts.

use std::collections::BTreeSet;

use anyhow::{Result, bail};
use codeknife_blast::{BlastCone, BlastOptions, BlastResult, analyze as analyze_blast};
use codeknife_core::config::ArchConfig;
use codeknife_core::finding::Finding;
use codeknife_core::model::{CodeModel, FileId, ItemId};

use crate::dossier_types::{DossierInput, SourceExcerpt, TargetDossier};
use crate::reuse::{ReuseCandidate, ReuseQuery, find_reusable_symbols};

enum ResolvedTarget {
    File(FileId),
    Item(ItemId),
}

struct BlastSummary {
    callers: usize,
    files: usize,
    entrypoints: Vec<String>,
    tests: Vec<String>,
    contracts: Vec<String>,
}

pub(crate) fn build_target_details(
    input: &DossierInput<'_>,
    query: &str,
    budget: usize,
) -> Result<TargetDossier> {
    match resolve_target(input.model, query)? {
        ResolvedTarget::File(fid) => Ok(build_file_target(input, query, fid, budget)),
        ResolvedTarget::Item(iid) => Ok(build_item_target(input, query, iid, budget)),
    }
}

pub(crate) fn filter_target_findings(findings: &[Finding], target: &TargetDossier) -> Vec<Finding> {
    findings
        .iter()
        .filter(|f| {
            if f.location.file != target.file {
                return false;
            }
            let Some(ref sym) = target.symbol else {
                return true;
            };
            f.location.symbol.as_deref() == Some(sym.as_str())
                || (f.location.start_line <= target.end_line
                    && f.location.end_line >= target.start_line)
        })
        .cloned()
        .collect()
}

pub(crate) fn make_excerpt(
    file: &str,
    source: &str,
    (start_line, end_line): (usize, usize),
    max_chars: usize,
) -> SourceExcerpt {
    let lines: Vec<&str> = source.lines().collect();
    let s = start_line.max(1).min(lines.len().max(1));
    let e = end_line.max(s).min(lines.len().max(1));
    let mut buf = String::new();
    let mut last_rendered = s;
    for ln in s..=e {
        let Some(text) = lines.get(ln - 1) else {
            break;
        };
        let formatted = format!("{ln:>4} | {text}\n");
        if buf.len() + formatted.len() > max_chars {
            buf.push_str("  ... [truncated to --budget]\n");
            break;
        }
        buf.push_str(&formatted);
        last_rendered = ln;
    }
    SourceExcerpt {
        file: file.to_string(),
        start_line: s,
        end_line: last_rendered,
        content: buf,
    }
}

fn resolve_target(model: &CodeModel, raw: &str) -> Result<ResolvedTarget> {
    let norm = raw.trim().trim_start_matches("./");
    if let Some(&fid) = model.files_by_path.get(norm) {
        return Ok(ResolvedTarget::File(fid));
    }
    let suffix_hits: Vec<FileId> = model
        .files
        .iter()
        .filter(|f| f.path.ends_with(&format!("/{norm}")))
        .map(|f| f.id)
        .collect();
    if suffix_hits.len() == 1 {
        return Ok(ResolvedTarget::File(suffix_hits[0]));
    }
    if let Some(id) = find_item_target(model, norm) {
        return Ok(ResolvedTarget::Item(id));
    }
    bail!("target `{raw}` did not match any file or symbol in repository")
}

fn find_item_target(model: &CodeModel, norm: &str) -> Option<ItemId> {
    if let Some(id) = model
        .items
        .iter()
        .find(|i| i.qual_name == norm)
        .map(|i| i.id)
    {
        return Some(id);
    }
    if let Some(id) = model.items.iter().find(|i| i.name == norm).map(|i| i.id) {
        return Some(id);
    }
    let lower = norm.to_ascii_lowercase();
    model
        .items
        .iter()
        .find(|i| i.qual_name.eq_ignore_ascii_case(&lower) || i.name.eq_ignore_ascii_case(&lower))
        .map(|i| i.id)
}

fn build_file_target(
    input: &DossierInput<'_>,
    query: &str,
    fid: FileId,
    budget: usize,
) -> TargetDossier {
    let sf = input.model.file(fid);
    let blast_set: BTreeSet<String> = [sf.path.clone()].into_iter().collect();
    let blast = analyze_blast(
        input.model,
        input.graph,
        Some(&blast_set),
        &Default::default(),
    )
    .ok();
    let bs = summarize_file_blast(blast.as_ref());
    let excerpt = make_excerpt(&sf.path, &sf.source, (1, sf.total_lines), budget);
    TargetDossier {
        query: query.to_string(),
        resolved_kind: "file".into(),
        file: sf.path.clone(),
        symbol: None,
        start_line: 1,
        end_line: sf.total_lines.max(1),
        metrics_summary: format_file_metrics(sf),
        blast_callers: bs.callers,
        blast_files: bs.files,
        entrypoints: bs.entrypoints,
        covering_tests: bs.tests,
        boundary_contracts: bs.contracts,
        churn_commits: input.churn_counts.get(&sf.path).copied().unwrap_or(0),
        layer_rules: matching_arch_rules(input.arch, &sf.path),
        reusable_peers: query_peers(input, &sf.path, &sf.path),
        recipes: Vec::new(),
        excerpt: Some(excerpt),
    }
}

fn build_item_target(
    input: &DossierInput<'_>,
    query: &str,
    iid: ItemId,
    budget: usize,
) -> TargetDossier {
    let item = input.model.item(iid);
    let sf = input.model.file(item.file);
    let bs = summarize_item_blast(input, &item.qual_name);
    TargetDossier {
        query: query.to_string(),
        resolved_kind: "symbol".into(),
        file: sf.path.clone(),
        symbol: Some(item.qual_name.clone()),
        start_line: item.start_line,
        end_line: item.end_line,
        metrics_summary: format_item_metrics(item),
        blast_callers: bs.callers,
        blast_files: bs.files,
        entrypoints: bs.entrypoints,
        covering_tests: bs.tests,
        boundary_contracts: bs.contracts,
        churn_commits: input.churn_counts.get(&sf.path).copied().unwrap_or(0),
        layer_rules: matching_arch_rules(input.arch, &sf.path),
        reusable_peers: query_peers(input, &format!("{} {}", item.name, sf.path), &sf.path),
        recipes: Vec::new(),
        excerpt: Some(make_excerpt(
            &sf.path,
            &sf.source,
            (item.start_line, item.end_line),
            budget,
        )),
    }
}

fn format_file_metrics(sf: &codeknife_core::model::SourceFile) -> String {
    format!(
        "lang={} lines={} code={} comments={} suppressions={}",
        sf.language.as_str(),
        sf.total_lines,
        sf.code_lines,
        sf.comments.len(),
        sf.suppressions.len()
    )
}

fn format_item_metrics(item: &codeknife_core::model::Item) -> String {
    format!(
        "lines={} cc={} cog={} nesting={} params={}",
        item.metrics.lines,
        item.metrics.cyclomatic,
        item.metrics.cognitive,
        item.metrics.max_nesting,
        item.metrics.param_count
    )
}

fn summarize_item_blast(input: &DossierInput<'_>, qual_name: &str) -> BlastSummary {
    let blast = analyze_blast(
        input.model,
        input.graph,
        None,
        &BlastOptions {
            symbol: Some(qual_name.to_string()),
        },
    )
    .ok();
    let cone = blast.as_ref().and_then(|b| {
        b.symbol_cones
            .get(qual_name)
            .or_else(|| b.symbol_cones.values().next())
    });
    cone_to_summary(cone)
}

fn cone_to_summary(cone: Option<&BlastCone>) -> BlastSummary {
    BlastSummary {
        callers: cone.map_or(0, |c| c.upstream_callers),
        files: cone.map_or(0, |c| c.affected_files),
        entrypoints: cone.map_or_else(Vec::new, |c| c.entrypoints.clone()),
        tests: cone.map_or_else(Vec::new, |c| c.tests.clone()),
        contracts: cone.map_or_else(Vec::new, |c| c.boundary_hits.clone()),
    }
}

fn summarize_file_blast(blast: Option<&BlastResult>) -> BlastSummary {
    let Some(res) = blast else {
        return cone_to_summary(None);
    };
    let (mut callers, mut files) = (0usize, 0usize);
    let (mut entries, mut tests, mut contracts) =
        (BTreeSet::new(), BTreeSet::new(), BTreeSet::new());
    for cone in res.symbol_cones.values() {
        callers += cone.upstream_callers;
        files = files.max(cone.affected_files);
        entries.extend(cone.entrypoints.iter().cloned());
        tests.extend(cone.tests.iter().cloned());
        contracts.extend(cone.boundary_hits.iter().cloned());
    }
    BlastSummary {
        callers,
        files,
        entrypoints: entries.into_iter().take(6).collect(),
        tests: tests.into_iter().take(6).collect(),
        contracts: contracts.into_iter().take(6).collect(),
    }
}

fn query_peers(input: &DossierInput<'_>, query: &str, exclude_file: &str) -> Vec<ReuseCandidate> {
    find_reusable_symbols(
        input.model,
        input.graph,
        &ReuseQuery {
            query,
            lang: None,
            snippet: None,
            exclude_file: Some(exclude_file),
            top: 4,
        },
    )
    .candidates
}

fn matching_arch_rules(arch: Option<&ArchConfig>, file: &str) -> Vec<String> {
    let Some(cfg) = arch else {
        return Vec::new();
    };
    let mut rules = Vec::new();
    for layer in &cfg.layers {
        if layer.paths.iter().any(|p| glob_prefix_match(p, file)) {
            rules.push(format!("layer `{}`", layer.name));
        }
    }
    for d in &cfg.deny {
        if glob_prefix_match(&d.from, file) {
            let reason = d.reason.as_deref().unwrap_or("architectural boundary");
            rules.push(format!("deny `{} -> {}`: {reason}", d.from, d.to));
        }
    }
    rules
}

fn glob_prefix_match(pat: &str, file: &str) -> bool {
    let prefix = pat
        .trim_end_matches("/**")
        .trim_end_matches("/*")
        .trim_end_matches('*');
    file.starts_with(prefix) || file.contains(&format!("/{prefix}"))
}
