//! Repository context loader and deterministic finding ordering.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use anyhow::Result;
use codeknife_core::config::{ArchConfig, Config};
use codeknife_core::finding::Finding;
use codeknife_core::git::{ChangedFile, GitContext};
use codeknife_core::graph::Graph;
use codeknife_core::model::CodeModel;
use codeknife_lang::build_code_model_with_cache;

use crate::cli::Cli;

#[derive(Debug, Clone, Default)]
pub(crate) struct RunScope {
    pub strict: bool,
    pub no_cache: bool,
    pub changed: bool,
    pub since: Option<String>,
}

impl RunScope {
    pub fn from_cli(cli: &Cli) -> Self {
        Self {
            strict: cli.strict,
            no_cache: cli.no_cache,
            changed: cli.changed,
            since: cli.since.clone(),
        }
    }
}

pub(crate) struct AnalysisContext {
    pub cfg: Config,
    pub arch: Option<ArchConfig>,
    pub model: CodeModel,
    pub graph: Graph,
    pub changed: Option<BTreeSet<String>>,
    pub changed_map: Option<BTreeMap<String, ChangedFile>>,
}

pub(crate) fn load_context(cli: &Cli, root: &Path) -> Result<AnalysisContext> {
    load_context_scoped(&RunScope::from_cli(cli), root)
}

pub(crate) fn load_context_scoped(scope: &RunScope, root: &Path) -> Result<AnalysisContext> {
    let cfg = Config::load(root, scope.strict)?;
    let arch = ArchConfig::load(root)?;
    let model = build_code_model_with_cache(root, &cfg, !scope.no_cache)?;
    let graph = Graph::build(&model);
    let (changed, changed_map) = if scope.changed {
        let (set, map) = discover_changed(root, scope.since.as_deref())?;
        (Some(set), Some(map))
    } else {
        (None, None)
    };
    Ok(AnalysisContext {
        cfg,
        arch,
        model,
        graph,
        changed,
        changed_map,
    })
}

fn discover_changed(
    root: &Path,
    since: Option<&str>,
) -> Result<(BTreeSet<String>, BTreeMap<String, ChangedFile>)> {
    let mut set = BTreeSet::new();
    let map = if let Some(git) = GitContext::discover(root)? {
        let cf = git.changed_files(since)?;
        for k in cf.keys() {
            set.insert(k.clone());
        }
        cf
    } else {
        BTreeMap::new()
    };
    Ok((set, map))
}

pub(crate) fn resolve_changed_or_all(
    root: &Path,
    scope: &RunScope,
    ctx: &AnalysisContext,
) -> Result<BTreeSet<String>> {
    if let Some(ref set) = ctx.changed {
        return Ok(set.clone());
    }
    if let Some(git) = GitContext::discover(root)? {
        let cf = git.changed_files(scope.since.as_deref())?;
        if !cf.is_empty() {
            return Ok(cf.into_keys().collect());
        }
    }
    Ok(ctx.model.files.iter().map(|f| f.path.clone()).collect())
}

pub(crate) fn sort_findings(findings: &mut [Finding]) {
    findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| {
                b.impact_score
                    .partial_cmp(&a.impact_score)
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
            .then_with(|| a.location.file.cmp(&b.location.file))
            .then_with(|| a.location.start_line.cmp(&b.location.start_line))
            .then_with(|| a.rule.cmp(&b.rule))
    });
}
