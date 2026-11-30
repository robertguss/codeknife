//! JSON payload assembly for the offline Garden Map (`nodes`, `edges`, `file_tiles`, `proposal`).

use std::collections::{BTreeMap, BTreeSet, HashMap};

use codeknife_core::finding::{Finding, Severity};
use codeknife_core::model::SourceFile;
use serde::Serialize;

use crate::MapInput;
use crate::edges::{MapEdge, ProposalDelta, build_edges_and_proposal};
use crate::health::compute_map_health;

#[derive(Serialize)]
pub(crate) struct MapPayload {
    pub repo_name: String,
    pub health_score: f32,
    pub health_grade: String,
    pub total_files: usize,
    pub total_functions: usize,
    pub errors: usize,
    pub warnings: usize,
    pub nodes: Vec<MapNode>,
    pub edges: Vec<MapEdge>,
    pub files: Vec<MapFileTile>,
    pub clones: Vec<MapCloneCluster>,
    pub proposal: Option<ProposalDelta>,
}

#[derive(Serialize)]
pub(crate) struct MapNode {
    pub id: String,
    pub label: String,
    pub dir_path: String,
    pub loc: usize,
    pub files: usize,
    pub findings: usize,
    pub max_crap: f64,
    pub churn_commits: usize,
    pub suppressions: usize,
    pub mutants_killed: usize,
    pub mutants_survived: usize,
    pub clone_hits: usize,
    pub depth_ratio: f64,
    pub total_items: usize,
    pub cycles: bool,
    pub top_findings: Vec<MapFinding>,
}

#[derive(Serialize)]
pub(crate) struct MapFinding {
    pub rule: String,
    pub severity: String,
    pub file: String,
    pub start_line: usize,
    pub message: String,
    pub fix_hint: String,
    pub impact_score: f32,
}

#[derive(Serialize)]
pub(crate) struct MapFileTile {
    pub path: String,
    pub module: String,
    pub lines: usize,
    pub crap_max: f64,
    pub churn: usize,
    pub suppressions: usize,
    pub mutants_survived: usize,
    pub findings_count: usize,
}

#[derive(Serialize)]
pub(crate) struct MapCloneCluster {
    pub signature: String,
    pub similarity: f64,
    pub locations: Vec<String>,
}

#[derive(Default)]
struct ModuleAccumulator {
    dir_path: String,
    loc: usize,
    files: usize,
    churn_commits: usize,
    suppressions: usize,
    mutants_killed: usize,
    mutants_survived: usize,
    max_crap: f64,
    findings: Vec<Finding>,
}

pub(crate) fn build_payload(input: &MapInput<'_>) -> MapPayload {
    let idx = MapIndices::collect(input);
    let (mod_acc, files) = collect_tiles_and_modules(input, &idx);
    let nodes = finalize_nodes(mod_acc, &idx);
    let (edges, proposal) = build_edges_and_proposal(
        input.model,
        input.current_arch,
        input.proposal_arch,
        &idx.cycle_mods,
    );
    let errors = count_severity(input.findings, Severity::Error);
    let warnings = count_severity(input.findings, Severity::Warning);
    let infos = count_severity(input.findings, Severity::Info);
    let total_loc: usize = nodes.iter().map(|n| n.loc).sum();
    let (health_score, health_grade) = compute_map_health((errors, warnings, infos), total_loc);
    let repo_name = input
        .root
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("repository")
        .to_string();
    MapPayload {
        repo_name,
        health_score,
        health_grade,
        total_files: input.model.files.len(),
        total_functions: input.metrics.functions.len(),
        errors,
        warnings,
        nodes,
        edges,
        files,
        clones: collect_clone_clusters(input),
        proposal,
    }
}

fn count_severity(findings: &[Finding], sev: Severity) -> usize {
    findings.iter().filter(|f| f.severity == sev).count()
}

fn collect_clone_clusters(input: &MapInput<'_>) -> Vec<MapCloneCluster> {
    input
        .metrics
        .clone_clusters
        .iter()
        .map(|c| MapCloneCluster {
            signature: c.signature.clone(),
            similarity: c.similarity,
            locations: c.locations.clone(),
        })
        .collect()
}

struct MapIndices<'a> {
    findings_by_file: HashMap<&'a str, Vec<&'a Finding>>,
    fn_crap_by_file: HashMap<&'a str, f64>,
    fn_mutants_by_file: HashMap<&'a str, (usize, usize)>,
    churn_by_file: HashMap<&'a str, usize>,
    clone_hits_by_mod: HashMap<String, usize>,
    cycle_mods: BTreeSet<String>,
    mod_meta: HashMap<String, (usize, usize)>,
}

impl<'a> MapIndices<'a> {
    fn collect(input: &'a MapInput<'a>) -> Self {
        let mut findings_by_file: HashMap<&str, Vec<&Finding>> = HashMap::new();
        for f in input.findings {
            findings_by_file
                .entry(f.location.file.as_str())
                .or_default()
                .push(f);
        }
        let (fn_crap_by_file, fn_mutants_by_file) = index_fn_metrics(input);
        let churn_by_file = input
            .metrics
            .files
            .iter()
            .map(|f| (f.path.as_str(), f.churn_commits))
            .collect();
        let cycle_mods = input
            .graph
            .module_cycles
            .iter()
            .flatten()
            .map(|&nid| input.model.module_qual_name(nid))
            .collect();
        let mod_meta = input
            .metrics
            .modules
            .iter()
            .map(|m| (m.qual_name.clone(), (m.shown_items, m.total_items)))
            .collect();
        Self {
            findings_by_file,
            fn_crap_by_file,
            fn_mutants_by_file,
            churn_by_file,
            clone_hits_by_mod: index_clone_hits(input),
            cycle_mods,
            mod_meta,
        }
    }
}

fn index_clone_hits(input: &MapInput<'_>) -> HashMap<String, usize> {
    let file_to_mod: HashMap<&str, String> = input
        .model
        .files
        .iter()
        .map(|f| (f.path.as_str(), input.model.module_qual_name(f.module)))
        .collect();
    let mut hits: HashMap<String, usize> = HashMap::new();
    for cc in &input.metrics.clone_clusters {
        for loc in &cc.locations {
            if let Some(m) = file_to_mod.get(loc.split(':').next().unwrap_or("")) {
                *hits.entry(m.clone()).or_insert(0) += 1;
            }
        }
    }
    hits
}

type FnMetricIndex<'a> = (HashMap<&'a str, f64>, HashMap<&'a str, (usize, usize)>);

fn index_fn_metrics<'a>(input: &'a MapInput<'a>) -> FnMetricIndex<'a> {
    let mut crap_map: HashMap<&'a str, f64> = HashMap::new();
    let mut mut_map: HashMap<&'a str, (usize, usize)> = HashMap::new();
    for fm in &input.metrics.functions {
        if let Some(crap) = fm.crap {
            let e = crap_map.entry(fm.file.as_str()).or_insert(0.0);
            *e = e.max(crap);
        }
        let m = mut_map.entry(fm.file.as_str()).or_insert((0, 0));
        m.0 += fm.mutants_killed;
        m.1 += fm.mutants_survived;
    }
    (crap_map, mut_map)
}

fn collect_tiles_and_modules(
    input: &MapInput<'_>,
    idx: &MapIndices<'_>,
) -> (BTreeMap<String, ModuleAccumulator>, Vec<MapFileTile>) {
    let mut mod_acc: BTreeMap<String, ModuleAccumulator> = BTreeMap::new();
    let mut file_tiles = Vec::new();
    for sf in &input.model.files {
        file_tiles.push(accumulate_file(input, sf, idx, &mut mod_acc));
    }
    (mod_acc, file_tiles)
}

fn accumulate_file(
    input: &MapInput<'_>,
    sf: &SourceFile,
    idx: &MapIndices<'_>,
    mod_acc: &mut BTreeMap<String, ModuleAccumulator>,
) -> MapFileTile {
    let mod_id = input.model.module_qual_name(sf.module);
    let dir = input
        .model
        .tree
        .get(sf.module)
        .map(|n| n.dir_path.clone())
        .unwrap_or_default();
    let tile = idx.build_file_tile(mod_id.clone(), sf);
    let ff = idx
        .findings_by_file
        .get(sf.path.as_str())
        .map_or(&[][..], Vec::as_slice);
    let killed = idx
        .fn_mutants_by_file
        .get(sf.path.as_str())
        .map_or(0, |m| m.0);
    let acc = mod_acc.entry(mod_id).or_insert_with(|| ModuleAccumulator {
        dir_path: dir,
        ..Default::default()
    });
    acc.add_file(&tile, killed, ff);
    tile
}

impl MapIndices<'_> {
    fn build_file_tile(&self, module: String, sf: &SourceFile) -> MapFileTile {
        let p = sf.path.as_str();
        let crap_max = self.fn_crap_by_file.get(p).copied().unwrap_or(0.0);
        let churn = self.churn_by_file.get(p).copied().unwrap_or(0);
        let survived = self.fn_mutants_by_file.get(p).map_or(0, |m| m.1);
        let findings_count = self.findings_by_file.get(p).map_or(0, Vec::len);
        MapFileTile {
            path: sf.path.clone(),
            module,
            lines: sf.total_lines,
            crap_max,
            churn,
            suppressions: sf.suppressions.len(),
            mutants_survived: survived,
            findings_count,
        }
    }
}

impl ModuleAccumulator {
    fn add_file(&mut self, tile: &MapFileTile, killed: usize, ff: &[&Finding]) {
        self.loc += tile.lines;
        self.files += 1;
        self.churn_commits = self.churn_commits.max(tile.churn);
        self.suppressions += tile.suppressions;
        self.mutants_killed += killed;
        self.mutants_survived += tile.mutants_survived;
        self.max_crap = self.max_crap.max(tile.crap_max);
        self.findings.extend(ff.iter().copied().cloned());
    }

    fn take_top_findings(&mut self) -> Vec<MapFinding> {
        self.findings.sort_by(|a, b| {
            b.impact_score
                .partial_cmp(&a.impact_score)
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        std::mem::take(&mut self.findings)
            .into_iter()
            .take(15)
            .map(to_map_finding)
            .collect()
    }
}

fn finalize_nodes(
    mod_acc: BTreeMap<String, ModuleAccumulator>,
    idx: &MapIndices<'_>,
) -> Vec<MapNode> {
    mod_acc
        .into_iter()
        .map(|(id, acc)| build_map_node(id, acc, idx))
        .collect()
}

fn build_map_node(id: String, mut acc: ModuleAccumulator, idx: &MapIndices<'_>) -> MapNode {
    let (shown, total) = idx.mod_meta.get(&id).copied().unwrap_or((0, 0));
    let depth_ratio = if total > 0 {
        shown as f64 / total as f64
    } else {
        0.0
    };
    let label = id
        .rsplit([':', '/', '.'])
        .next()
        .filter(|s| !s.is_empty())
        .unwrap_or(&id)
        .to_string();
    let finding_count = acc.findings.len();
    let top_findings = acc.take_top_findings();
    MapNode {
        cycles: idx.cycle_mods.contains(&id),
        clone_hits: idx.clone_hits_by_mod.get(&id).copied().unwrap_or(0),
        id,
        label,
        dir_path: acc.dir_path,
        loc: acc.loc,
        files: acc.files,
        findings: finding_count,
        max_crap: acc.max_crap,
        churn_commits: acc.churn_commits,
        suppressions: acc.suppressions,
        mutants_killed: acc.mutants_killed,
        mutants_survived: acc.mutants_survived,
        depth_ratio,
        total_items: total,
        top_findings,
    }
}

fn to_map_finding(f: Finding) -> MapFinding {
    MapFinding {
        rule: f.rule,
        severity: f.severity.as_str().into(),
        file: f.location.file,
        start_line: f.location.start_line,
        message: f.message,
        fix_hint: f.fix_hint,
        impact_score: f.impact_score,
    }
}
