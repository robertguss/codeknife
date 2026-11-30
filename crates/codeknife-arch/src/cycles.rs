//! Module dependency cycle and mutual tangle detection using `Graph`.

use std::collections::{BTreeSet, HashMap};

use codeknife_core::finding::{
    AsciiPicture, Blade, Finding, PictureStep, RelatedSpan, Severity, Span,
};
use codeknife_core::graph::Graph;
use codeknife_core::model::{CodeModel, NodeId, ThingId};

use crate::scope::module_touches_changed;

type EdgeSitesMap = HashMap<(NodeId, NodeId), Vec<(String, usize, String)>>;

pub(crate) struct CycleAnalyzer<'a> {
    model: &'a CodeModel,
    graph: &'a Graph,
    held: usize,
    changed: Option<&'a BTreeSet<String>>,
    out: Vec<Finding>,
}

impl<'a> CycleAnalyzer<'a> {
    pub(crate) fn run(
        model: &'a CodeModel,
        graph: &'a Graph,
        held: usize,
        changed: Option<&'a BTreeSet<String>>,
    ) -> Vec<Finding> {
        let mut runner = Self {
            model,
            graph,
            held,
            changed,
            out: Vec::new(),
        };
        runner.check_module_cycles();
        runner.check_tangles();
        runner.out
    }

    fn check_module_cycles(&mut self) {
        let edges_between = collect_cross_module_sites(self.model);
        for cycle in &self.graph.module_cycles {
            if !cycle
                .iter()
                .any(|&m| module_touches_changed(self.model, m, self.changed))
            {
                continue;
            }
            self.emit_cycle_finding(cycle, &edges_between);
        }
    }

    fn emit_cycle_finding(&mut self, cycle: &[NodeId], edges_between: &EdgeSitesMap) {
        let names: Vec<String> = cycle
            .iter()
            .filter_map(|&m| self.model.tree.get(m).map(|n| n.qual_name.clone()))
            .collect();
        let (steps, evidence) = build_cycle_steps(self.model, cycle, edges_between);
        let primary = evidence
            .first()
            .map(|e| Span::lines(&e.file, e.line, e.line))
            .unwrap_or_else(|| Span::lines(".", 1, 1))
            .with_symbol(names.join(" -> "));
        self.out.push(
            Finding::new("CK_ARCH_MODULE_CYCLE", Blade::Arch, Severity::Error, primary)
                .with_advice(
                    format!(
                        "module dependency cycle across {} modules: {}",
                        cycle.len(),
                        names.join(" <-> ")
                    ),
                    "Invert the dependency or extract shared types/traits into a lower-layer module so imports form a DAG.",
                )
                .with_impact(85.0)
                .with_evidence(evidence)
                .with_picture(AsciiPicture::Circle { steps, rest: None }),
        );
    }

    fn check_tangles(&mut self) {
        for tangle in &self.graph.tangles {
            let (modules, touches_changed) = self.inspect_tangle_scope(tangle);
            if !touches_changed || (modules.len() <= 1 && tangle.len() <= self.held) {
                continue;
            }
            self.emit_tangle_finding(tangle, modules.len());
        }
    }

    fn inspect_tangle_scope(&self, tangle: &[ThingId]) -> (BTreeSet<NodeId>, bool) {
        let mut modules = BTreeSet::new();
        let mut touches_changed = self.changed.is_none();
        for &tid in tangle {
            let t = &self.graph.things[tid.0 as usize];
            modules.insert(t.home);
            if let Some(filter) = self.changed
                && filter.contains(&self.model.file(self.model.item(t.item).file).path)
            {
                touches_changed = true;
            }
        }
        (modules, touches_changed)
    }

    fn emit_tangle_finding(&mut self, tangle: &[ThingId], mod_count: usize) {
        let first_t = &self.graph.things[tangle[0].0 as usize];
        let first_item = self.model.item(first_t.item);
        let first_file = &self.model.file(first_item.file).path;
        let span = Span::lines(first_file, first_item.start_line, first_item.end_line)
            .with_symbol(first_t.name.clone());
        let steps = tangle
            .iter()
            .take(self.held)
            .map(|&tid| {
                let t = &self.graph.things[tid.0 as usize];
                let it = self.model.item(t.item);
                let fp = &self.model.file(it.file).path;
                PictureStep {
                    member: t.name.clone(),
                    site: format!("{fp}:{}", it.start_line),
                    uses: "mutually coupled".into(),
                }
            })
            .collect();
        let rest = (tangle.len() > self.held)
            .then(|| format!("... and {} more coupled items", tangle.len() - self.held));
        self.out.push(
            Finding::new("CK_ARCH_TANGLE", Blade::Arch, Severity::Warning, span)
                .with_advice(
                    format!(
                        "tangled component: {} items mutually depend on each other across {} module(s)",
                        tangle.len(),
                        mod_count
                    ),
                    "Break mutual dependencies by introducing an orchestrator above them or decoupling shared state.",
                )
                .with_impact(75.0)
                .with_picture(AsciiPicture::Circle { steps, rest }),
        );
    }
}

fn collect_cross_module_sites(model: &CodeModel) -> EdgeSitesMap {
    let mut edges: EdgeSitesMap = HashMap::new();
    for imp in &model.imports {
        if imp.from_module != imp.to_module {
            let fpath = model.file(imp.from_file).path.clone();
            edges
                .entry((imp.from_module, imp.to_module))
                .or_default()
                .push((fpath, imp.line, format!("imports `{}`", imp.raw_path)));
        }
    }
    for r in &model.references {
        if !r.in_test
            && let Some(tm) = r.target_module
            && tm != r.from_module
        {
            let fpath = model.file(r.from_file).path.clone();
            edges.entry((r.from_module, tm)).or_default().push((
                fpath,
                r.line,
                format!("uses `{}`", r.target_name),
            ));
        }
    }
    edges
}

fn build_cycle_steps(
    model: &CodeModel,
    cycle: &[NodeId],
    edges_between: &EdgeSitesMap,
) -> (Vec<PictureStep>, Vec<RelatedSpan>) {
    let mut steps = Vec::new();
    let mut evidence = Vec::new();
    for i in 0..cycle.len() {
        let from = cycle[i];
        let to = cycle[(i + 1) % cycle.len()];
        let from_name = model
            .tree
            .get(from)
            .map(|n| n.qual_name.clone())
            .unwrap_or_default();
        if let Some(sites) = edges_between.get(&(from, to))
            && let Some((f, ln, desc)) = sites.first()
        {
            steps.push(PictureStep {
                member: from_name,
                site: format!("{f}:{ln}"),
                uses: desc.clone(),
            });
            evidence.push(RelatedSpan {
                file: f.clone(),
                line: *ln,
                label: desc.clone(),
            });
        }
    }
    (steps, evidence)
}
