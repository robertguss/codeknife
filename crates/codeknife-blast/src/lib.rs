//! Blade 10: Reverse-BFS transitive caller cone & cross-boundary SQL/HTTP/env/wire contract blast radius.

mod graph;

use std::collections::{BTreeMap, BTreeSet, HashMap};

use anyhow::Result;
use codeknife_core::finding::{AsciiPicture, Blade, Finding, RelatedSpan, Severity, Span};
use codeknife_core::graph::Graph;
use codeknife_core::model::{BoundaryKind, BoundaryToken, CodeModel, Item, ItemId, ItemKind};

use self::graph::{
    ContractKeyIndex, TargetSpec, index_contracts, index_contracts_by_item, index_test_callers,
    reverse_bfs_with_tests, select_targets,
};

#[derive(Debug, Clone, Default)]
pub struct BlastOptions {
    pub symbol: Option<String>,
}

#[derive(Debug, Clone)]
pub struct BlastCone {
    pub symbol: String,
    pub file: String,
    pub upstream_callers: usize,
    pub affected_files: usize,
    pub entrypoints: Vec<String>,
    pub tests: Vec<String>,
    pub boundary_hits: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub struct BlastResult {
    pub findings: Vec<Finding>,
    pub symbol_cones: BTreeMap<String, BlastCone>,
    pub notes: Vec<String>,
}

/// Traces upstream caller cones and cross-language boundary contracts for targeted or changed symbols.
pub fn analyze(
    model: &CodeModel,
    graph: &Graph,
    changed_files: Option<&BTreeSet<String>>,
    opts: &BlastOptions,
) -> Result<BlastResult> {
    let mut res = BlastResult::default();
    let spec = TargetSpec {
        changed_files,
        requested_symbol: opts.symbol.as_deref(),
    };
    let targets = select_targets(model, graph, &spec, &mut res.notes);
    if targets.is_empty() && opts.symbol.is_some() {
        return Ok(res);
    }
    let analyzer = BlastAnalyzer {
        model,
        graph,
        contracts_by_key: index_contracts(model),
        contracts_by_item: index_contracts_by_item(model),
        test_inbound: index_test_callers(model),
        explicit_mode: opts.symbol.is_some() || changed_files.is_some(),
    };
    for target_id in targets {
        analyzer.evaluate_target(target_id, &mut res);
    }
    Ok(res)
}

struct BlastAnalyzer<'a> {
    model: &'a CodeModel,
    graph: &'a Graph,
    contracts_by_key: ContractKeyIndex<'a>,
    contracts_by_item: HashMap<ItemId, Vec<&'a BoundaryToken>>,
    test_inbound: HashMap<ItemId, Vec<ItemId>>,
    explicit_mode: bool,
}

impl BlastAnalyzer<'_> {
    fn evaluate_target(&self, target_id: ItemId, res: &mut BlastResult) {
        let target = self.model.item(target_id);
        let target_file = &self.model.file(target.file).path;
        let (cone_ids, test_ids) =
            reverse_bfs_with_tests(self.graph, &self.test_inbound, target_id);
        let mut acc = ConeAcc::new(target_file);
        self.collect_test_coverage(&test_ids, &mut acc);
        self.collect_caller_cone(target_id, &target.name, &cone_ids, &mut acc);
        let (boundary_hits, contract_spans) = self.collect_contract_hits(&cone_ids);
        let cone = BlastCone {
            symbol: target.qual_name.clone(),
            file: target_file.clone(),
            upstream_callers: acc.upstream_callers,
            affected_files: acc.affected_files.len(),
            entrypoints: acc.entrypoints.into_iter().collect(),
            tests: acc.tests.into_iter().collect(),
            boundary_hits: boundary_hits.into_iter().collect(),
        };
        if self.should_emit_impact(&cone) {
            res.findings
                .push(self.impact_finding(target, target_file, &cone, acc.evidence));
        }
        if !contract_spans.is_empty() {
            res.findings
                .push(self.contract_finding(target, target_file, &cone, contract_spans));
        }
        res.symbol_cones.insert(target.qual_name.clone(), cone);
    }

    fn collect_test_coverage(&self, test_ids: &[ItemId], acc: &mut ConeAcc) {
        for &tid in test_ids {
            let t_item = self.model.item(tid);
            let t_path = &self.model.file(t_item.file).path;
            acc.tests.insert(t_item.qual_name.clone());
            if acc.evidence.len() < 10 {
                acc.evidence.push(RelatedSpan {
                    file: t_path.clone(),
                    line: t_item.start_line,
                    label: format!("covering test: {}", t_item.qual_name),
                });
            }
        }
    }

    fn collect_caller_cone(
        &self,
        target_id: ItemId,
        target_name: &str,
        cone_ids: &[ItemId],
        acc: &mut ConeAcc,
    ) {
        for &id in cone_ids {
            let item = self.model.item(id);
            let item_file = self.model.file(item.file);
            acc.affected_files.insert(item_file.path.clone());
            if id != target_id {
                acc.upstream_callers += 1;
            }
            if item.is_test || item_file.is_test_file {
                acc.tests.insert(item.qual_name.clone());
            } else if item.is_entrypoint
                || matches!(item.kind, ItemKind::Route)
                || (item_file.is_entry_file && id != target_id)
            {
                acc.entrypoints.insert(item.qual_name.clone());
                acc.push_evidence(
                    &item_file.path,
                    item.start_line,
                    format!("entrypoint reaches {target_name} via caller cone"),
                );
            } else if id != target_id {
                acc.push_evidence(
                    &item_file.path,
                    item.start_line,
                    format!("caller: {}", item.qual_name),
                );
            }
        }
    }

    fn collect_contract_hits(&self, cone_ids: &[ItemId]) -> (BTreeSet<String>, Vec<RelatedSpan>) {
        let mut hits = BTreeSet::new();
        let mut spans = Vec::new();
        for &id in cone_ids {
            for tok in self.contracts_by_item.get(&id).into_iter().flatten() {
                self.record_token_peers(tok, &mut hits, &mut spans);
            }
        }
        (hits, spans)
    }

    fn record_token_peers(
        &self,
        tok: &BoundaryToken,
        hits: &mut BTreeSet<String>,
        spans: &mut Vec<RelatedSpan>,
    ) {
        let norm_key = tok.token.trim().to_ascii_lowercase();
        let Some(peers) = self.contracts_by_key.get(&(tok.kind, norm_key)) else {
            return;
        };
        if peers.len() <= 1 {
            return;
        }
        let peer_langs: BTreeSet<_> = peers
            .iter()
            .map(|p| self.model.file(p.file).language)
            .collect();
        let label = format!("{}:{}", kind_tag(tok.kind), tok.token);
        hits.insert(label.clone());
        for p in peers {
            let pf = self.model.file(p.file);
            if (p.file != tok.file || peer_langs.len() > 1) && spans.len() < 10 {
                spans.push(RelatedSpan {
                    file: pf.path.clone(),
                    line: p.line,
                    label: format!("{label} consumer ({})", pf.language.as_str()),
                });
            }
        }
    }

    fn should_emit_impact(&self, cone: &BlastCone) -> bool {
        self.explicit_mode
            || (cone.affected_files >= 4
                && (!cone.entrypoints.is_empty() || cone.upstream_callers >= 5))
    }

    fn impact_finding(
        &self,
        target: &Item,
        target_file: &str,
        cone: &BlastCone,
        evidence: Vec<RelatedSpan>,
    ) -> Finding {
        let unguarded = cone.affected_files >= 4 && cone.tests.is_empty() && !target.is_entrypoint;
        let severity = if unguarded
            || (self.explicit_mode && cone.affected_files >= 5 && cone.tests.is_empty())
        {
            Severity::Warning
        } else {
            Severity::Info
        };
        let hint = if cone.tests.is_empty() {
            "Add tests covering the affected entrypoints before modifying this symbol."
        } else {
            "Verify the impacted entrypoints and callers listed in evidence."
        };
        Finding::new(
            "CK_BLAST_IMPACT",
            Blade::Blast,
            severity,
            Span::lines(target_file, target.start_line, target.end_line).with_symbol(&target.qual_name),
        )
        .with_advice(
            format!(
                "Blast radius for `{}`: {} upstream caller(s) across {} file(s), {} entrypoint(s), {} test(s)",
                target.qual_name, cone.upstream_callers, cone.affected_files, cone.entrypoints.len(), cone.tests.len()
            ),
            hint,
        )
        .with_impact(if severity == Severity::Warning { 74.0 } else { 35.0 })
        .with_metric(cone.affected_files as f64)
        .with_picture(AsciiPicture::Bar { label: "blast".into(), length: cone.affected_files.clamp(1, 30), most: 30 })
        .with_evidence(evidence)
    }

    fn contract_finding(
        &self,
        target: &Item,
        target_file: &str,
        cone: &BlastCone,
        contract_spans: Vec<RelatedSpan>,
    ) -> Finding {
        let severity = if self.explicit_mode {
            Severity::Warning
        } else {
            Severity::Info
        };
        Finding::new(
            "CK_BLAST_CONTRACT",
            Blade::Blast,
            severity,
            Span::lines(target_file, target.start_line, target.end_line)
                .with_symbol(&target.qual_name),
        )
        .with_advice(
            format!(
                "Cross-boundary contract in `{}` touches [{}] shared across {} peer reference(s)",
                target.qual_name,
                cone.boundary_hits.join(", "),
                contract_spans.len()
            ),
            "Keep producer and cross-file/cross-language contract consumers synchronized.",
        )
        .with_impact(if severity == Severity::Warning {
            78.0
        } else {
            40.0
        })
        .with_metric(contract_spans.len() as f64)
        .with_evidence(contract_spans)
    }
}

struct ConeAcc {
    affected_files: BTreeSet<String>,
    upstream_callers: usize,
    entrypoints: BTreeSet<String>,
    tests: BTreeSet<String>,
    evidence: Vec<RelatedSpan>,
}

impl ConeAcc {
    fn new(target_file: &str) -> Self {
        let mut affected_files = BTreeSet::new();
        affected_files.insert(target_file.to_string());
        Self {
            affected_files,
            upstream_callers: 0,
            entrypoints: BTreeSet::new(),
            tests: BTreeSet::new(),
            evidence: Vec::new(),
        }
    }

    fn push_evidence(&mut self, file: &str, line: usize, label: String) {
        if self.evidence.len() < 8 {
            self.evidence.push(RelatedSpan {
                file: file.to_string(),
                line,
                label,
            });
        }
    }
}

fn kind_tag(kind: BoundaryKind) -> &'static str {
    match kind {
        BoundaryKind::SqlTable => "sql",
        BoundaryKind::HttpRoute => "http",
        BoundaryKind::EnvVar => "env",
        BoundaryKind::WireKey => "wire",
        BoundaryKind::FeatureFlag => "flag",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use codeknife_core::config::Config;
    use codeknife_lang::build_code_model;
    use tempfile::TempDir;

    #[test]
    fn traces_caller_cone_and_cross_language_http_contract() {
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("backend")).unwrap();
        std::fs::create_dir_all(root.join("frontend")).unwrap();

        std::fs::write(
            root.join("backend/orders.py"),
            "def validate_order(total):\n\
             \treturn total > 0\n\
             \n\
             def create_order(total):\n\
             \troute = \"/api/orders\"\n\
             \treturn validate_order(total)\n\
             \n\
             def main():\n\
             \treturn create_order(42)\n",
        )
        .unwrap();

        std::fs::write(
            root.join("backend/test_orders.py"),
            "from orders import create_order\n\
             def test_create_order():\n\
             \tassert create_order(10)\n",
        )
        .unwrap();

        std::fs::write(
            root.join("frontend/api.ts"),
            "export async function submitOrder(amount: number) {\n\
             \treturn fetch('/api/orders', { method: 'POST', body: JSON.stringify({ amount }) });\n\
             }\n",
        )
        .unwrap();

        let cfg = Config::default();
        let model = build_code_model(root, &cfg).unwrap();
        let graph = Graph::build(&model);

        let res = analyze(
            &model,
            &graph,
            None,
            &BlastOptions {
                symbol: Some("validate_order".into()),
            },
        )
        .unwrap();

        assert!(res.findings.iter().any(|f| f.rule == "CK_BLAST_IMPACT"));
        assert!(res.findings.iter().any(|f| f.rule == "CK_BLAST_CONTRACT"));
        let cone = res
            .symbol_cones
            .values()
            .next()
            .expect("validate_order cone must exist");
        assert!(cone.upstream_callers >= 2);
        assert!(!cone.tests.is_empty());
        assert!(cone.boundary_hits.iter().any(|h| h.contains("/api/orders")));
    }

    #[test]
    fn matches_uppercase_env_var_contracts_across_languages() {
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("backend")).unwrap();
        std::fs::create_dir_all(root.join("worker")).unwrap();

        std::fs::write(
            root.join("backend/config.py"),
            "import os\ndef read_db_url():\n    return os.getenv(\"DATABASE_URL\")\n",
        )
        .unwrap();
        std::fs::write(
            root.join("worker/env.ts"),
            "export function loadEnv(): string | undefined {\n    return process.env.DATABASE_URL;\n}\n",
        )
        .unwrap();

        let cfg = Config::default();
        let model = build_code_model(root, &cfg).unwrap();
        let graph = Graph::build(&model);
        let res = analyze(
            &model,
            &graph,
            None,
            &BlastOptions {
                symbol: Some("read_db_url".into()),
            },
        )
        .unwrap();

        assert!(
            res.findings.iter().any(|f| {
                f.rule == "CK_BLAST_CONTRACT"
                    && f.message.to_ascii_lowercase().contains("database_url")
            }),
            "expected CK_BLAST_CONTRACT for DATABASE_URL, got {:?}",
            res.findings
        );
    }
}
