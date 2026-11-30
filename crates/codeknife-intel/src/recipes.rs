//! Dispatcher synthesizing deterministic refactor recipes for work orders and target dossiers.

use std::collections::BTreeSet;

use codeknife_core::finding::Finding;
use codeknife_core::graph::Graph;
use codeknife_core::model::{CodeModel, ItemId, ItemKind};

use crate::recipe_types::RefactorRecipe;
use crate::recipes_clone::build_clone_recipe;
use crate::recipes_lcom::{build_file_split_recipe, build_type_split_recipe};

/// Synthesizes deduplicated refactor recipes (up to 3) from a work order's grouped findings.
pub(crate) fn recipes_for_findings(
    model: &CodeModel,
    graph: &Graph,
    findings: &[&Finding],
) -> Vec<RefactorRecipe> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for &finding in findings {
        if out.len() >= 3 {
            break;
        }
        if let Some((key, recipe)) = recipe_for_finding(model, graph, finding)
            && seen.insert(key)
        {
            out.push(recipe);
        }
    }
    out
}

/// Synthesizes deduplicated refactor recipes (up to 3) for a focused file or symbol target.
pub(crate) fn recipes_for_target(
    model: &CodeModel,
    graph: &Graph,
    (file, symbol): (&str, Option<&str>),
    scoped: &[Finding],
) -> Vec<RefactorRecipe> {
    let refs: Vec<&Finding> = scoped.iter().collect();
    let mut out = recipes_for_findings(model, graph, &refs);
    let mut seen: BTreeSet<String> = out.iter().map(recipe_dedup_key).collect();
    if out.len() < 3
        && let Some(sym) = symbol
        && let Some(owner_id) = find_type_item(model, file, sym)
        && let Some(split) = build_type_split_recipe(model, graph, owner_id)
    {
        let recipe = RefactorRecipe::CohesionSplit(split);
        if seen.insert(recipe_dedup_key(&recipe)) {
            out.push(recipe);
        }
    }
    if out.len() < 3
        && symbol.is_none()
        && let Some(split) = build_file_split_recipe(model, graph, file)
    {
        let recipe = RefactorRecipe::CohesionSplit(split);
        if seen.insert(recipe_dedup_key(&recipe)) {
            out.push(recipe);
        }
    }
    out
}

fn recipe_for_finding(
    model: &CodeModel,
    graph: &Graph,
    finding: &Finding,
) -> Option<(String, RefactorRecipe)> {
    match finding.rule.as_str() {
        "CK_CLONE_BLOCK" | "CK_CLONE_REINVENTED_HELPER" => {
            let recipe = RefactorRecipe::CloneExtract(build_clone_recipe(model, finding)?);
            Some((recipe_dedup_key(&recipe), recipe))
        }
        "CK_ARCH_LOW_COHESION" => {
            let sym = finding.location.symbol.as_deref()?;
            let owner_id = find_type_item(model, &finding.location.file, sym)?;
            let recipe =
                RefactorRecipe::CohesionSplit(build_type_split_recipe(model, graph, owner_id)?);
            Some((recipe_dedup_key(&recipe), recipe))
        }
        "CK_ARCH_LONG_FILE" => {
            let recipe = RefactorRecipe::CohesionSplit(build_file_split_recipe(
                model,
                graph,
                &finding.location.file,
            )?);
            Some((recipe_dedup_key(&recipe), recipe))
        }
        _ => None,
    }
}

fn find_type_item(model: &CodeModel, file: &str, sym: &str) -> Option<ItemId> {
    let &fid = model.files_by_path.get(file)?;
    model
        .items
        .iter()
        .find(|i| {
            i.file == fid
                && matches!(i.kind, ItemKind::Struct | ItemKind::Class)
                && (i.qual_name == sym || i.name == sym)
        })
        .map(|i| i.id)
}

fn recipe_dedup_key(recipe: &RefactorRecipe) -> String {
    match recipe {
        RefactorRecipe::CloneExtract(c) => format!("clone:{}", c.copies.join("|")),
        RefactorRecipe::CohesionSplit(s) => format!("split:{}:{}", s.scope, s.target),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use codeknife_core::config::Config;
    use codeknife_core::finding::{Blade, Finding, RelatedSpan, Severity, Span};
    use codeknife_core::graph::Graph;
    use codeknife_core::ir::MetricsIr;
    use codeknife_lang::build_code_model;
    use tempfile::TempDir;

    use crate::{
        DossierInput, RefactorRecipe, WorkOrderInput, build_dossier, synthesize_work_orders,
    };

    #[test]
    fn clone_recipe_extracts_diverging_literals_and_renamed_locals() {
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(
            root.join("src/a.ts"),
            "export function processOrder(items: number[], rate: number): number {\n\
             let total = 0;\n\
             const tag = \"order\";\n\
             for (const item of items) {\n\
               if (item > 10) {\n\
                 total += Math.round(item * rate);\n\
               }\n\
             }\n\
             return tag.length + total;\n\
             }\n",
        )
        .unwrap();
        std::fs::write(
            root.join("src/b.ts"),
            "export function processInvoice(rows: number[], mult: number): number {\n\
             let acc = 0;\n\
             const tag = \"invoice\";\n\
             for (const row of rows) {\n\
               if (row > 25) {\n\
                 acc += Math.round(row * mult);\n\
               }\n\
             }\n\
             return tag.length + acc;\n\
             }\n",
        )
        .unwrap();
        let model = build_code_model(root, &Config::default()).unwrap();
        let graph = Graph::build(&model);
        let f = Finding::new(
            "CK_CLONE_BLOCK",
            Blade::Clones,
            Severity::Warning,
            Span::lines("src/a.ts", 1, 10).with_symbol("src/a::processOrder"),
        )
        .with_evidence(vec![RelatedSpan {
            file: "src/b.ts".into(),
            line: 1,
            label: "similar src/b::processInvoice (10 lines)".into(),
        }]);
        let orders = synthesize_work_orders(&WorkOrderInput {
            model: &model,
            graph: &graph,
            findings: &[f],
            metrics: &MetricsIr::default(),
            churn_counts: &BTreeMap::new(),
            top: 5,
        });
        assert_eq!(orders.len(), 1);
        assert_eq!(orders[0].recipes.len(), 1);
        let RefactorRecipe::CloneExtract(recipe) = &orders[0].recipes[0] else {
            panic!("expected CloneExtract recipe");
        };
        assert!(recipe.shared_structure_pct >= 75);
        assert!(
            recipe
                .diverging_params
                .iter()
                .any(|p| p.values == vec!["10", "25"]),
            "missing 10|25 param: {:?}",
            recipe.diverging_params
        );
        assert!(
            recipe
                .diverging_params
                .iter()
                .any(|p| p.values.iter().any(|v| v.contains("order"))
                    && p.values.iter().any(|v| v.contains("invoice"))),
            "missing order|invoice param: {:?}",
            recipe.diverging_params
        );
        assert!(
            recipe.renamed_locals.iter().any(|r| r == "total <-> acc"),
            "missing total <-> acc rename: {:?}",
            recipe.renamed_locals
        );
        assert!(recipe.suggested_signature.contains("extra parameter"));
    }

    #[test]
    fn clone_recipe_reports_zero_diverging_params_on_pure_rename() {
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(
            root.join("src/a.ts"),
            "export function sumA(items: number[], rate: number): number {\n\
             let total = 0;\n\
             for (const item of items) { total += item * rate; }\n\
             return total;\n\
             }\n",
        )
        .unwrap();
        std::fs::write(
            root.join("src/b.ts"),
            "export function sumB(rows: number[], mult: number): number {\n\
             let acc = 0;\n\
             for (const row of rows) { acc += row * mult; }\n\
             return acc;\n\
             }\n",
        )
        .unwrap();
        let model = build_code_model(root, &Config::default()).unwrap();
        let graph = Graph::build(&model);
        let f = Finding::new(
            "CK_CLONE_BLOCK",
            Blade::Clones,
            Severity::Warning,
            Span::lines("src/a.ts", 1, 5).with_symbol("src/a::sumA"),
        )
        .with_evidence(vec![RelatedSpan {
            file: "src/b.ts".into(),
            line: 1,
            label: "similar src/b::sumB (5 lines)".into(),
        }]);
        let recipes = super::recipes_for_findings(&model, &graph, &[&f]);
        let RefactorRecipe::CloneExtract(recipe) = &recipes[0] else {
            panic!("expected CloneExtract");
        };
        assert!(
            recipe.diverging_params.is_empty(),
            "unexpected diverging params: {:?}",
            recipe.diverging_params
        );
        assert!(!recipe.renamed_locals.is_empty());
        assert!(recipe.suggested_signature.contains("no extra parameters"));
    }

    #[test]
    fn lcom4_type_and_file_split_recipes_surface_partitions_and_callers() {
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(
            root.join("src/service.rs"),
            "pub struct MegaService {\n\
             pub currency: String,\n\
             pub ledger: Vec<i64>,\n\
             pub cache_ttl: u64,\n\
             pub cache_entries: Vec<String>,\n\
             }\n\
             impl MegaService {\n\
             pub fn billing_charge(&mut self, amt: i64) { self.ledger.push(amt); }\n\
             pub fn billing_currency(&self) -> usize { self.currency.len() + self.ledger.len() }\n\
             pub fn cache_put(&mut self, k: String) { self.cache_entries.push(k); }\n\
             pub fn cache_ttl_ms(&self) -> u64 { self.cache_ttl + self.cache_entries.len() as u64 }\n\
             }\n",
        )
        .unwrap();
        std::fs::write(
            root.join("src/caller.rs"),
            "use crate::service::MegaService;\n\
             pub fn run_billing(svc: &mut MegaService) { svc.billing_charge(42); }\n",
        )
        .unwrap();
        std::fs::write(
            root.join("src/monolith.rs"),
            "pub fn parse_header(s: &str) -> usize { parse_body(s) + 1 }\n\
             pub fn parse_body(s: &str) -> usize { s.len() }\n\
             pub fn render_header(n: usize) -> usize { render_body(n) + 1 }\n\
             pub fn render_body(n: usize) -> usize { n * 2 }\n",
        )
        .unwrap();
        std::fs::write(
            root.join("src/app.rs"),
            "use crate::monolith::{parse_header, render_header};\n\
             pub fn main_flow() -> usize { parse_header(\"a\") + render_header(2) }\n",
        )
        .unwrap();

        let model = build_code_model(root, &Config::default()).unwrap();
        let graph = Graph::build(&model);
        let type_item = model
            .items
            .iter()
            .find(|i| i.name == "MegaService")
            .unwrap();
        let f_lcom = Finding::new(
            "CK_ARCH_LOW_COHESION",
            Blade::Arch,
            Severity::Warning,
            Span::lines("src/service.rs", type_item.start_line, type_item.end_line)
                .with_symbol(type_item.qual_name.clone()),
        );
        let f_long = Finding::new(
            "CK_ARCH_LONG_FILE",
            Blade::Arch,
            Severity::Warning,
            Span::lines("src/monolith.rs", 1, 4).with_symbol("src/monolith.rs"),
        );
        let dossier = build_dossier(&DossierInput {
            model: &model,
            graph: &graph,
            findings: &[f_lcom, f_long],
            metrics: &MetricsIr::default(),
            churn_counts: &BTreeMap::new(),
            arch: None,
            target: None,
            top: 5,
            budget_chars: 4000,
            autofix_candidates: 0,
            smart_test_commands: Vec::new(),
        })
        .unwrap();

        let type_split = dossier
            .work_orders
            .iter()
            .flat_map(|o| &o.recipes)
            .find_map(|r| match r {
                RefactorRecipe::CohesionSplit(s) if s.scope == "type" => Some(s),
                _ => None,
            })
            .expect("missing type cohesion split recipe");
        assert_eq!(type_split.partitions.len(), 2);
        assert!(
            type_split
                .partitions
                .iter()
                .any(|p| p.fields.iter().any(|f| f == "ledger")
                    && p.methods.iter().any(|m| m.starts_with("billing_charge"))),
            "billing partition missing: {:?}",
            type_split.partitions
        );
        assert!(
            type_split
                .partitions
                .iter()
                .any(|p| p.inbound_callers.iter().any(|c| c.contains("run_billing"))),
            "missing external caller: {:?}",
            type_split.partitions
        );

        let file_split = dossier
            .work_orders
            .iter()
            .flat_map(|o| &o.recipes)
            .find_map(|r| match r {
                RefactorRecipe::CohesionSplit(s) if s.scope == "file" => Some(s),
                _ => None,
            })
            .expect("missing file cohesion split recipe");
        assert_eq!(file_split.partitions.len(), 2);
        assert!(
            file_split
                .partitions
                .iter()
                .any(|p| p.inbound_callers.iter().any(|c| c.contains("main_flow"))),
            "missing file partition external caller: {:?}",
            file_split.partitions
        );
    }
}
