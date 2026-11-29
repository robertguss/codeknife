//! Blade 2: Architecture, Ousterhout depth, complexity, LCOM4 split hints, layer boundaries & anti-gaming.

pub mod depth;
pub mod layers;
pub mod shape;

use std::collections::BTreeSet;

use anyhow::Result;
use codeknife_core::config::{ArchConfig, Config};
use codeknife_core::finding::Finding;
use codeknife_core::graph::Graph;
use codeknife_core::model::CodeModel;

use crate::depth::check_depth;
use crate::layers::check_layers;
use crate::shape::check_shape_and_cohesion;

/// Runs all architectural, depth, shape, cohesion, and layer boundary checks.
pub fn analyze(
    model: &CodeModel,
    graph: &Graph,
    cfg: &Config,
    arch: Option<&ArchConfig>,
    changed_files: Option<&BTreeSet<String>>,
) -> Result<Vec<Finding>> {
    let mut findings = check_depth(model, graph, cfg, changed_files);
    findings.extend(check_shape_and_cohesion(model, graph, cfg, changed_files));
    if let Some(arch_cfg) = arch {
        findings.extend(check_layers(model, arch_cfg, changed_files));
    }
    Ok(findings)
}

#[cfg(test)]
mod tests {
    use super::*;
    use codeknife_lang::build_code_model;
    use tempfile::TempDir;

    #[test]
    fn detects_module_cycle_field_leak_and_layer_violation() {
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("src/domain")).unwrap();
        std::fs::create_dir_all(root.join("src/infra")).unwrap();
        std::fs::write(
            root.join("Cargo.toml"),
            "[package]\nname=\"archdemo\"\nversion=\"0.1.0\"\n",
        )
        .unwrap();
        std::fs::write(root.join("src/lib.rs"), "pub mod domain;\npub mod infra;\n").unwrap();
        std::fs::write(
            root.join("src/domain/mod.rs"),
            "use crate::infra::Db;\npub fn run_domain(db: &Db) -> usize { db.pool_size }\n",
        )
        .unwrap();
        std::fs::write(
            root.join("src/infra/mod.rs"),
            "use crate::domain::run_domain;\npub struct Db { pub pool_size: usize }\npub fn boot(d: &Db) -> usize { run_domain(d) }\n",
        )
        .unwrap();

        let cfg = Config::default();
        let arch = ArchConfig::parse_toml(
            "[[deny]]\nfrom = \"src/domain/**\"\nto = \"src/infra/**\"\nreason = \"Domain cannot depend on infra\"\n",
        )
        .unwrap();
        let model = build_code_model(root, &cfg).unwrap();
        let graph = Graph::build(&model);
        let findings = analyze(&model, &graph, &cfg, Some(&arch), None).unwrap();

        assert!(findings.iter().any(|f| f.rule == "CK_ARCH_MODULE_CYCLE"));
        assert!(findings.iter().any(|f| f.rule == "CK_ARCH_FIELD_LEAK"));
        assert!(findings.iter().any(|f| f.rule == "CK_ARCH_LAYER_VIOLATION"));
    }
}
