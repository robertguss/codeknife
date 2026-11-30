//! Blade 2: Architecture, Ousterhout depth, complexity, LCOM4 split hints, layer boundaries & anti-gaming.

mod cycles;
pub mod depth;
mod field_leaks;
pub mod layers;
mod scope;
pub mod shape;

use anyhow::Result;
use codeknife_core::config::Config;
use codeknife_core::finding::Finding;
use codeknife_core::graph::Graph;
use codeknife_core::model::CodeModel;

pub use self::scope::ArchOptions;

/// Runs all architectural, depth, shape, cohesion, and layer boundary checks.
pub fn analyze(
    model: &CodeModel,
    graph: &Graph,
    cfg: &Config,
    opts: &ArchOptions<'_>,
) -> Result<Vec<Finding>> {
    let mut findings = cycles::CycleAnalyzer::run(
        model,
        graph,
        cfg.thresholds.held_in_mind,
        opts.changed_files,
    );
    field_leaks::check_field_leaks(model, graph, opts.changed_files, &mut findings);
    findings.extend(depth::check_depth(model, graph, cfg, opts.changed_files));
    findings.extend(shape::check_shape_and_cohesion(
        model,
        graph,
        cfg,
        opts.changed_files,
    ));
    if let Some(arch_cfg) = opts.arch {
        findings.extend(layers::check_layers(model, arch_cfg, opts.changed_files));
    }
    Ok(findings)
}

#[cfg(test)]
mod tests {
    use super::*;
    use codeknife_core::config::ArchConfig;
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
            "use crate::infra::{Db, ConfigDto};\npub fn run_domain(db: &Db, dto: &ConfigDto) -> usize { db.pool_size + dto.port }\n",
        )
        .unwrap();
        std::fs::write(
            root.join("src/infra/mod.rs"),
            "use crate::domain::run_domain;\npub struct Db { pub pool_size: usize }\nimpl Db { pub fn connect(&self) -> usize { self.pool_size } pub fn ping(&self) -> bool { true } }\npub struct ConfigDto { pub port: usize }\npub fn boot(d: &Db, c: &ConfigDto) -> usize { run_domain(d, c) }\n",
        )
        .unwrap();

        let cfg = Config::default();
        let arch = ArchConfig::parse_toml(
            "[[deny]]\nfrom = \"src/domain/**\"\nto = \"src/infra/**\"\nreason = \"Domain cannot depend on infra\"\n",
        )
        .unwrap();
        let model = build_code_model(root, &cfg).unwrap();
        let graph = Graph::build(&model);
        let findings = analyze(
            &model,
            &graph,
            &cfg,
            &ArchOptions {
                arch: Some(&arch),
                changed_files: None,
            },
        )
        .unwrap();

        assert!(findings.iter().any(|f| f.rule == "CK_ARCH_MODULE_CYCLE"));
        assert!(findings.iter().any(|f| {
            f.rule == "CK_ARCH_FIELD_LEAK" && f.location.symbol.as_deref() == Some("Db::pool_size")
        }));
        assert!(!findings.iter().any(|f| {
            f.rule == "CK_ARCH_FIELD_LEAK"
                && f.location.symbol.as_deref() == Some("ConfigDto::port")
        }));
        assert!(findings.iter().any(|f| f.rule == "CK_ARCH_LAYER_VIOLATION"));
    }

    #[test]
    fn skips_lcom4_for_single_field_wrapper_and_allows_limits_config_reads() {
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("src/cfg")).unwrap();
        std::fs::create_dir_all(root.join("src/use")).unwrap();
        std::fs::write(
            root.join("Cargo.toml"),
            "[package]\nname=\"lcom\"\nversion=\"0.1.0\"\n",
        )
        .unwrap();
        std::fs::write(root.join("src/lib.rs"), "pub mod cfg;\npub mod use;\n").unwrap();
        std::fs::write(
            root.join("src/cfg/mod.rs"),
            r#"
pub struct Limits { pub max_conns: usize }
impl Limits {
    pub fn alpha(&self) -> usize { self.max_conns }
    pub fn beta(&self) -> usize { self.max_conns + 1 }
    pub fn gamma(&self) -> usize { 42 }
    pub fn delta(&self) -> usize { 99 }
    pub fn epsilon(&self) -> usize { 7 }
    pub fn zeta(&self) -> usize { 8 }
}
"#,
        )
        .unwrap();
        std::fs::write(
            root.join("src/use/mod.rs"),
            "use crate::cfg::Limits;\npub fn read_max(l: &Limits) -> usize { l.max_conns }\n",
        )
        .unwrap();

        let cfg = Config::default();
        let model = build_code_model(root, &cfg).unwrap();
        let graph = Graph::build(&model);
        let findings = analyze(&model, &graph, &cfg, &ArchOptions::default()).unwrap();
        assert!(!findings.iter().any(|f| f.rule == "CK_ARCH_LOW_COHESION"));
        assert!(!findings.iter().any(|f| f.rule == "CK_ARCH_FIELD_LEAK"));
    }
}
