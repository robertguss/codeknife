//! Blade 2: Architecture, Ousterhout depth, complexity, LCOM4 split hints, layer boundaries & anti-gaming.

mod cycles;
pub mod depth;
mod field_leaks;
pub mod infer;
pub mod layers;
mod scope;
pub mod shape;

use anyhow::Result;
use codeknife_core::config::Config;
use codeknife_core::finding::Finding;
use codeknife_core::graph::Graph;
use codeknife_core::model::CodeModel;

pub use self::infer::{InferredArch, infer_arch};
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

    #[test]
    fn enforces_named_layers_private_internals_and_three_node_cycle_min_cut() {
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("src/a")).unwrap();
        std::fs::create_dir_all(root.join("src/b/internal")).unwrap();
        std::fs::create_dir_all(root.join("src/c")).unwrap();
        std::fs::write(
            root.join("Cargo.toml"),
            "[package]\nname=\"arch3\"\nversion=\"0.1.0\"\n",
        )
        .unwrap();
        std::fs::write(
            root.join("src/lib.rs"),
            "pub mod a;\npub mod b;\npub mod c;\n",
        )
        .unwrap();
        std::fs::write(
            root.join("src/a/mod.rs"),
            "use crate::b::internal::secret;\npub fn fa() -> usize { secret() }\n",
        )
        .unwrap();
        std::fs::write(
            root.join("src/b/mod.rs"),
            "pub mod internal;\nuse crate::c::fc;\npub fn fb() -> usize { fc() }\n",
        )
        .unwrap();
        std::fs::write(
            root.join("src/b/internal/mod.rs"),
            "use crate::c::fc;\npub fn secret() -> usize { fc() }\n",
        )
        .unwrap();
        std::fs::write(
            root.join("src/c/mod.rs"),
            "use crate::a::fa;\npub fn fc() -> usize { fa() }\n",
        )
        .unwrap();

        let arch = ArchConfig::parse_toml(
            r#"
private_internals = ["src/b/internal/**"]

[[layers]]
name = "core"
paths = ["src/c/**"]

[[layers]]
name = "edge"
paths = ["src/a/**"]

[[deny]]
from = "core"
to = "edge"
reason = "Core must not import edge"
"#,
        )
        .unwrap();
        let cfg = Config::default();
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

        let viols: Vec<&Finding> = findings
            .iter()
            .filter(|f| f.rule == "CK_ARCH_LAYER_VIOLATION")
            .collect();
        assert!(
            viols
                .iter()
                .any(|f| f.message.contains("Core must not import edge"))
        );
        assert!(
            viols
                .iter()
                .any(|f| f.message.contains("private_internals"))
        );

        let cyc = findings
            .iter()
            .find(|f| f.rule == "CK_ARCH_MODULE_CYCLE")
            .expect("3-node cycle expected");
        assert!(cyc.fix_hint.contains("Cheapest cut:"));
    }

    #[test]
    fn infer_arch_generates_zero_violation_layers_and_deny_rules() {
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("src/domain")).unwrap();
        std::fs::create_dir_all(root.join("src/infra")).unwrap();
        std::fs::create_dir_all(root.join("src/app")).unwrap();
        std::fs::write(
            root.join("Cargo.toml"),
            "[package]\nname=\"inferdemo\"\nversion=\"0.1.0\"\n",
        )
        .unwrap();
        std::fs::write(
            root.join("src/lib.rs"),
            "pub mod domain;\npub mod infra;\npub mod app;\n",
        )
        .unwrap();
        std::fs::write(
            root.join("src/domain/mod.rs"),
            "pub fn id() -> usize { 1 }\n",
        )
        .unwrap();
        std::fs::write(
            root.join("src/infra/mod.rs"),
            "use crate::domain::id;\npub fn load() -> usize { id() }\n",
        )
        .unwrap();
        std::fs::write(
            root.join("src/app/mod.rs"),
            "use crate::infra::load;\npub fn boot() -> usize { load() }\n",
        )
        .unwrap();

        let cfg = Config::default();
        let model = build_code_model(root, &cfg).unwrap();
        let graph = Graph::build(&model);
        let inferred = infer_arch(&model, &graph);
        assert!(inferred.layers_count >= 3);
        assert!(inferred.deny_count >= 2);
        let parsed = ArchConfig::parse_toml(&inferred.toml).unwrap();
        let violations = layers::check_layers(&model, &parsed, None);
        assert!(
            violations.is_empty(),
            "inferred rules must produce 0 violations on source repo: {:?}",
            violations
        );
    }
    #[test]
    fn method_calls_and_passive_carriers_are_not_field_leaks() {
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("src/cfg")).unwrap();
        std::fs::create_dir_all(root.join("src/useit")).unwrap();
        std::fs::write(
            root.join("Cargo.toml"),
            "[package]\nname=\"fieldsem\"\nversion=\"0.1.0\"\n",
        )
        .unwrap();
        std::fs::write(root.join("src/lib.rs"), "pub mod cfg;\npub mod useit;\n").unwrap();
        std::fs::write(
            root.join("src/cfg/mod.rs"),
            r#"
pub struct Opts { pub hidden: bool, internal: usize }
impl Opts {
    pub fn len(&self) -> usize { self.internal }
}
"#,
        )
        .unwrap();
        std::fs::write(
            root.join("src/useit/mod.rs"),
            "use crate::cfg::Opts;\npub fn read(o: &Opts) -> bool { o.hidden }\npub fn total(o: &Opts) -> usize { o.len() }\n",
        )
        .unwrap();
        std::fs::write(
            root.join("src/handler.py"),
            "class Handler:\n    def my_method(self):\n        return 1\n    def run(self):\n        return self.my_method()\n",
        )
        .unwrap();

        let cfg = Config::default();
        let model = build_code_model(root, &cfg).unwrap();
        assert!(
            !model.items.iter().any(|i| {
                i.kind == codeknife_core::model::ItemKind::Field && i.name == "my_method"
            }),
            "method call must not synthesize a field item"
        );
        assert!(
            !model.references.iter().any(|r| {
                r.kind == codeknife_core::model::RefKind::FieldRead && r.target_name == "len"
            }),
            "method call must not become a field read: {:?}",
            model.references
        );
        let graph = Graph::build(&model);
        let findings = analyze(&model, &graph, &cfg, &ArchOptions::default()).unwrap();
        assert!(
            !findings.iter().any(|f| {
                f.rule == "CK_ARCH_FIELD_LEAK"
                    && matches!(
                        f.location.symbol.as_deref(),
                        Some("Opts::hidden") | Some("Opts::internal")
                    )
            }),
            "unexpected field leaks: {findings:?}"
        );
    }
}
