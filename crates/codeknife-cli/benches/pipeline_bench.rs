//! Criterion microbenchmark over the core AST parsing, graph building, arch, and clone pipeline.

use std::path::PathBuf;

use codeknife_arch::{ArchOptions, analyze as analyze_arch};
use codeknife_clones::analyze as analyze_clones;
use codeknife_core::config::Config;
use codeknife_core::graph::Graph;
use codeknife_lang::build_code_model;
use criterion::{Criterion, black_box, criterion_group, criterion_main};

fn sloppy_fixture_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/sloppy_polyglot")
}

fn bench_polyglot_pipeline(c: &mut Criterion) {
    let root = sloppy_fixture_root();
    let cfg = Config::default();

    c.bench_function("build_code_model_sloppy_polyglot", |b| {
        b.iter(|| build_code_model(black_box(&root), black_box(&cfg)).expect("model"))
    });

    let model = build_code_model(&root, &cfg).expect("model");
    c.bench_function("graph_arch_clones_sloppy_polyglot", |b| {
        b.iter(|| {
            let graph = Graph::build(black_box(&model));
            let arch = analyze_arch(&model, &graph, &cfg, &ArchOptions::default()).expect("arch");
            let clones = analyze_clones(&model, &cfg, None, None).expect("clones");
            (arch.len(), clones.findings.len())
        })
    });
}

criterion_group!(benches, bench_polyglot_pipeline);
criterion_main!(benches);
