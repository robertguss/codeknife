//! Core shared types, polyglot graph, ratcheting baselines, coverage parsers, and guardrails for CodeKnife.

pub mod baseline;
pub mod config;
pub mod coverage;
pub mod finding;
pub mod git;
pub mod graph;
pub mod graph_algo;
pub mod guard;
pub mod hash;
pub mod ids;
pub mod ir;
pub mod model;
pub mod symbols;
pub mod tree;
pub mod walker;

pub use config::{ArchConfig, Config, Strictness};
pub use coverage::CoverageReport;
pub use finding::{
    AsciiPicture, Blade, Finding, PrRiskBrief, RelatedSpan, RunReport, Severity, Span, TextEdit,
};
pub use graph::{CohesionCluster, Graph};
pub use ir::MetricsIr;
pub use model::{
    CodeModel, FileId, Item, ItemId, ItemKind, Language, ModuleTree, NewNode, NodeId, Visibility,
};
