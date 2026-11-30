//! Configuration models for `codeknife.toml` and `arch.toml`.

use std::path::Path;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

pub const CONFIG_FILE: &str = "codeknife.toml";
pub const ARCH_FILE: &str = "arch.toml";

/// Strictness mode requested by the caller or config.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Strictness {
    #[default]
    Default,
    Strict,
}

/// Top-level CodeKnife configuration loaded from `codeknife.toml` (or zero-config defaults).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Config {
    pub strictness: Strictness,
    pub exclude: Vec<String>,
    pub thresholds: Thresholds,
    pub blades: BladeToggles,
    pub suppressions: SuppressionConfig,
    pub coverage: CoverageConfig,
    pub mutate: MutateConfig,
    pub comments: CommentConfig,
    pub churn: ChurnConfig,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            strictness: Strictness::Default,
            exclude: vec![
                "target/**".into(),
                "node_modules/**".into(),
                "vendor/**".into(),
                "dist/**".into(),
                "build/**".into(),
                ".venv/**".into(),
                "__pycache__/**".into(),
                "**/*.min.js".into(),
                "**/*.generated.*".into(),
            ],
            thresholds: Thresholds::default(),
            blades: BladeToggles::default(),
            suppressions: SuppressionConfig::default(),
            coverage: CoverageConfig::default(),
            mutate: MutateConfig::default(),
            comments: CommentConfig::default(),
            churn: ChurnConfig::default(),
        }
    }
}

impl Config {
    /// Loads `codeknife.toml` from `root` if present, or returns opinionated zero-config defaults.
    pub fn load(root: &Path, strict_flag: bool) -> Result<Self> {
        let path = root.join(CONFIG_FILE);
        let mut cfg = if path.exists() {
            let raw = std::fs::read_to_string(&path)
                .with_context(|| format!("reading {}", path.display()))?;
            Self::parse_toml(&raw)?
        } else {
            Self::default()
        };
        if strict_flag || cfg.strictness == Strictness::Strict {
            cfg.apply_strict();
        }
        Ok(cfg)
    }

    /// Parses TOML text into `Config`.
    pub fn parse_toml(raw: &str) -> Result<Self> {
        toml::from_str(raw).context("parsing codeknife.toml")
    }

    /// Applies Uncle Bob / greenfield `--strict` threshold tightening.
    pub fn apply_strict(&mut self) {
        self.strictness = Strictness::Strict;
        self.thresholds.max_file_lines = self.thresholds.max_file_lines.min(400);
        self.thresholds.max_fn_lines = self.thresholds.max_fn_lines.min(40);
        self.thresholds.max_cognitive_complexity = self.thresholds.max_cognitive_complexity.min(10);
        self.thresholds.max_crap = self.thresholds.max_crap.min(10.0);
        self.thresholds.max_params = self.thresholds.max_params.min(4);
        self.thresholds.max_nesting = self.thresholds.max_nesting.min(3);
    }

    /// Renders a clean starter `codeknife.toml`.
    #[must_use]
    pub fn starter_toml() -> String {
        toml::to_string_pretty(&Self::default()).unwrap_or_default()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Thresholds {
    pub max_file_lines: usize,
    pub warn_file_lines: usize,
    pub max_fn_lines: usize,
    pub max_cognitive_complexity: usize,
    pub max_nesting: usize,
    pub max_params: usize,
    pub max_bool_params: usize,
    pub held_in_mind: usize,
    pub max_dir_members: usize,
    pub clone_similarity: f64,
    pub clone_min_lines: usize,
    pub clone_min_nodes: usize,
    pub dto_field_overlap: f64,
    pub max_crap: f64,
    pub temporal_coupling_min_commits: usize,
    pub temporal_coupling_ratio: f64,
    pub thrash_min_edits: usize,
}

impl Default for Thresholds {
    fn default() -> Self {
        Self {
            max_file_lines: 1000,
            warn_file_lines: 500,
            max_fn_lines: 60,
            max_cognitive_complexity: 15,
            max_nesting: 4,
            max_params: 5,
            max_bool_params: 2,
            held_in_mind: 7,
            max_dir_members: 15,
            clone_similarity: 0.82,
            clone_min_lines: 10,
            clone_min_nodes: 45,
            dto_field_overlap: 0.80,
            max_crap: 15.0,
            temporal_coupling_min_commits: 5,
            temporal_coupling_ratio: 0.60,
            thrash_min_edits: 4,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct BladeToggles {
    pub comments: bool,
    pub arch: bool,
    pub clones: bool,
    pub dead: bool,
    pub slop: bool,
    pub sec: bool,
    pub tests: bool,
    pub churn: bool,
    pub deps: bool,
    pub docs: bool,
}

impl Default for BladeToggles {
    fn default() -> Self {
        Self {
            comments: true,
            arch: true,
            clones: true,
            dead: true,
            slop: true,
            sec: true,
            tests: true,
            churn: true,
            deps: true,
            docs: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct SuppressionConfig {
    pub max_days: u32,
    pub always_block: Vec<String>,
    pub require_reason_and_expiry: bool,
}

impl Default for SuppressionConfig {
    fn default() -> Self {
        Self {
            max_days: 90,
            always_block: vec![
                "@ts-ignore".into(),
                "@ts-nocheck".into(),
                "#[allow(clippy::all)]".into(),
                "#[allow(warnings)]".into(),
            ],
            require_reason_and_expiry: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(default)]
pub struct CoverageConfig {
    pub paths: Vec<String>,
    pub command: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct MutateConfig {
    pub test_command: Option<String>,
    pub timeout_multiplier: u32,
    pub min_timeout_secs: u64,
    pub max_jobs: usize,
    pub top_crap: usize,
}

impl Default for MutateConfig {
    fn default() -> Self {
        Self {
            test_command: None,
            timeout_multiplier: 3,
            min_timeout_secs: 5,
            max_jobs: 4,
            top_crap: 10,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct CommentConfig {
    pub keep_pub_docs: bool,
    pub narration_overlap_threshold: f64,
    pub max_inline_prose_lines: usize,
}

impl Default for CommentConfig {
    fn default() -> Self {
        Self {
            keep_pub_docs: true,
            narration_overlap_threshold: 0.65,
            max_inline_prose_lines: 4,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct ChurnConfig {
    pub days: u32,
}

impl Default for ChurnConfig {
    fn default() -> Self {
        Self { days: 90 }
    }
}

/// Optional Clean Architecture / layer boundary specification loaded from `arch.toml`.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(default)]
pub struct ArchConfig {
    pub layers: Vec<LayerDef>,
    pub deny: Vec<DependencyRule>,
    pub allow_only: Vec<AllowOnlyRule>,
    pub private_internals: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LayerDef {
    pub name: String,
    pub paths: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DependencyRule {
    pub from: String,
    pub to: String,
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AllowOnlyRule {
    pub from: String,
    pub allow: Vec<String>,
}

impl ArchConfig {
    pub fn load(root: &Path) -> Result<Option<Self>> {
        let path = root.join(ARCH_FILE);
        if !path.exists() {
            return Ok(None);
        }
        let raw = std::fs::read_to_string(&path)
            .with_context(|| format!("reading {}", path.display()))?;
        let parsed: Self = toml::from_str(&raw).context("parsing arch.toml")?;
        Ok(Some(parsed))
    }

    pub fn parse_toml(raw: &str) -> Result<Self> {
        toml::from_str(raw).context("parsing arch.toml")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_roundtrips_toml_and_strict_tightens() {
        let starter = Config::starter_toml();
        let mut parsed = Config::parse_toml(&starter).expect("valid starter toml");
        assert_eq!(parsed.thresholds.held_in_mind, 7);
        assert_eq!(parsed.thresholds.max_crap, 15.0);
        parsed.apply_strict();
        assert_eq!(parsed.thresholds.max_crap, 10.0);
        assert_eq!(parsed.thresholds.max_fn_lines, 40);
        assert_eq!(parsed.strictness, Strictness::Strict);
    }

    #[test]
    fn arch_config_parses_layers_and_deny_rules() {
        let raw = r#"
[[deny]]
from = "domain/**"
to = "infra/**"
reason = "Clean architecture dependency rule"

[[allow_only]]
from = "app/**"
allow = ["domain/**", "ports/**"]
"#;
        let arch = ArchConfig::parse_toml(raw).expect("valid arch.toml");
        assert_eq!(arch.deny.len(), 1);
        assert_eq!(arch.allow_only.len(), 1);
    }
}
