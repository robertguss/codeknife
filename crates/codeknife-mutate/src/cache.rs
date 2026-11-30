//! Differential mutation cache persisted in `.codeknife/mutate-cache.json`.

use std::collections::BTreeMap;
use std::path::Path;

use anyhow::{Context, Result};
use codeknife_core::hash::xxh3_hex;
use codeknife_core::ir::IR_DIR;
use codeknife_lang::MutationSite;
use serde::{Deserialize, Serialize};

pub const CACHE_FILE: &str = ".codeknife/mutate-cache.json";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MutantOutcome {
    Killed,
    Survived,
    Timeout,
    Unviable,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CachedMutant {
    pub fn_symbol: String,
    pub body_sha256: String,
    pub outcome: MutantOutcome,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MutateCache {
    entries: BTreeMap<String, CachedMutant>,
}

impl MutateCache {
    pub fn record(&mut self, key: String, entry: CachedMutant) {
        self.entries.insert(key, entry);
    }
    pub fn load(root: &Path) -> Result<Self> {
        let p = root.join(CACHE_FILE);
        if !p.exists() {
            return Ok(Self::default());
        }
        let raw =
            std::fs::read_to_string(&p).with_context(|| format!("reading {}", p.display()))?;
        Ok(serde_json::from_str(&raw).unwrap_or_default())
    }

    pub fn save(&self, root: &Path) -> Result<()> {
        let dir = root.join(IR_DIR);
        std::fs::create_dir_all(&dir)?;
        let p = root.join(CACHE_FILE);
        let json = serde_json::to_string_pretty(self)?;
        std::fs::write(&p, json)?;
        Ok(())
    }

    #[must_use]
    pub fn site_key(site: &MutationSite) -> String {
        let raw = format!(
            "{}\t{}\t{}\t{}\t{}",
            site.file, site.fn_symbol, site.line, site.original, site.replacement
        );
        xxh3_hex(raw.as_bytes())
    }

    #[must_use]
    pub fn was_killed_for_unchanged_fn(&self, key: &str, body_sha256: &str) -> bool {
        self.entries
            .get(key)
            .is_some_and(|e| e.body_sha256 == body_sha256 && e.outcome == MutantOutcome::Killed)
    }
}
