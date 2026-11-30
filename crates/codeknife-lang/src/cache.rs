//! Content-hashed persistent parse cache stored in `.codeknife/parse-cache.json`.

use std::collections::{BTreeMap, HashSet};
use std::path::Path;

use codeknife_core::hash::xxh3_hex;
use codeknife_core::ir::IR_DIR;
use codeknife_core::model::Language;
use codeknife_core::walker::DiscoveredFile;
use serde::{Deserialize, Serialize};

use crate::types::{ExtractedFile, PackageRoot};

pub const PARSE_CACHE_FILE: &str = ".codeknife/parse-cache.json";
const CACHE_VERSION: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct CachedParsedFile {
    pub content_xxh3: String,
    pub language: Language,
    pub pkg_key: String,
    pub extracted: ExtractedFile,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct ParseCache {
    pub version: u32,
    pub tool_version: String,
    pub entries: BTreeMap<String, CachedParsedFile>,
}

impl Default for ParseCache {
    fn default() -> Self {
        Self {
            version: CACHE_VERSION,
            tool_version: env!("CARGO_PKG_VERSION").to_string(),
            entries: BTreeMap::new(),
        }
    }
}

impl ParseCache {
    pub(crate) fn load(root: &Path) -> Self {
        let path = root.join(PARSE_CACHE_FILE);
        let Ok(raw) = std::fs::read_to_string(path) else {
            return Self::default();
        };
        let Ok(parsed) = serde_json::from_str::<Self>(&raw) else {
            return Self::default();
        };
        if parsed.version != CACHE_VERSION || parsed.tool_version != env!("CARGO_PKG_VERSION") {
            return Self::default();
        }
        parsed
    }

    pub(crate) fn lookup(
        &self,
        rel_path: &str,
        content_hash: &str,
        lang: Language,
        pkg_key: &str,
    ) -> Option<ExtractedFile> {
        let entry = self.entries.get(rel_path)?;
        if entry.content_xxh3 == content_hash && entry.language == lang && entry.pkg_key == pkg_key
        {
            Some(entry.extracted.clone())
        } else {
            None
        }
    }

    pub(crate) fn update_and_save(
        mut self,
        root: &Path,
        discovered: &[DiscoveredFile],
        updates: Vec<(String, CachedParsedFile)>,
    ) {
        let live: HashSet<&str> = discovered.iter().map(|d| d.rel_path.as_str()).collect();
        let prev_len = self.entries.len();
        self.entries.retain(|k, _| live.contains(k.as_str()));
        let pruned = self.entries.len() != prev_len;
        let has_updates = !updates.is_empty();
        for (k, v) in updates {
            self.entries.insert(k, v);
        }
        if has_updates || pruned {
            let _ = self.save_atomic(root);
        }
    }

    fn save_atomic(&self, root: &Path) -> std::io::Result<()> {
        let dir = root.join(IR_DIR);
        std::fs::create_dir_all(&dir)?;
        let final_path = root.join(PARSE_CACHE_FILE);
        let tmp_path = dir.join(format!("parse-cache.{}.tmp", std::process::id()));
        let json = serde_json::to_string(self).map_err(std::io::Error::other)?;
        std::fs::write(&tmp_path, json)?;
        std::fs::rename(tmp_path, final_path)
    }
}

#[must_use]
pub(crate) fn package_cache_key(pkg: Option<&PackageRoot>) -> String {
    let Some(p) = pkg else {
        return String::new();
    };
    let mut raw = format!("{}:{}:{}", p.name, p.rel_dir, p.is_library_root);
    if let Some(ref base) = p.ts_base_url {
        raw.push(':');
        raw.push_str(base);
    }
    for (k, vs) in &p.ts_paths {
        raw.push('|');
        raw.push_str(k);
        raw.push('=');
        raw.push_str(&vs.join(","));
    }
    xxh3_hex(raw.as_bytes())
}

#[cfg(test)]
mod tests {
    use codeknife_core::config::Config;
    use tempfile::TempDir;

    use super::*;
    use crate::{build_code_model, build_code_model_with_cache};

    #[test]
    fn incremental_parse_cache_matches_cold_build_and_invalidates_edited_file() {
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(
            root.join("Cargo.toml"),
            "[package]\nname=\"cachedemo\"\nversion=\"0.1.0\"\n",
        )
        .unwrap();
        std::fs::write(
            root.join("src/lib.rs"),
            "pub mod a;\npub fn top() -> i32 { a::helper() }\n",
        )
        .unwrap();
        std::fs::write(root.join("src/a.rs"), "pub fn helper() -> i32 { 1 }\n").unwrap();

        let cfg = Config::default();
        let no_cache = build_code_model(root, &cfg).unwrap();
        assert!(!root.join(".codeknife").exists());

        let cold = build_code_model_with_cache(root, &cfg, true).unwrap();
        assert!(root.join(PARSE_CACHE_FILE).is_file());
        assert_eq!(cold.items.len(), no_cache.items.len());

        let warm = build_code_model_with_cache(root, &cfg, true).unwrap();
        assert_eq!(warm.items.len(), cold.items.len());
        assert_eq!(warm.references.len(), cold.references.len());

        std::fs::write(
            root.join("src/a.rs"),
            "pub fn helper() -> i32 { 1 }\npub fn second_fn() -> i32 { 2 }\n",
        )
        .unwrap();
        let after_edit = build_code_model_with_cache(root, &cfg, true).unwrap();
        assert!(after_edit.items.iter().any(|i| i.name == "second_fn"));
        assert_eq!(after_edit.items.len(), cold.items.len() + 1);
    }
}
