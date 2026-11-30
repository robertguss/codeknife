//! `LanguageAdapter` trait and single-pass `build_code_model` pipeline.

use std::path::Path;

use anyhow::Result;
use codeknife_core::config::Config;
use codeknife_core::hash::xxh3_hex;
use codeknife_core::model::{CodeModel, FileId, Language};
use codeknife_core::walker::{
    DiscoveredFile, build_excludes, is_generated_source, walk_source_files,
};
use rayon::prelude::*;

use crate::builder::{ModelBuilder, ParsedRow};
use crate::cache::{CachedParsedFile, ParseCache, package_cache_key};
use crate::registry::adapter_for;
pub use crate::types::{
    ExtractedFile, ExtractedImport, ExtractedItem, ExtractedRef, ExtractedTest, ExtractedWrapper,
    LanguageAdapter, MutationOp, MutationSite, PackageRoot, ParseContext, TestCommandSpec,
};

/// Parses the repository once in parallel (read-only, no cache writes) and constructs `CodeModel`.
pub fn build_code_model(root: &Path, cfg: &Config) -> Result<CodeModel> {
    build_code_model_with_cache(root, cfg, false)
}

/// Parses the repository using `.codeknife/parse-cache.json` when `use_cache` is `true`.
pub fn build_code_model_with_cache(
    root: &Path,
    cfg: &Config,
    use_cache: bool,
) -> Result<CodeModel> {
    let excludes = build_excludes(&cfg.exclude)?;
    let discovered = walk_source_files(root, &excludes)?;
    build_code_model_with_opts(root, &discovered, use_cache)
}

/// Parses a pre-filtered list of discovered files into a `CodeModel`.
pub fn build_code_model_for_files(root: &Path, discovered: &[DiscoveredFile]) -> Result<CodeModel> {
    build_code_model_with_opts(root, discovered, false)
}

fn build_code_model_with_opts(
    root: &Path,
    discovered: &[DiscoveredFile],
    use_cache: bool,
) -> Result<CodeModel> {
    let packages = discover_all_packages(root);
    let cache = use_cache.then(|| ParseCache::load(root));
    let outcomes = parse_files_parallel(root, discovered, &packages, cache.as_ref());

    let mut rows = Vec::with_capacity(outcomes.len());
    let mut updates = Vec::new();
    for (row, maybe_update) in outcomes {
        if let Some(upd) = maybe_update {
            updates.push((row.rel_path.clone(), upd));
        }
        rows.push(row);
    }
    if let Some(c) = cache {
        c.update_and_save(root, discovered, updates);
    }

    let mut builder = ModelBuilder::new(root, packages);
    builder.ingest(rows);
    Ok(builder.finish())
}

fn discover_all_packages(root: &Path) -> Vec<PackageRoot> {
    let mut packages = Vec::new();
    for lang in [
        Language::Rust,
        Language::TypeScript,
        Language::JavaScript,
        Language::Python,
        Language::Go,
    ] {
        if let Ok(pkgs) = adapter_for(lang).discover_packages(root) {
            packages.extend(pkgs);
        }
    }
    packages
}

struct ParseEnv<'a> {
    root: &'a Path,
    packages: &'a [PackageRoot],
    cache: Option<&'a ParseCache>,
}

fn parse_files_parallel(
    root: &Path,
    discovered: &[DiscoveredFile],
    packages: &[PackageRoot],
    cache: Option<&ParseCache>,
) -> Vec<(ParsedRow, Option<CachedParsedFile>)> {
    let env = ParseEnv {
        root,
        packages,
        cache,
    };
    discovered
        .par_iter()
        .enumerate()
        .filter_map(|(idx, df)| parse_single_file(&env, idx, df))
        .collect()
}

fn parse_single_file(
    env: &ParseEnv<'_>,
    idx: usize,
    df: &DiscoveredFile,
) -> Option<(ParsedRow, Option<CachedParsedFile>)> {
    let source = std::fs::read_to_string(&df.abs_path).ok()?;
    if is_generated_source(&source) {
        return None;
    }
    let pkg_idx = find_owning_package(&df.rel_path, df.language, env.packages);
    let pkg_ref = pkg_idx.map(|i| &env.packages[i]);
    let pkg_key = package_cache_key(pkg_ref);
    let content_xxh3 = xxh3_hex(source.as_bytes());
    if let Some(hit) = env
        .cache
        .and_then(|c| c.lookup(&df.rel_path, &content_xxh3, df.language, &pkg_key))
    {
        return Some((
            ParsedRow {
                rel_path: df.rel_path.clone(),
                language: df.language,
                source,
                extracted: hit,
                pkg_idx,
            },
            None,
        ));
    }
    parse_uncached_file(
        env,
        (idx, df, pkg_idx, pkg_ref, pkg_key, content_xxh3),
        source,
    )
}

fn parse_uncached_file(
    env: &ParseEnv<'_>,
    (idx, df, pkg_idx, pkg_ref, pkg_key, content_xxh3): (
        usize,
        &DiscoveredFile,
        Option<usize>,
        Option<&PackageRoot>,
        String,
        String,
    ),
    source: String,
) -> Option<(ParsedRow, Option<CachedParsedFile>)> {
    let tree = crate::common::parse_source(df.language, &df.rel_path, &source)?;
    let adapter = adapter_for(df.language);
    let ctx = ParseContext {
        root: env.root,
        rel_path: &df.rel_path,
        source: &source,
        file_id: FileId(idx as u32),
        tree: &tree,
        package: pkg_ref,
    };
    let extracted = adapter.extract_file(&ctx).ok()?;
    let cache_entry = env.cache.is_some().then(|| CachedParsedFile {
        content_xxh3,
        language: df.language,
        pkg_key,
        extracted: extracted.clone(),
    });
    let row = ParsedRow {
        rel_path: df.rel_path.clone(),
        language: df.language,
        source,
        extracted,
        pkg_idx,
    };
    Some((row, cache_entry))
}

fn find_owning_package(rel_path: &str, lang: Language, pkgs: &[PackageRoot]) -> Option<usize> {
    let mut best: Option<(usize, usize)> = None;
    for (idx, pkg) in pkgs.iter().enumerate() {
        if pkg.language != lang {
            continue;
        }
        let matches = pkg.rel_dir.is_empty()
            || rel_path == pkg.rel_dir
            || rel_path.starts_with(&format!("{}/", pkg.rel_dir));
        if matches && best.map(|(_, b)| pkg.rel_dir.len() >= b).unwrap_or(true) {
            best = Some((idx, pkg.rel_dir.len()));
        }
    }
    best.map(|(i, _)| i)
}
