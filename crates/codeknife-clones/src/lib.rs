//! Blade 3: Normalized AST MinHash/LSH Clone Detector, DTO Shape Overlap & Reinvented Helper Check.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use anyhow::Result;
use codeknife_core::config::Config;
use codeknife_core::finding::{Blade, Finding, RelatedSpan, Severity, Span};
use codeknife_core::hash::xxh3_u64;
use codeknife_core::ir::CloneClusterMetric;
use codeknife_core::model::{CodeModel, ItemKind};

const SHINGLE_K: usize = 5;
const MINHASH_LEN: usize = 64;
const LSH_BANDS: usize = 16;
const LSH_ROWS: usize = 4;

#[derive(Debug, Clone)]
struct Fragment {
    file: String,
    start_line: usize,
    end_line: usize,
    line_count: usize,
    symbol: String,
    is_whole_fn: bool,
    shingles: HashSet<u64>,
    sig: [u64; MINHASH_LEN],
}

#[derive(Debug, Clone, Default)]
pub struct ClonesResult {
    pub findings: Vec<Finding>,
    pub cluster_metrics: Vec<CloneClusterMetric>,
}

/// Runs structural AST clone detection, DTO shape overlap, and `--changed` reinvented helper checks.
pub fn analyze(
    model: &CodeModel,
    cfg: &Config,
    changed_files: Option<&BTreeSet<String>>,
    threshold_override: Option<f64>,
) -> Result<ClonesResult> {
    let threshold = threshold_override.unwrap_or(cfg.thresholds.clone_similarity);
    let fragments = collect_fragments(model, cfg);
    let mut res = ClonesResult::default();

    find_ast_clones(&fragments, cfg, threshold, changed_files, &mut res);
    find_dto_shape_clones(
        model,
        cfg.thresholds.dto_field_overlap,
        changed_files,
        &mut res.findings,
    );
    if let Some(changed) = changed_files {
        find_reinvented_helpers(&fragments, changed, &mut res.findings);
    }

    Ok(res)
}

fn collect_fragments(model: &CodeModel, cfg: &Config) -> Vec<Fragment> {
    let mut frags = Vec::new();
    for item in &model.items {
        if item.is_test || !matches!(item.kind, ItemKind::Function | ItemKind::Method) {
            continue;
        }
        let file = model.file(item.file);
        if item.metrics.lines >= cfg.thresholds.clone_min_lines
            && item.norm_tokens.len() >= cfg.thresholds.clone_min_nodes
        {
            let shingles = build_shingles(&item.norm_tokens);
            if !shingles.is_empty() {
                let sig = minhash_sig(&shingles);
                frags.push(Fragment {
                    file: file.path.clone(),
                    start_line: item.start_line,
                    end_line: item.end_line,
                    line_count: item.metrics.lines,
                    symbol: item.qual_name.clone(),
                    is_whole_fn: true,
                    shingles,
                    sig,
                });
            }
        }
        for blk in &item.statement_blocks {
            if blk.line_count >= cfg.thresholds.clone_min_lines
                && blk.node_count >= cfg.thresholds.clone_min_nodes
            {
                let shingles = build_shingles(&blk.norm_tokens);
                if !shingles.is_empty() {
                    let sig = minhash_sig(&shingles);
                    frags.push(Fragment {
                        file: file.path.clone(),
                        start_line: blk.start_line,
                        end_line: blk.end_line,
                        line_count: blk.line_count,
                        symbol: format!("{}@L{}", item.qual_name, blk.start_line),
                        is_whole_fn: false,
                        shingles,
                        sig,
                    });
                }
            }
        }
    }
    frags
}

fn build_shingles(tokens: &[String]) -> HashSet<u64> {
    if tokens.len() < SHINGLE_K {
        return HashSet::new();
    }
    let mut set = HashSet::with_capacity(tokens.len() - SHINGLE_K + 1);
    for win in tokens.windows(SHINGLE_K) {
        let joined = win.join("\x1f");
        set.insert(xxh3_u64(joined.as_bytes()));
    }
    set
}

fn minhash_sig(shingles: &HashSet<u64>) -> [u64; MINHASH_LEN] {
    let mut sig = [u64::MAX; MINHASH_LEN];
    for (i, slot) in sig.iter_mut().enumerate() {
        let seed = (i as u64)
            .wrapping_mul(0x9e37_79b9_7f4a_7c15)
            .wrapping_add(1);
        let mut min_v = u64::MAX;
        for &s in shingles {
            let mixed = s.wrapping_mul(seed) ^ (s >> 17);
            if mixed < min_v {
                min_v = mixed;
            }
        }
        *slot = min_v;
    }
    sig
}

fn jaccard(a: &HashSet<u64>, b: &HashSet<u64>) -> f64 {
    if a.is_empty() || b.is_empty() {
        return 0.0;
    }
    let (small, large) = if a.len() <= b.len() { (a, b) } else { (b, a) };
    let inter = small.iter().filter(|h| large.contains(h)).count();
    let union = a.len() + b.len() - inter;
    if union == 0 {
        0.0
    } else {
        inter as f64 / union as f64
    }
}

fn find_ast_clones(
    frags: &[Fragment],
    cfg: &Config,
    threshold: f64,
    changed_files: Option<&BTreeSet<String>>,
    res: &mut ClonesResult,
) {
    let mut buckets: HashMap<(usize, u64), Vec<usize>> = HashMap::new();
    for (idx, frag) in frags.iter().enumerate() {
        for band in 0..LSH_BANDS {
            let start = band * LSH_ROWS;
            let slice = &frag.sig[start..start + LSH_ROWS];
            let mut key = 0u64;
            for &v in slice {
                key = key.rotate_left(13) ^ v;
            }
            buckets.entry((band, key)).or_default().push(idx);
        }
    }

    let mut seen_pairs: HashSet<(usize, usize)> = HashSet::new();
    let mut adj: HashMap<usize, Vec<(usize, f64)>> = HashMap::new();

    for bucket in buckets.values() {
        if bucket.len() < 2 {
            continue;
        }
        for i in 0..bucket.len() {
            for j in (i + 1)..bucket.len() {
                let (a, b) = (bucket[i].min(bucket[j]), bucket[i].max(bucket[j]));
                if !seen_pairs.insert((a, b)) {
                    continue;
                }
                let fa = &frags[a];
                let fb = &frags[b];
                // Skip overlapping fragments inside the same file/function.
                if fa.file == fb.file
                    && !(fa.end_line < fb.start_line || fb.end_line < fa.start_line)
                {
                    continue;
                }
                let sim = jaccard(&fa.shingles, &fb.shingles);
                if sim >= threshold {
                    adj.entry(a).or_default().push((b, sim));
                    adj.entry(b).or_default().push((a, sim));
                }
            }
        }
    }

    // Group connected clone pairs into deduplicated clusters.
    let mut visited = HashSet::new();
    let mut keys: Vec<usize> = adj.keys().copied().collect();
    keys.sort_unstable();

    for start in keys {
        if !visited.insert(start) {
            continue;
        }
        let mut stack = vec![start];
        let mut group = Vec::new();
        let mut min_sim = 1.0f64;
        while let Some(cur) = stack.pop() {
            group.push(cur);
            if let Some(neighbors) = adj.get(&cur) {
                for &(nxt, sim) in neighbors {
                    min_sim = min_sim.min(sim);
                    if visited.insert(nxt) {
                        stack.push(nxt);
                    }
                }
            }
        }
        group.sort_unstable();
        if group.len() < 2 {
            continue;
        }

        // Rule-of-Three noise filter: 2-copy matches require larger footprint (>= 12 lines)
        let min_lines = group
            .iter()
            .map(|&i| frags[i].line_count)
            .min()
            .unwrap_or(0);
        if group.len() == 2 && min_lines < cfg.thresholds.clone_min_lines.max(12) {
            continue;
        }

        if let Some(filter) = changed_files
            && !group.iter().any(|&i| filter.contains(&frags[i].file))
        {
            continue;
        }

        let primary = &frags[group[0]];
        let evidence: Vec<RelatedSpan> = group[1..]
            .iter()
            .take(5)
            .map(|&i| RelatedSpan {
                file: frags[i].file.clone(),
                line: frags[i].start_line,
                label: format!(
                    "similar {} ({} lines)",
                    frags[i].symbol, frags[i].line_count
                ),
            })
            .collect();

        let locs: Vec<String> = group
            .iter()
            .map(|&i| {
                format!(
                    "{}:{}-{}",
                    frags[i].file, frags[i].start_line, frags[i].end_line
                )
            })
            .collect();
        res.cluster_metrics.push(CloneClusterMetric {
            signature: format!("{:016x}", primary.sig[0]),
            similarity: min_sim,
            locations: locs,
        });

        res.findings.push(
            Finding::new(
                "CK_CLONE_BLOCK",
                Blade::Clones,
                Severity::Warning,
                Span::lines(&primary.file, primary.start_line, primary.end_line)
                    .with_symbol(primary.symbol.clone()),
                format!(
                    "AST clone cluster ({} copies, {:.0}% structural similarity, ~{min_lines} lines)",
                    group.len(),
                    min_sim * 100.0
                ),
                "Extract the shared logic into one reusable helper parameterized on the differing values.",
            )
            .with_impact(55.0)
            .with_metric(group.len() as f64)
            .with_evidence(evidence),
        );
    }
}

fn find_dto_shape_clones(
    model: &CodeModel,
    min_overlap: f64,
    changed_files: Option<&BTreeSet<String>>,
    out: &mut Vec<Finding>,
) {
    let structs: Vec<_> = model
        .items
        .iter()
        .filter(|i| {
            matches!(
                i.kind,
                ItemKind::Struct | ItemKind::Class | ItemKind::Interface
            ) && i.fields.len() >= 3
                && !i.is_test
        })
        .collect();

    let mut reported: BTreeSet<(u32, u32)> = BTreeSet::new();
    for i in 0..structs.len() {
        for j in (i + 1)..structs.len() {
            let a = structs[i];
            let b = structs[j];
            if a.file == b.file {
                continue;
            }
            let fa = &model.file(a.file).path;
            let fb = &model.file(b.file).path;
            if let Some(filter) = changed_files
                && !filter.contains(fa)
                && !filter.contains(fb)
            {
                continue;
            }
            let set_a: BTreeSet<&str> = a.fields.iter().map(String::as_str).collect();
            let set_b: BTreeSet<&str> = b.fields.iter().map(String::as_str).collect();
            let inter = set_a.intersection(&set_b).count();
            let union = set_a.union(&set_b).count();
            if union == 0 {
                continue;
            }
            let sim = inter as f64 / union as f64;
            if sim >= min_overlap && reported.insert((a.id.0, b.id.0)) {
                out.push(
                    Finding::new(
                        "CK_CLONE_DTO_SHAPE",
                        Blade::Clones,
                        Severity::Warning,
                        Span::lines(fb, b.start_line, b.end_line).with_symbol(b.qual_name.clone()),
                        format!(
                            "`{}` shares {:.0}% of fields with `{}` ({}:{})",
                            b.name,
                            sim * 100.0,
                            a.name,
                            fa,
                            a.start_line
                        ),
                        format!("Consolidate duplicate DTO/schema types `{}` and `{}` or share an embedded core type.", b.name, a.name),
                    )
                    .with_impact(45.0)
                    .with_metric(sim * 100.0),
                );
            }
        }
    }
}

fn find_reinvented_helpers(frags: &[Fragment], changed: &BTreeSet<String>, out: &mut Vec<Finding>) {
    let changed_fns: Vec<&Fragment> = frags
        .iter()
        .filter(|f| f.is_whole_fn && changed.contains(&f.file))
        .collect();
    let existing_fns: Vec<&Fragment> = frags
        .iter()
        .filter(|f| f.is_whole_fn && !changed.contains(&f.file))
        .collect();

    let mut seen = BTreeMap::new();
    for cf in changed_fns {
        let mut best: Option<(f64, &Fragment)> = None;
        for ef in &existing_fns {
            let sim = jaccard(&cf.shingles, &ef.shingles);
            if sim >= 0.78 && best.is_none_or(|(bs, _)| sim > bs) {
                best = Some((sim, ef));
            }
        }
        if let Some((sim, existing)) = best {
            seen.insert(cf.symbol.clone(), (cf, existing, sim));
        }
    }

    for (_, (cf, existing, sim)) in seen {
        out.push(
            Finding::new(
                "CK_CLONE_REINVENTED_HELPER",
                Blade::Clones,
                Severity::Warning,
                Span::lines(&cf.file, cf.start_line, cf.end_line).with_symbol(cf.symbol.clone()),
                format!(
                    "new function `{}` is {:.0}% structurally similar to existing helper `{}`",
                    cf.symbol,
                    sim * 100.0,
                    existing.symbol
                ),
                format!(
                    "Reuse existing helper `{}` at {}:{} instead of reinventing duplicate logic.",
                    existing.symbol, existing.file, existing.start_line
                ),
            )
            .with_impact(65.0)
            .with_metric(sim * 100.0),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use codeknife_lang::build_code_model;
    use tempfile::TempDir;

    #[test]
    fn detects_ast_clone_and_dto_overlap_across_files() {
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(
            root.join("src/a.ts"),
            r#"
export interface UserPayload { id: string; email: string; name: string; role: string; }
export function processOrderA(items: number[], rate: number): number {
    let total = 0;
    for (const item of items) {
        if (item > 0) {
            const taxed = item * rate;
            const rounded = Math.round(taxed);
            if (rounded > 10) {
                total += rounded;
            } else {
                total += item;
            }
        }
    }
    return total;
}
"#,
        )
        .unwrap();
        std::fs::write(
            root.join("src/b.ts"),
            r#"
export interface UserDto { id: string; email: string; name: string; role: string; }
export function processInvoiceB(rows: number[], mult: number): number {
    let acc = 0;
    for (const row of rows) {
        if (row > 0) {
            const scaled = row * mult;
            const rounded = Math.round(scaled);
            if (rounded > 10) {
                acc += rounded;
            } else {
                acc += row;
            }
        }
    }
    return acc;
}
"#,
        )
        .unwrap();

        let cfg = Config::default();
        let model = build_code_model(root, &cfg).unwrap();
        let res = analyze(&model, &cfg, None, None).unwrap();
        assert!(res.findings.iter().any(|f| f.rule == "CK_CLONE_BLOCK"));
        assert!(res.findings.iter().any(|f| f.rule == "CK_CLONE_DTO_SHAPE"));

        let mut changed = BTreeSet::new();
        changed.insert("src/b.ts".into());
        let diff_res = analyze(&model, &cfg, Some(&changed), None).unwrap();
        assert!(
            diff_res
                .findings
                .iter()
                .any(|f| f.rule == "CK_CLONE_REINVENTED_HELPER")
        );
    }
}
