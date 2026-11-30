//! AST fragment collection, MinHash/LSH clustering, and `--changed` reinvented helper checks.

use std::collections::{BTreeSet, HashMap, HashSet};

use codeknife_core::config::Config;
use codeknife_core::finding::{Blade, Finding, RelatedSpan, Severity, Span};
use codeknife_core::hash::xxh3_u64;
use codeknife_core::ir::CloneClusterMetric;
use codeknife_core::model::{CodeModel, ItemKind};

use crate::ClonesResult;

const SHINGLE_K: usize = 5;
const MINHASH_LEN: usize = 64;
const LSH_BANDS: usize = 16;
const LSH_ROWS: usize = 4;

#[derive(Debug, Clone)]
pub(crate) struct Fragment {
    pub file: String,
    pub start_line: usize,
    pub end_line: usize,
    pub line_count: usize,
    pub symbol: String,
    pub is_whole_fn: bool,
    pub shingles: HashSet<u64>,
    pub sig: [u64; MINHASH_LEN],
}

pub(crate) fn collect_fragments(model: &CodeModel, cfg: &Config) -> Vec<Fragment> {
    let mut frags = Vec::new();
    for item in &model.items {
        if item.is_test || !matches!(item.kind, ItemKind::Function | ItemKind::Method) {
            continue;
        }
        let path = &model.file(item.file).path;
        collect_item_fragments(item, path, cfg, &mut frags);
    }
    frags
}

fn collect_item_fragments(
    item: &codeknife_core::model::Item,
    path: &str,
    cfg: &Config,
    frags: &mut Vec<Fragment>,
) {
    let (min_lines, min_nodes) = (
        cfg.thresholds.clone_min_lines,
        cfg.thresholds.clone_min_nodes,
    );
    if item.metrics.lines >= min_lines && item.norm_tokens.len() >= min_nodes {
        let meta = FragmentMeta {
            file: path,
            start: item.start_line,
            end: item.end_line,
            lines: item.metrics.lines,
            symbol: item.qual_name.clone(),
            whole_fn: true,
        };
        frags.extend(make_fragment(&item.norm_tokens, meta));
    }
    for blk in &item.statement_blocks {
        if blk.line_count >= min_lines && blk.node_count >= min_nodes {
            let meta = FragmentMeta {
                file: path,
                start: blk.start_line,
                end: blk.end_line,
                lines: blk.line_count,
                symbol: format!("{}@L{}", item.qual_name, blk.start_line),
                whole_fn: false,
            };
            frags.extend(make_fragment(&blk.norm_tokens, meta));
        }
    }
}

struct FragmentMeta<'a> {
    file: &'a str,
    start: usize,
    end: usize,
    lines: usize,
    symbol: String,
    whole_fn: bool,
}

fn make_fragment(tokens: &[String], meta: FragmentMeta<'_>) -> Option<Fragment> {
    let shingles = build_shingles(tokens);
    if shingles.is_empty() {
        return None;
    }
    let sig = minhash_sig(&shingles);
    Some(Fragment {
        file: meta.file.to_string(),
        start_line: meta.start,
        end_line: meta.end,
        line_count: meta.lines,
        symbol: meta.symbol,
        is_whole_fn: meta.whole_fn,
        shingles,
        sig,
    })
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

pub(crate) fn jaccard(a: &HashSet<u64>, b: &HashSet<u64>) -> f64 {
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

pub(crate) fn find_ast_clones(
    frags: &[Fragment],
    cfg: &Config,
    (threshold, changed_files): (f64, Option<&BTreeSet<String>>),
    res: &mut ClonesResult,
) {
    let buckets = build_lsh_buckets(frags);
    let adj = collect_clone_edges(frags, &buckets, threshold);
    let mut visited = HashSet::new();
    let mut keys: Vec<usize> = adj.keys().copied().collect();
    keys.sort_unstable();
    let min_two_lines = cfg.thresholds.clone_min_lines.max(12);
    for start in keys {
        if !visited.insert(start) {
            continue;
        }
        let (group, min_sim) = collect_connected_cluster(start, &adj, &mut visited);
        if group.len() < 2 {
            continue;
        }
        record_clone_cluster(frags, &group, (min_sim, min_two_lines, changed_files), res);
    }
}

fn build_lsh_buckets(frags: &[Fragment]) -> HashMap<(usize, u64), Vec<usize>> {
    let mut buckets: HashMap<(usize, u64), Vec<usize>> = HashMap::new();
    for (idx, frag) in frags.iter().enumerate() {
        for band in 0..LSH_BANDS {
            let start = band * LSH_ROWS;
            let key = frag.sig[start..start + LSH_ROWS]
                .iter()
                .fold(0u64, |acc, &v| acc.rotate_left(13) ^ v);
            buckets.entry((band, key)).or_default().push(idx);
        }
    }
    buckets
}

type CloneAdj = HashMap<usize, Vec<(usize, f64)>>;

struct EdgeAcc<'a> {
    seen: &'a mut HashSet<(usize, usize)>,
    adj: &'a mut CloneAdj,
}

fn collect_clone_edges(
    frags: &[Fragment],
    buckets: &HashMap<(usize, u64), Vec<usize>>,
    threshold: f64,
) -> CloneAdj {
    let mut seen = HashSet::new();
    let mut adj = HashMap::new();
    let mut acc = EdgeAcc {
        seen: &mut seen,
        adj: &mut adj,
    };
    for bucket in buckets.values().filter(|b| b.len() >= 2) {
        add_bucket_edges(frags, bucket, threshold, &mut acc);
    }
    adj
}

fn add_bucket_edges(frags: &[Fragment], bucket: &[usize], threshold: f64, acc: &mut EdgeAcc<'_>) {
    for i in 0..bucket.len() {
        for j in (i + 1)..bucket.len() {
            let (a, b) = (bucket[i].min(bucket[j]), bucket[i].max(bucket[j]));
            if !acc.seen.insert((a, b)) || fragments_overlap(&frags[a], &frags[b]) {
                continue;
            }
            let sim = jaccard(&frags[a].shingles, &frags[b].shingles);
            if sim >= threshold {
                acc.adj.entry(a).or_default().push((b, sim));
                acc.adj.entry(b).or_default().push((a, sim));
            }
        }
    }
}

fn fragments_overlap(fa: &Fragment, fb: &Fragment) -> bool {
    fa.file == fb.file && !(fa.end_line < fb.start_line || fb.end_line < fa.start_line)
}

fn collect_connected_cluster(
    start: usize,
    adj: &HashMap<usize, Vec<(usize, f64)>>,
    visited: &mut HashSet<usize>,
) -> (Vec<usize>, f64) {
    let mut stack = vec![start];
    let mut group = Vec::new();
    let mut min_sim = 1.0f64;
    while let Some(cur) = stack.pop() {
        group.push(cur);
        for &(nxt, sim) in adj.get(&cur).into_iter().flatten() {
            min_sim = min_sim.min(sim);
            if visited.insert(nxt) {
                stack.push(nxt);
            }
        }
    }
    group.sort_unstable();
    (group, min_sim)
}

fn record_clone_cluster(
    frags: &[Fragment],
    group: &[usize],
    (min_sim, min_two_lines, changed_files): (f64, usize, Option<&BTreeSet<String>>),
    res: &mut ClonesResult,
) {
    let min_lines = group
        .iter()
        .map(|&i| frags[i].line_count)
        .min()
        .unwrap_or(0);
    if (group.len() == 2 && min_lines < min_two_lines)
        || changed_files.is_some_and(|f| !group.iter().any(|&i| f.contains(&frags[i].file)))
    {
        return;
    }
    let primary = &frags[group[0]];
    if !primary.is_whole_fn && covered_by_whole_fn(primary, frags, group) {
        return;
    }
    res.cluster_metrics.push(CloneClusterMetric {
        signature: format!("{:016x}", primary.sig[0]),
        similarity: min_sim,
        locations: group
            .iter()
            .map(|&i| {
                format!(
                    "{}:{}-{}",
                    frags[i].file, frags[i].start_line, frags[i].end_line
                )
            })
            .collect(),
    });
    res.findings.push(build_clone_finding(
        frags,
        group,
        (primary, min_sim, min_lines),
    ));
}

fn covered_by_whole_fn(primary: &Fragment, frags: &[Fragment], group: &[usize]) -> bool {
    group.iter().filter(|&&i| frags[i].is_whole_fn).any(|&i| {
        let w = &frags[i];
        w.file == primary.file
            && primary.start_line >= w.start_line
            && primary.end_line <= w.end_line
    })
}

fn build_clone_finding(
    frags: &[Fragment],
    group: &[usize],
    (primary, min_sim, min_lines): (&Fragment, f64, usize),
) -> Finding {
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
    Finding::new(
        "CK_CLONE_BLOCK",
        Blade::Clones,
        Severity::Warning,
        Span::lines(&primary.file, primary.start_line, primary.end_line)
            .with_symbol(primary.symbol.clone()),
    )
    .with_advice(
        format!(
            "AST clone cluster ({} copies, {:.0}% structural similarity, ~{min_lines} lines)",
            group.len(),
            min_sim * 100.0
        ),
        "Extract the shared logic into one reusable helper parameterized on the differing values.",
    )
    .with_impact(55.0)
    .with_metric(group.len() as f64)
    .with_evidence(evidence)
}
