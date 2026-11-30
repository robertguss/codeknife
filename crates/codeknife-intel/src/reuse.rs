//! Pre-write Reuse Oracle: semantic + structural search over existing repository symbols.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use codeknife_core::graph::Graph;
use codeknife_core::ids::Language;
use codeknife_core::model::{CodeModel, Item, ItemKind, Visibility};
use serde::{Deserialize, Serialize};

use crate::reuse_text::{
    build_reuse_hint, expand_terms, extract_leading_doc, extract_signature, item_kind_label,
    tokenize_text, vis_label,
};

pub struct ReuseQuery<'a> {
    pub query: &'a str,
    pub lang: Option<Language>,
    pub snippet: Option<&'a str>,
    pub exclude_file: Option<&'a str>,
    pub top: usize,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ReuseCandidate {
    pub symbol: String,
    pub name: String,
    pub kind: String,
    pub visibility: String,
    pub file: String,
    pub start_line: usize,
    pub end_line: usize,
    pub language: String,
    pub score: f32,
    pub signature: String,
    pub doc_summary: Option<String>,
    pub matched_terms: Vec<String>,
    pub inbound_callers: usize,
    pub reuse_hint: String,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ReuseReport {
    pub query: String,
    pub scanned_items: usize,
    pub candidates: Vec<ReuseCandidate>,
}

struct ItemDoc<'a> {
    item: &'a Item,
    file: &'a str,
    lang: Language,
    doc: Option<String>,
    sig: String,
    name_terms: BTreeSet<String>,
    doc_terms: BTreeSet<String>,
    path_terms: BTreeSet<String>,
    body_terms: BTreeSet<String>,
}

/// Finds existing codebase functions, types, and interfaces matching an intent query or snippet.
#[must_use]
pub fn find_reusable_symbols(
    model: &CodeModel,
    graph: &Graph,
    req: &ReuseQuery<'_>,
) -> ReuseReport {
    let docs: Vec<ItemDoc<'_>> = collect_docs(model, req);
    let scanned_items = docs.len();
    let idf = compute_idf(&docs);
    let base_terms = tokenize_text(req.query);
    let base_count = base_terms.len().max(1);
    let q_terms = expand_terms(base_terms);
    let snip_terms = req.snippet.map(tokenize_text).unwrap_or_default();

    let mut candidates: Vec<ReuseCandidate> = docs
        .iter()
        .filter_map(|doc| score_doc(doc, graph, (&q_terms, base_count, &snip_terms, &idf)))
        .collect();
    sort_candidates(&mut candidates);
    candidates.truncate(req.top.max(1));

    ReuseReport {
        query: req.query.to_string(),
        scanned_items,
        candidates,
    }
}

fn collect_docs<'a>(model: &'a CodeModel, req: &ReuseQuery<'_>) -> Vec<ItemDoc<'a>> {
    model
        .items
        .iter()
        .filter(|i| is_reusable_kind(i.kind) && !i.is_test)
        .filter_map(|i| {
            let sf = model.file(i.file);
            if sf.is_test_file
                || req.lang.is_some_and(|l| sf.language != l)
                || req.exclude_file.is_some_and(|ex| sf.path == ex)
            {
                return None;
            }
            Some(build_item_doc(i, sf.path.as_str(), &sf.source, sf.language))
        })
        .collect()
}

fn is_reusable_kind(kind: ItemKind) -> bool {
    matches!(
        kind,
        ItemKind::Function
            | ItemKind::Method
            | ItemKind::Struct
            | ItemKind::Class
            | ItemKind::Enum
            | ItemKind::Trait
            | ItemKind::Interface
    )
}

fn build_item_doc<'a>(item: &'a Item, file: &'a str, source: &str, lang: Language) -> ItemDoc<'a> {
    let doc = extract_leading_doc(source, item.start_line);
    let sig = extract_signature(source, item.start_line);
    let name_terms = tokenize_text(&format!("{} {}", item.name, item.qual_name));
    let doc_terms = doc.as_deref().map(tokenize_text).unwrap_or_default();
    let path_terms = tokenize_text(file);
    let body_terms = collect_body_terms(item, &sig);
    ItemDoc {
        item,
        file,
        lang,
        doc,
        sig,
        name_terms,
        doc_terms,
        path_terms,
        body_terms,
    }
}

fn collect_body_terms(item: &Item, sig: &str) -> BTreeSet<String> {
    let mut terms = tokenize_text(sig);
    for p in &item.params {
        terms.extend(tokenize_text(&p.name));
        if let Some(ref ty) = p.ty {
            terms.extend(tokenize_text(ty));
        }
    }
    for f in &item.fields {
        terms.extend(tokenize_text(f));
    }
    for tok in &item.norm_tokens {
        terms.extend(tokenize_text(tok));
    }
    terms
}

fn compute_idf(docs: &[ItemDoc<'_>]) -> HashMap<String, f32> {
    let total = docs.len().max(1) as f32;
    let mut df: HashMap<String, usize> = HashMap::new();
    for d in docs {
        let mut union = d.name_terms.clone();
        union.extend(d.doc_terms.iter().cloned());
        union.extend(d.path_terms.iter().cloned());
        union.extend(d.body_terms.iter().cloned());
        for t in union {
            *df.entry(t).or_insert(0) += 1;
        }
    }
    df.into_iter()
        .map(|(k, c)| (k, ((total + 1.0) / (c as f32 + 1.0)).ln() + 1.0))
        .collect()
}

type ScoreInputs<'a> = (
    &'a BTreeMap<String, f32>,
    usize,
    &'a BTreeSet<String>,
    &'a HashMap<String, f32>,
);

fn score_doc(doc: &ItemDoc<'_>, graph: &Graph, inputs: ScoreInputs<'_>) -> Option<ReuseCandidate> {
    let (q_terms, base_count, snip_terms, idf) = inputs;
    let (lexical, cov_mult, matched) = score_lexical(doc, q_terms, idf, base_count);
    let raw = lexical + score_snippet_overlap(doc, snip_terms);
    if raw <= 0.01 {
        return None;
    }
    let inbound = graph.inbound_calls.get(&doc.item.id).map_or(0, Vec::len);
    let vis_mult = match doc.item.visibility {
        Visibility::Public => 1.25,
        Visibility::Module => 1.05,
        Visibility::Private => 0.85,
    };
    let adjusted = raw * cov_mult * vis_mult + (inbound.min(10) as f32) * 0.6;
    let final_score = (100.0 * adjusted / (adjusted + 45.0)).clamp(0.0, 99.9);
    Some(ReuseCandidate {
        symbol: doc.item.qual_name.clone(),
        name: doc.item.name.clone(),
        kind: item_kind_label(doc.item.kind).into(),
        visibility: vis_label(doc.item.visibility).into(),
        file: doc.file.to_string(),
        start_line: doc.item.start_line,
        end_line: doc.item.end_line,
        language: doc.lang.as_str().into(),
        score: final_score,
        signature: doc.sig.clone(),
        doc_summary: doc.doc.clone(),
        matched_terms: matched,
        inbound_callers: inbound,
        reuse_hint: build_reuse_hint(doc.item, doc.file, doc.lang),
    })
}

fn score_lexical(
    doc: &ItemDoc<'_>,
    q_terms: &BTreeMap<String, f32>,
    idf: &HashMap<String, f32>,
    base_count: usize,
) -> (f32, f32, Vec<String>) {
    let mut sum = 0.0f32;
    let mut matched_base = 0usize;
    let mut matched = BTreeSet::new();
    for (term, q_weight) in q_terms {
        let w = term_match_weight(doc, term);
        if w > 0.0 {
            let term_idf = idf.get(term).copied().unwrap_or(1.5);
            sum += w * q_weight * term_idf * 6.0;
            if *q_weight >= 0.99 {
                matched_base += 1;
            }
            matched.insert(term.clone());
        }
    }
    let cov_mult = 0.35 + 0.65 * (matched_base.min(base_count) as f32 / base_count as f32);
    (sum, cov_mult, matched.into_iter().collect())
}

fn term_match_weight(doc: &ItemDoc<'_>, term: &str) -> f32 {
    let mut w = 0.0f32;
    if doc.name_terms.contains(term) {
        w += 3.5;
    }
    if doc.doc_terms.contains(term) {
        w += 2.0;
    }
    if doc.path_terms.contains(term) {
        w += 1.5;
    }
    if doc.body_terms.contains(term) {
        w += 1.5;
    }
    w
}

fn score_snippet_overlap(doc: &ItemDoc<'_>, snip: &BTreeSet<String>) -> f32 {
    if snip.is_empty() || doc.body_terms.is_empty() {
        return 0.0;
    }
    let inter = snip.intersection(&doc.body_terms).count();
    let union = snip.len() + doc.body_terms.len() - inter;
    if union == 0 {
        0.0
    } else {
        40.0 * (inter as f32 / union as f32)
    }
}

fn sort_candidates(candidates: &mut [ReuseCandidate]) {
    candidates.sort_by(|a, b| {
        b.score
            .total_cmp(&a.score)
            .then_with(|| b.inbound_callers.cmp(&a.inbound_callers))
            .then_with(|| a.file.cmp(&b.file))
            .then_with(|| a.start_line.cmp(&b.start_line))
    });
}
