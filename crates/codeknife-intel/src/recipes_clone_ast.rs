//! Tree-sitter leaf extraction, LCS alignment, and AST-diff classification for clone recipes.

use std::collections::{BTreeSet, HashMap, HashSet};

use codeknife_core::model::CodeModel;
use codeknife_lang::parse_source;

use crate::recipe_types::CloneDiffParam;

const MAX_LEAVES: usize = 350;

pub(crate) type SpanSlice<'a> = (&'a str, (usize, usize));
pub(crate) type DiffHints<'a> = (&'a HashSet<String>, (Option<&'a str>, Option<&'a str>));

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LeafRole {
    Literal,
    Callee,
    Identifier,
    Operator,
    Keyword,
}

impl LeafRole {
    fn as_str(self) -> &'static str {
        match self {
            Self::Literal => "literal",
            Self::Callee => "callee",
            Self::Identifier => "identifier",
            Self::Operator => "operator",
            Self::Keyword => "keyword",
        }
    }
}

#[derive(Debug, Clone)]
struct AstLeaf {
    kind: &'static str,
    role: LeafRole,
    text: String,
}

impl AstLeaf {
    fn matches_structure(&self, other: &Self) -> bool {
        self.role == other.role && self.kind == other.kind
    }

    fn suggest_param_name(&self, idx: usize) -> String {
        match self.role {
            LeafRole::Literal if self.text.starts_with(['"', '\'', '`']) => format!("label_{idx}"),
            LeafRole::Literal => format!("value_{idx}"),
            LeafRole::Callee => format!("op_fn_{idx}"),
            LeafRole::Operator => format!("op_{idx}"),
            LeafRole::Identifier => format!("arg_{idx}"),
            LeafRole::Keyword => format!("kw_{idx}"),
        }
    }
}

/// Aligns two source spans by AST leaf structure and returns `(shared_pct, diverging_params, renamed_locals)`.
pub(crate) fn diff_ast_copies(
    model: &CodeModel,
    first: SpanSlice<'_>,
    second: SpanSlice<'_>,
    hints: DiffHints<'_>,
) -> Option<(u8, Vec<CloneDiffParam>, Vec<String>)> {
    let leaves_a = extract_leaves(model, first.0, first.1);
    let leaves_b = extract_leaves(model, second.0, second.1);
    if leaves_a.is_empty() || leaves_b.is_empty() {
        return None;
    }
    let aligned = lcs_align(&leaves_a, &leaves_b);
    let shared_pct = ((aligned.len() * 200) / (leaves_a.len() + leaves_b.len()).max(1)).min(100);
    let (params, renamed) = classify_diffs(&leaves_a, &leaves_b, &aligned, hints);
    Some((shared_pct as u8, params, renamed))
}

fn extract_leaves(model: &CodeModel, file: &str, range: (usize, usize)) -> Vec<AstLeaf> {
    let Some(&fid) = model.files_by_path.get(file) else {
        return Vec::new();
    };
    let sf = model.file(fid);
    let Some(tree) = parse_source(sf.language, &sf.path, &sf.source) else {
        return Vec::new();
    };
    let mut leaves = Vec::new();
    collect_leaves(tree.root_node(), sf.source.as_bytes(), range, &mut leaves);
    leaves
}

fn collect_leaves(
    node: tree_sitter::Node<'_>,
    bytes: &[u8],
    range: (usize, usize),
    out: &mut Vec<AstLeaf>,
) {
    if out.len() >= MAX_LEAVES {
        return;
    }
    let start = node.start_position().row + 1;
    let end = node.end_position().row + 1;
    if end < range.0 || start > range.1 || node.kind().contains("comment") {
        return;
    }
    if node.child_count() == 0 {
        if let Some(leaf) = classify_leaf(node, bytes) {
            out.push(leaf);
        }
        return;
    }
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        collect_leaves(child, bytes, range, out);
        if out.len() >= MAX_LEAVES {
            break;
        }
    }
}

fn classify_leaf(node: tree_sitter::Node<'_>, bytes: &[u8]) -> Option<AstLeaf> {
    let text = node.utf8_text(bytes).ok()?.trim();
    if text.is_empty() || is_ignored_punct(text) {
        return None;
    }
    let kind = node.kind();
    let role = if is_literal_kind(kind, text) {
        LeafRole::Literal
    } else if kind.contains("identifier") {
        if is_callee_node(node) {
            LeafRole::Callee
        } else {
            LeafRole::Identifier
        }
    } else if is_operator_text(text) {
        LeafRole::Operator
    } else {
        LeafRole::Keyword
    };
    Some(AstLeaf {
        kind,
        role,
        text: text.to_string(),
    })
}

fn is_ignored_punct(text: &str) -> bool {
    const PUNCT: &[&str] = &[
        "{", "}", "(", ")", "[", "]", ";", ",", ":", ".", "::", "=>", "->",
    ];
    PUNCT.contains(&text)
}

fn is_literal_kind(kind: &str, text: &str) -> bool {
    ["literal", "number", "string", "integer", "float"]
        .iter()
        .any(|k| kind.contains(k))
        || matches!(text, "true" | "false" | "True" | "False")
}

fn is_callee_node(node: tree_sitter::Node<'_>) -> bool {
    let Some(parent) = node.parent() else {
        return false;
    };
    let pk = parent.kind();
    if matches!(pk, "call_expression" | "call") {
        return parent.child(0).is_some_and(|c| c.id() == node.id());
    }
    let is_member = matches!(
        pk,
        "member_expression" | "field_expression" | "attribute" | "selector_expression"
    );
    is_member
        && parent
            .parent()
            .is_some_and(|gp| matches!(gp.kind(), "call_expression" | "call"))
        && parent
            .child(parent.child_count().saturating_sub(1))
            .is_some_and(|c| c.id() == node.id())
}

fn is_operator_text(text: &str) -> bool {
    const OPS: &[&str] = &[
        "+", "-", "*", "/", "%", "==", "!=", "===", "!==", "<", "<=", ">", ">=", "&&", "||", "+=",
        "-=", "*=", "/=",
    ];
    OPS.contains(&text)
}

fn lcs_align(a: &[AstLeaf], b: &[AstLeaf]) -> Vec<(usize, usize)> {
    let dp = build_lcs_dp(a, b);
    backtrack_lcs(a, b, &dp)
}

fn build_lcs_dp(a: &[AstLeaf], b: &[AstLeaf]) -> Vec<Vec<u16>> {
    let (n, m) = (a.len(), b.len());
    let mut dp = vec![vec![0u16; m + 1]; n + 1];
    for i in (0..n).rev() {
        for j in (0..m).rev() {
            dp[i][j] = if a[i].matches_structure(&b[j]) {
                dp[i + 1][j + 1] + 1
            } else {
                dp[i + 1][j].max(dp[i][j + 1])
            };
        }
    }
    dp
}

fn backtrack_lcs(a: &[AstLeaf], b: &[AstLeaf], dp: &[Vec<u16>]) -> Vec<(usize, usize)> {
    let mut pairs = Vec::new();
    let (mut i, mut j) = (0, 0);
    while i < a.len() && j < b.len() {
        if a[i].matches_structure(&b[j]) {
            pairs.push((i, j));
            i += 1;
            j += 1;
        } else if dp[i + 1][j] >= dp[i][j + 1] {
            i += 1;
        } else {
            j += 1;
        }
    }
    pairs
}

#[derive(Default)]
struct DiffAcc {
    params: Vec<CloneDiffParam>,
    seen_params: BTreeSet<(String, String, String)>,
    renamed: Vec<String>,
    seen_renames: BTreeSet<(String, String)>,
}

impl DiffAcc {
    fn record_rename(&mut self, left: &str, right: &str) {
        if self.renamed.len() < 8
            && self
                .seen_renames
                .insert((left.to_string(), right.to_string()))
        {
            self.renamed.push(format!("{left} <-> {right}"));
        }
    }

    fn record_param(&mut self, left: &AstLeaf, right: &AstLeaf) {
        let key = (
            left.role.as_str().into(),
            left.text.clone(),
            right.text.clone(),
        );
        if self.params.len() < 8 && self.seen_params.insert(key) {
            self.params.push(CloneDiffParam {
                suggested_name: left.suggest_param_name(self.params.len() + 1),
                kind: left.role.as_str().into(),
                values: vec![left.text.clone(), right.text.clone()],
            });
        }
    }
}

fn classify_diffs(
    a: &[AstLeaf],
    b: &[AstLeaf],
    aligned: &[(usize, usize)],
    (param_names, decl_pair): DiffHints<'_>,
) -> (Vec<CloneDiffParam>, Vec<String>) {
    let table = IdentTable::build(a, b, aligned);
    let mut acc = DiffAcc::default();
    for &(ia, ib) in aligned {
        let (la, lb) = (&a[ia], &b[ib]);
        if la.text == lb.text
            || la.role == LeafRole::Keyword
            || decl_pair == (Some(la.text.as_str()), Some(lb.text.as_str()))
        {
            continue;
        }
        if la.role == LeafRole::Identifier
            && table.is_bijective_rename((&la.text, &lb.text), param_names)
        {
            acc.record_rename(&la.text, &lb.text);
        } else {
            acc.record_param(la, lb);
        }
    }
    (acc.params, acc.renamed)
}

struct IdentTable<'a> {
    fwd: HashMap<&'a str, BTreeSet<&'a str>>,
    rev: HashMap<&'a str, BTreeSet<&'a str>>,
    counts: HashMap<(&'a str, &'a str), usize>,
}

impl<'a> IdentTable<'a> {
    fn build(a: &'a [AstLeaf], b: &'a [AstLeaf], aligned: &[(usize, usize)]) -> Self {
        let mut fwd: HashMap<&str, BTreeSet<&str>> = HashMap::new();
        let mut rev: HashMap<&str, BTreeSet<&str>> = HashMap::new();
        let mut counts: HashMap<(&str, &str), usize> = HashMap::new();
        for &(ia, ib) in aligned {
            if a[ia].role == LeafRole::Identifier && b[ib].role == LeafRole::Identifier {
                let (l, r) = (a[ia].text.as_str(), b[ib].text.as_str());
                fwd.entry(l).or_default().insert(r);
                rev.entry(r).or_default().insert(l);
                *counts.entry((l, r)).or_insert(0) += 1;
            }
        }
        Self { fwd, rev, counts }
    }

    fn is_bijective_rename(&self, (left, right): (&str, &str), params: &HashSet<String>) -> bool {
        let one_to_one = self.fwd.get(left).is_some_and(|s| s.len() == 1)
            && self.rev.get(right).is_some_and(|s| s.len() == 1);
        if !one_to_one {
            return false;
        }
        let cnt = self.counts.get(&(left, right)).copied().unwrap_or(0);
        cnt >= 2 || params.contains(left) || params.contains(right)
    }
}
