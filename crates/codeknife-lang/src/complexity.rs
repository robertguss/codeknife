//! Cyclomatic complexity, Sonar-style nesting-weighted Cognitive Complexity, and AST depth metrics.

use tree_sitter::Node;

#[derive(Debug, Clone, Copy, Default)]
pub struct ComplexityStats {
    pub cyclomatic: usize,
    pub cognitive: usize,
    pub max_nesting: usize,
    pub ast_node_count: usize,
}

#[derive(Debug, Clone, Copy)]
struct WalkState {
    depth: usize,
    is_else_if_head: bool,
}

/// Computes Cyclomatic Complexity, Cognitive Complexity, max nesting, and AST node count.
#[must_use]
pub fn compute_complexity(node: Node<'_>, src: &[u8]) -> ComplexityStats {
    let mut stats = ComplexityStats {
        cyclomatic: 1,
        ..Default::default()
    };
    walk_node(
        node,
        src,
        WalkState {
            depth: 0,
            is_else_if_head: false,
        },
        &mut stats,
    );
    stats
}

fn walk_node(node: Node<'_>, src: &[u8], st: WalkState, stats: &mut ComplexityStats) {
    stats.ast_node_count += 1;
    let kind = node.kind();

    if kind == "else_clause" {
        walk_else_clause(node, src, st.depth, stats);
        return;
    }

    score_control_flow(kind, st, stats);
    score_boolean_op(node, src, stats);

    let next_depth = advance_depth(node, kind, st, stats);
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        walk_node(
            child,
            src,
            WalkState {
                depth: next_depth,
                is_else_if_head: false,
            },
            stats,
        );
    }
}

fn walk_else_clause(node: Node<'_>, src: &[u8], depth: usize, stats: &mut ComplexityStats) {
    let starts_with_if = node
        .named_child(0)
        .is_some_and(|c| matches!(c.kind(), "if_expression" | "if_statement"));
    if !starts_with_if {
        stats.cognitive += 1;
    }
    let mut cursor = node.walk();
    for (idx, child) in node.children(&mut cursor).enumerate() {
        let child_else_if =
            starts_with_if && matches!(child.kind(), "if_expression" | "if_statement") && idx <= 2;
        walk_node(
            child,
            src,
            WalkState {
                depth,
                is_else_if_head: child_else_if,
            },
            stats,
        );
    }
}

fn score_control_flow(kind: &str, st: WalkState, stats: &mut ComplexityStats) {
    if is_switch_kind(kind) {
        stats.cognitive += 1 + st.depth;
    } else if matches!(kind, "match_arm" | "case_clause" | "switch_case") {
        stats.cyclomatic += 1;
    } else if st.is_else_if_head && matches!(kind, "if_expression" | "if_statement") {
        stats.cyclomatic += 1;
        stats.cognitive += 1;
    } else if is_branch_or_loop(kind) {
        stats.cyclomatic += 1;
        let cog_depth = if kind == "elif_clause" {
            st.depth.saturating_sub(1)
        } else {
            st.depth
        };
        stats.cognitive += 1 + cog_depth;
    }
}

fn score_boolean_op(node: Node<'_>, src: &[u8], stats: &mut ComplexityStats) {
    if !matches!(node.kind(), "binary_expression" | "boolean_operator") {
        return;
    }
    let Some(op) = boolean_op_at(node, src) else {
        return;
    };
    stats.cyclomatic += 1;
    let same_as_parent = node
        .parent()
        .filter(|p| matches!(p.kind(), "binary_expression" | "boolean_operator"))
        .and_then(|p| boolean_op_at(p, src))
        == Some(op);
    if !same_as_parent {
        stats.cognitive += 1;
    }
}

fn advance_depth(node: Node<'_>, kind: &str, st: WalkState, stats: &mut ComplexityStats) -> usize {
    let multiline_closure = matches!(kind, "closure_expression" | "arrow_function" | "lambda")
        && node.end_position().row > node.start_position().row;
    let nest_branch = !st.is_else_if_head && is_nesting_control(kind);
    if is_switch_kind(kind) || multiline_closure || nest_branch {
        let next = st.depth + 1;
        stats.max_nesting = stats.max_nesting.max(next);
        next
    } else {
        st.depth
    }
}

fn is_switch_kind(kind: &str) -> bool {
    matches!(
        kind,
        "match_expression" | "switch_statement" | "select_statement"
    )
}

fn is_branch_or_loop(kind: &str) -> bool {
    matches!(
        kind,
        "if_expression"
            | "if_statement"
            | "elif_clause"
            | "for_expression"
            | "for_statement"
            | "while_expression"
            | "while_statement"
            | "loop_expression"
            | "catch_clause"
            | "except_clause"
            | "conditional_expression"
            | "ternary_expression"
    )
}

fn is_nesting_control(kind: &str) -> bool {
    matches!(
        kind,
        "if_expression"
            | "if_statement"
            | "for_expression"
            | "for_statement"
            | "while_expression"
            | "while_statement"
            | "loop_expression"
            | "catch_clause"
            | "except_clause"
    )
}

fn boolean_op_at(node: Node<'_>, src: &[u8]) -> Option<&'static str> {
    if let Some(op) = node.child_by_field_name("operator")
        && let Ok(t) = op.utf8_text(src)
    {
        return match_bool_op(t);
    }
    let mut c = node.walk();
    for ch in node.children(&mut c) {
        if !ch.is_named()
            && let Ok(t) = ch.utf8_text(src)
            && let Some(found) = match_bool_op(t)
        {
            return Some(found);
        }
    }
    None
}

fn match_bool_op(raw: &str) -> Option<&'static str> {
    match raw.trim() {
        "&&" => Some("&&"),
        "||" => Some("||"),
        "and" => Some("and"),
        "or" => Some("or"),
        _ => None,
    }
}
