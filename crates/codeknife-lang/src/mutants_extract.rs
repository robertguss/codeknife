//! AST-level surgical mutation site extraction for `codeknife mutate`.

use codeknife_core::model::{Item, ItemKind, Language, SourceFile};
use tree_sitter::{Node, Tree};

use crate::types::{MutationOp, MutationSite};

/// Collects AST-level high-signal mutation sites within non-test functions/methods of `file`.
#[must_use]
pub fn collect_ast_mutations(file: &SourceFile, tree: &Tree, items: &[Item]) -> Vec<MutationSite> {
    let fn_spans: Vec<(usize, usize, &str)> = items
        .iter()
        .filter(|i| {
            i.file == file.id
                && !i.is_test
                && matches!(i.kind, ItemKind::Function | ItemKind::Method)
        })
        .map(|i| (i.start_line, i.end_line, i.qual_name.as_str()))
        .collect();

    let mut collector = MutCollector {
        file,
        bytes: file.source.as_bytes(),
        sites: Vec::new(),
    };
    let mut stack = vec![tree.root_node()];
    while let Some(node) = stack.pop() {
        let line = node.start_position().row + 1;
        if let Some(fn_sym) = fn_spans
            .iter()
            .find(|(s, e, _)| line >= *s && line <= *e)
            .map(|(_, _, q)| *q)
        {
            collector.visit_node(node, fn_sym, line);
        }
        let mut cursor = node.walk();
        for child in node.children(&mut cursor) {
            stack.push(child);
        }
    }
    collector.sites
}

struct MutCollector<'a> {
    file: &'a SourceFile,
    bytes: &'a [u8],
    sites: Vec<MutationSite>,
}

impl MutCollector<'_> {
    fn visit_node(&mut self, node: Node<'_>, fn_sym: &str, line: usize) {
        let kind = node.kind();
        if matches!(
            kind,
            "binary_expression" | "boolean_operator" | "comparison_operator"
        ) {
            self.try_binary(node, fn_sym, line);
        } else if matches!(kind, "boolean_literal" | "true" | "false") {
            self.try_bool(node, fn_sym, line);
        } else if matches!(kind, "return_expression" | "return_statement") {
            self.try_return(node, fn_sym, line);
        } else if matches!(kind, "if_expression" | "if_statement") {
            self.try_guard(node, fn_sym, line);
        }
    }

    fn push_site(&mut self, fn_sym: &str, line: usize, site: SiteEdit) {
        self.sites.push(MutationSite {
            file: self.file.path.clone(),
            fn_symbol: fn_sym.to_string(),
            line,
            start_byte: site.start_byte,
            end_byte: site.end_byte,
            expr_span: site.expr_span,
            original: site.original,
            replacement: site.replacement,
            op: site.op,
            description: site.description,
        });
    }

    fn try_binary(&mut self, node: Node<'_>, fn_sym: &str, line: usize) {
        let Some(op_node) = find_operator_child(node) else {
            return;
        };
        let Ok(op_txt) = op_node.utf8_text(self.bytes) else {
            return;
        };
        let Ok(expr_txt) = node.utf8_text(self.bytes) else {
            return;
        };
        if op_txt == "+" && expr_txt.contains(['"', '\'', '`']) {
            return;
        }
        let Some((op, repl)) = map_operator_mutation(op_txt) else {
            return;
        };
        self.push_site(
            fn_sym,
            line,
            SiteEdit {
                start_byte: op_node.start_byte(),
                end_byte: op_node.end_byte(),
                expr_span: Some((node.start_byte(), node.end_byte())),
                original: op_txt.to_string(),
                replacement: repl.to_string(),
                op,
                description: format!("flip operator `{op_txt}` -> `{repl}`"),
            },
        );
    }

    fn try_bool(&mut self, node: Node<'_>, fn_sym: &str, line: usize) {
        let Ok(lit) = node.utf8_text(self.bytes) else {
            return;
        };
        let Some(repl) = flip_bool_literal(lit) else {
            return;
        };
        self.push_site(
            fn_sym,
            line,
            SiteEdit {
                start_byte: node.start_byte(),
                end_byte: node.end_byte(),
                expr_span: Some((node.start_byte(), node.end_byte())),
                original: lit.to_string(),
                replacement: repl.to_string(),
                op: MutationOp::BoolFlip,
                description: format!("flip bool `{lit}` -> `{repl}`"),
            },
        );
    }

    fn try_return(&mut self, node: Node<'_>, fn_sym: &str, line: usize) {
        let Ok(raw) = node.utf8_text(self.bytes) else {
            return;
        };
        let Some(repl) = return_default_replacement(raw, self.file.language) else {
            return;
        };
        if repl != raw {
            self.push_site(
                fn_sym,
                line,
                SiteEdit {
                    start_byte: node.start_byte(),
                    end_byte: node.end_byte(),
                    expr_span: None,
                    original: raw.to_string(),
                    replacement: repl,
                    op: MutationOp::ReturnDefault,
                    description: "replace return value with default/empty value".into(),
                },
            );
        }
    }

    fn try_guard(&mut self, node: Node<'_>, fn_sym: &str, line: usize) {
        let Ok(raw) = node.utf8_text(self.bytes) else {
            return;
        };
        if raw.lines().count() > 4
            || (!raw.contains("return ") && !raw.contains("return;"))
            || raw.contains("else")
        {
            return;
        }
        let replacement = if self.file.language == Language::Python {
            "pass".to_string()
        } else {
            "/* mutant: guard removed */ {}".to_string()
        };
        self.push_site(
            fn_sym,
            line,
            SiteEdit {
                start_byte: node.start_byte(),
                end_byte: node.end_byte(),
                expr_span: None,
                original: raw.to_string(),
                replacement,
                op: MutationOp::DeleteGuard,
                description: "delete early-return guard clause".into(),
            },
        );
    }
}

struct SiteEdit {
    start_byte: usize,
    end_byte: usize,
    expr_span: Option<(usize, usize)>,
    original: String,
    replacement: String,
    op: MutationOp,
    description: String,
}

fn flip_bool_literal(lit: &str) -> Option<&'static str> {
    match lit {
        "true" => Some("false"),
        "false" => Some("true"),
        "True" => Some("False"),
        "False" => Some("True"),
        _ => None,
    }
}

fn map_operator_mutation(op: &str) -> Option<(MutationOp, &'static str)> {
    const TABLE: &[(&str, MutationOp, &str)] = &[
        ("<", MutationOp::BoundaryFlip, "<="),
        ("<=", MutationOp::BoundaryFlip, "<"),
        (">", MutationOp::BoundaryFlip, ">="),
        (">=", MutationOp::BoundaryFlip, ">"),
        ("==", MutationOp::BoolFlip, "!="),
        ("!=", MutationOp::BoolFlip, "=="),
        ("===", MutationOp::BoolFlip, "!=="),
        ("!==", MutationOp::BoolFlip, "==="),
        ("&&", MutationOp::BoolFlip, "||"),
        ("||", MutationOp::BoolFlip, "&&"),
        ("and", MutationOp::BoolFlip, "or"),
        ("or", MutationOp::BoolFlip, "and"),
        ("+", MutationOp::ArithmeticFlip, "-"),
        ("-", MutationOp::ArithmeticFlip, "+"),
        ("*", MutationOp::ArithmeticFlip, "/"),
        ("/", MutationOp::ArithmeticFlip, "*"),
    ];
    TABLE
        .iter()
        .find(|&&(k, _, _)| k == op)
        .map(|&(_, mut_op, repl)| (mut_op, repl))
}

fn find_operator_child(node: Node<'_>) -> Option<Node<'_>> {
    let mut cursor = node.walk();
    node.children(&mut cursor).find(|&child| !child.is_named())
}

fn return_default_replacement(raw: &str, lang: Language) -> Option<String> {
    let t = raw.trim();
    if is_trivial_return_stmt(t) {
        return None;
    }
    let has_bool = ["true", "false", "True", "False"]
        .iter()
        .any(|b| t.contains(b));
    let out = match (lang, t.starts_with("return "), has_bool) {
        (Language::Rust, true, true) => "return false;",
        (Language::Rust, true, false) => "return Default::default();",
        (Language::Rust, false, true) => "false",
        (Language::Rust, false, false) => "Default::default()",
        (Language::TypeScript, _, true) | (Language::JavaScript, _, true) => "return false;",
        (Language::TypeScript, _, false) => "return null as any;",
        (Language::JavaScript, _, false) => "return null;",
        (Language::Python, _, true) => "return False",
        (Language::Python, _, false) => "return None",
        (Language::Go, _, _) => return None,
    };
    Some(out.to_string())
}

fn is_trivial_return_stmt(t: &str) -> bool {
    matches!(
        t,
        "return"
            | "return;"
            | "return ()"
            | "return () ;"
            | "return None"
            | "return None;"
            | "return false"
            | "return false;"
            | "return False"
    ) || t.contains("Default::default()")
}
