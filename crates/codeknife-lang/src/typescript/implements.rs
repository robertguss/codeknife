//! TypeScript `implements` clause extraction for interface implementation references.

use codeknife_core::model::RefKind;
use tree_sitter::Node;

use crate::shared_extract::ExtractedAcc;
use crate::types::ExtractedRef;

pub(super) struct ImplementsCtx<'a, 'b> {
    pub src: &'a [u8],
    pub acc: &'b mut ExtractedAcc,
    pub is_test_file: bool,
}

pub(super) fn extract_implements_refs(
    node: Node<'_>,
    owner: &str,
    ctx: &mut ImplementsCtx<'_, '_>,
) {
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        if child.kind() != "class_heritage" {
            continue;
        }
        let mut heritage_cursor = child.walk();
        for clause in child.children(&mut heritage_cursor) {
            if clause.kind() == "implements_clause" {
                push_implements_clause_refs(clause, owner, ctx);
            }
        }
    }
}

fn push_implements_clause_refs(clause: Node<'_>, owner: &str, ctx: &mut ImplementsCtx<'_, '_>) {
    let Ok(raw) = clause.utf8_text(ctx.src) else {
        return;
    };
    let Some(list) = raw.trim().strip_prefix("implements") else {
        return;
    };
    for ty in list.split(',') {
        let clean = ty
            .trim()
            .split('<')
            .next()
            .unwrap_or("")
            .rsplit('.')
            .next()
            .unwrap_or("")
            .trim();
        if !clean.is_empty() {
            ctx.acc.references.push(ExtractedRef {
                from_item_idx: None,
                target_name: clean.to_string(),
                qualifier: Some(owner.to_string()),
                kind: RefKind::ImplTrait,
                line: clause.start_position().row + 1,
                in_test: ctx.is_test_file,
            });
        }
    }
}
