//! Interpolated SQL clause recognition with sentence false-positive guards.

pub(crate) fn is_interpolated_sql(kind: &str, txt: &str) -> bool {
    let is_interp = match kind {
        "template_string" => txt.contains("${"),
        "macro_invocation" => {
            txt.starts_with("format!") && (txt.contains("{}") || txt.contains('{'))
        }
        "binary_expression" => txt.contains('+'),
        "string" => txt.starts_with("f\"") || txt.starts_with("f'") || txt.contains("%s"),
        _ => false,
    };
    if !is_interp {
        return false;
    }
    let upper = txt.to_ascii_uppercase();
    let allow_backtick_prefix = kind == "template_string";
    has_select_from_clause(&upper, allow_backtick_prefix)
        || has_update_set_clause(&upper, allow_backtick_prefix)
        || has_sql_clause(&upper, "INSERT INTO ", allow_backtick_prefix)
        || has_sql_clause(&upper, "DELETE FROM ", allow_backtick_prefix)
}

fn has_select_from_clause(upper: &str, allow_backtick_prefix: bool) -> bool {
    sql_keyword_positions(upper, "SELECT ", allow_backtick_prefix)
        .any(|idx| upper[idx + "SELECT ".len()..].contains(" FROM "))
}

fn has_update_set_clause(upper: &str, allow_backtick_prefix: bool) -> bool {
    sql_keyword_positions(upper, "UPDATE ", allow_backtick_prefix).any(|idx| {
        let after_update = &upper[idx + "UPDATE ".len()..];
        let Some(set_idx) = after_update.find(" SET ") else {
            return false;
        };
        valid_update_target(&after_update[..set_idx])
    })
}

fn valid_update_target(target: &str) -> bool {
    let token_count = target.split_whitespace().count();
    !target.contains('\n') && (1..=2).contains(&token_count)
}

fn has_sql_clause(upper: &str, kw: &str, allow_backtick_prefix: bool) -> bool {
    sql_keyword_positions(upper, kw, allow_backtick_prefix)
        .next()
        .is_some()
}

fn sql_keyword_positions<'a>(
    upper: &'a str,
    kw: &'a str,
    allow_backtick_prefix: bool,
) -> impl Iterator<Item = usize> + use<'a> {
    let bytes = upper.as_bytes();
    let mut start = 0usize;
    std::iter::from_fn(move || {
        while let Some(rel) = upper[start..].find(kw) {
            let idx = start + rel;
            start = idx + kw.len();
            if sql_keyword_start_valid(bytes, idx, allow_backtick_prefix) {
                return Some(idx);
            }
        }
        None
    })
}

fn sql_keyword_start_valid(bytes: &[u8], idx: usize, allow_backtick_prefix: bool) -> bool {
    if idx > 0 && (bytes[idx - 1].is_ascii_alphanumeric() || bytes[idx - 1] == b'_') {
        return false;
    }
    allow_backtick_prefix || idx == 0 || bytes[idx - 1] != b'`'
}

/// Returns true when a template literal is the direct argument of a recognized parameterized SQL tag.
pub(crate) fn is_safe_parameterized_sql_tag(node: tree_sitter::Node<'_>, bytes: &[u8]) -> bool {
    if node.kind() != "template_string" {
        return false;
    }
    let Some(parent) = node.parent() else {
        return false;
    };
    if parent.kind() != "call_expression"
        || parent
            .child_by_field_name("arguments")
            .is_none_or(|args| args.id() != node.id())
    {
        return false;
    }
    let Some(function) = parent.child_by_field_name("function") else {
        return false;
    };
    function.utf8_text(bytes).is_ok_and(is_safe_sql_tag_text)
}

fn is_safe_sql_tag_text(raw: &str) -> bool {
    let tag = raw
        .split('<')
        .next()
        .unwrap_or(raw)
        .trim()
        .to_ascii_lowercase();
    if tag == "raw" || tag == "unsafe" || tag.ends_with(".raw") || tag.ends_with(".unsafe") {
        return false;
    }
    let final_segment = tag.rsplit('.').next().unwrap_or(&tag);
    matches!(
        final_segment,
        "sql"
            | "query"
            | "queryraw"
            | "executeraw"
            | "$queryraw"
            | "$executeraw"
            | "gql"
            | "psql"
            | "mysql"
            | "sqlite"
    )
}
