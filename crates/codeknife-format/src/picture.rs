//! 80-column box-drawing ASCII diagrams for structural diagnostics.

use codeknife_core::finding::{AsciiPicture, PictureStep};
use owo_colors::OwoColorize;

const BAR_WIDTH: usize = 36;

/// Renders an `AsciiPicture` into indented lines ready to print under a diagnostic.
#[must_use]
pub fn draw_picture(pic: &AsciiPicture, use_color: bool) -> Vec<String> {
    let lines = match pic {
        AsciiPicture::Circle { steps, rest } => draw_circle(steps, rest.as_deref(), use_color),
        AsciiPicture::Spread {
            owner,
            field,
            modules,
            others,
        } => draw_spread(owner, field, modules, others, use_color),
        AsciiPicture::Lists {
            shown,
            hidden,
            lists,
        } => draw_lists(*shown, *hidden, lists, use_color),
        AsciiPicture::Bar {
            label,
            length,
            most,
        } => draw_bars(&[(label.as_str(), *length, true)], *most, use_color),
    };
    lines.into_iter().map(|l| format!("    {l}")).collect()
}

fn bold(s: &str, color: bool) -> String {
    if color {
        s.bold().to_string()
    } else {
        s.to_string()
    }
}

fn err(s: &str, color: bool) -> String {
    if color {
        s.red().bold().to_string()
    } else {
        s.to_string()
    }
}

fn dim(s: &str, color: bool) -> String {
    if color {
        s.dimmed().to_string()
    } else {
        s.to_string()
    }
}

fn draw_circle(steps: &[PictureStep], rest: Option<&str>, color: bool) -> Vec<String> {
    let site_w = steps.iter().map(|s| s.site.len()).max().unwrap_or(0);
    let mut lines = Vec::new();
    for (idx, step) in steps.iter().enumerate() {
        let cheapest = idx == 0;
        let prefix = if cheapest { "┌─▶ " } else { "│   " };
        let bar = if cheapest {
            err("┃", color)
        } else {
            "│".into()
        };
        lines.push(format!("{prefix}{}", bold(&step.member, color)));
        lines.push(format!("│     {bar} {:<site_w$}  {}", step.site, step.uses));
        if idx + 1 < steps.len() {
            lines.push(format!(
                "│     {}",
                if cheapest {
                    err("▼", color)
                } else {
                    "▼".into()
                }
            ));
        }
    }
    lines.push("└─────┘".to_string());
    if let Some(extra) = rest {
        lines.push(extra.to_string());
    }
    lines
}

fn draw_spread(
    owner: &str,
    field: &str,
    modules: &[(String, usize)],
    others: &[(String, usize)],
    color: bool,
) -> Vec<String> {
    let mut lines = vec![bold(owner, color)];
    let total = modules.len();
    for (idx, (m, count)) in modules.iter().enumerate() {
        let joint = if idx == 0 && total == 1 {
            "━━"
        } else if idx == 0 {
            "┳━"
        } else if idx + 1 == total {
            "┗━"
        } else {
            "┣━"
        };
        let label = if idx == 0 { field } else { "" };
        let pad = field.len();
        if idx == 0 {
            lines.push(format!("  {label} ◀{joint} {count:>2}  {m}"));
        } else {
            lines.push(format!("  {:pad$}  {joint} {count:>2}  {m}", ""));
        }
    }
    for (other, count) in others {
        lines.push(dim(&format!("  other leak: {other} ({count} refs)"), color));
    }
    lines
}

fn draw_lists(shown: usize, hidden: usize, lists: &[(String, usize)], color: bool) -> Vec<String> {
    let mut rows = vec![("shows", shown, true), ("hides", hidden, false)];
    for (name, len) in lists {
        rows.push((name.as_str(), *len, true));
    }
    draw_bars(&rows, 7, color)
}

fn draw_bars(rows: &[(&str, usize, bool)], limit: usize, color: bool) -> Vec<String> {
    let name_w = rows.iter().map(|(n, _, _)| n.len()).max().unwrap_or(0);
    let max_val = rows
        .iter()
        .map(|(_, v, _)| *v)
        .max()
        .unwrap_or(limit)
        .max(limit)
        .max(1);
    let mut out = Vec::new();
    for &(label, val, highlight) in rows {
        let filled = ((val as f64 / max_val as f64) * BAR_WIDTH as f64)
            .round()
            .clamp(0.0, BAR_WIDTH as f64) as usize;
        let bar_ch = if highlight && val > limit {
            "█"
        } else {
            "▓"
        };
        let bar_str = bar_ch.repeat(filled.max(usize::from(val > 0)));
        let rendered_bar = if highlight && val > limit {
            err(&bar_str, color)
        } else {
            dim(&bar_str, color)
        };
        out.push(format!("{label:<name_w$} │ {val:>4} {rendered_bar}"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn draws_circle_and_spread_cleanly() {
        let c = AsciiPicture::Circle {
            steps: vec![
                PictureStep {
                    member: "mod_a".into(),
                    site: "src/a.rs:3".into(),
                    uses: "uses mod_b::B".into(),
                },
                PictureStep {
                    member: "mod_b".into(),
                    site: "src/b.rs:7".into(),
                    uses: "uses mod_a::A".into(),
                },
            ],
            rest: None,
        };
        let lines = draw_picture(&c, false);
        assert!(lines.iter().any(|l| l.contains("┌─▶ mod_a")));
        assert!(lines.iter().any(|l| l.contains("└─────┘")));
    }
}
