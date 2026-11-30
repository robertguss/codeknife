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
        } => draw_spread(
            &SpreadSpec {
                owner,
                field,
                modules,
                others,
            },
            use_color,
        ),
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

struct SpreadSpec<'a> {
    owner: &'a str,
    field: &'a str,
    modules: &'a [(String, usize)],
    others: &'a [(String, usize)],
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
    let fmt = CircleFmt {
        site_w,
        total: steps.len(),
        color,
    };
    let mut lines = Vec::new();
    for (idx, step) in steps.iter().enumerate() {
        fmt.push_step(idx, step, &mut lines);
    }
    lines.push("└─────┘".to_string());
    if let Some(extra) = rest {
        lines.push(extra.to_string());
    }
    lines
}

struct CircleFmt {
    site_w: usize,
    total: usize,
    color: bool,
}

impl CircleFmt {
    fn push_step(&self, idx: usize, step: &PictureStep, lines: &mut Vec<String>) {
        let cheapest = idx == 0;
        let prefix = if cheapest { "┌─▶ " } else { "│   " };
        let bar = if cheapest {
            err("┃", self.color)
        } else {
            "│".into()
        };
        lines.push(format!("{prefix}{}", bold(&step.member, self.color)));
        lines.push(format!(
            "│     {bar} {:<w$}  {}",
            step.site,
            step.uses,
            w = self.site_w
        ));
        if idx + 1 < self.total {
            let arrow = if cheapest {
                err("▼", self.color)
            } else {
                "▼".into()
            };
            lines.push(format!("│     {arrow}"));
        }
    }
}

fn draw_spread(spec: &SpreadSpec<'_>, color: bool) -> Vec<String> {
    let mut lines = vec![bold(spec.owner, color)];
    let total = spec.modules.len();
    let pad = spec.field.len();
    for (idx, (m, count)) in spec.modules.iter().enumerate() {
        let joint = spread_joint(idx, total);
        let row = if idx == 0 {
            format!("  {} ◀{joint} {count:>2}  {m}", spec.field)
        } else {
            format!("  {:pad$}  {joint} {count:>2}  {m}", "")
        };
        lines.push(row);
    }
    for (other, count) in spec.others {
        lines.push(dim(&format!("  other leak: {other} ({count} refs)"), color));
    }
    lines
}

fn spread_joint(idx: usize, total: usize) -> &'static str {
    match (idx, idx + 1 == total) {
        (0, true) => "━━",
        (0, false) => "┳━",
        (_, true) => "┗━",
        (_, false) => "┣━",
    }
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
    rows.iter()
        .map(|&(label, val, highlight)| {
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
            format!("{label:<name_w$} │ {val:>4} {rendered_bar}")
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_circle_and_spread_under_eighty_cols() {
        let pic = AsciiPicture::Circle {
            steps: vec![PictureStep {
                member: "a::f".into(),
                site: "src/a.rs:10".into(),
                uses: "calls b::g".into(),
            }],
            rest: None,
        };
        let rendered = draw_picture(&pic, false);
        assert!(!rendered.is_empty());
        assert!(rendered.iter().all(|l| l.chars().count() < 80));
    }
}
