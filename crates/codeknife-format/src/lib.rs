//! Shared output formatters for CodeKnife (Human TTY+ASCII, Agent, JSON, SARIF 2.1.0).

pub mod agent;
pub mod human;
pub mod json;
pub mod markdown;
pub mod picture;
pub mod sarif;

use std::io::IsTerminal;

use codeknife_core::finding::RunReport;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OutputFormat {
    #[default]
    Auto,
    Human,
    Agent,
    Json,
    Sarif,
    Markdown,
}

impl OutputFormat {
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.to_ascii_lowercase().as_str() {
            "auto" => Some(Self::Auto),
            "human" | "tty" => Some(Self::Human),
            "agent" => Some(Self::Agent),
            "json" => Some(Self::Json),
            "sarif" => Some(Self::Sarif),
            "markdown" | "md" => Some(Self::Markdown),
            _ => None,
        }
    }

    #[must_use]
    pub fn resolve(self) -> ResolvedFormat {
        match self {
            Self::Auto => {
                if std::io::stdout().is_terminal() {
                    ResolvedFormat::Human { color: true }
                } else {
                    ResolvedFormat::Agent
                }
            }
            Self::Human => ResolvedFormat::Human {
                color: std::io::stdout().is_terminal(),
            },
            Self::Agent => ResolvedFormat::Agent,
            Self::Json => ResolvedFormat::Json,
            Self::Sarif => ResolvedFormat::Sarif,
            Self::Markdown => ResolvedFormat::Markdown,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResolvedFormat {
    Human { color: bool },
    Agent,
    Json,
    Sarif,
    Markdown,
}

#[must_use]
pub fn render(report: &RunReport, fmt: ResolvedFormat, max_agent_items: Option<usize>) -> String {
    match fmt {
        ResolvedFormat::Human { color } => human::render_human(report, color),
        ResolvedFormat::Agent => agent::render_agent(report, max_agent_items),
        ResolvedFormat::Json => json::render_json(report),
        ResolvedFormat::Sarif => sarif::render_sarif(report),
        ResolvedFormat::Markdown => markdown::render_markdown(report),
    }
}
