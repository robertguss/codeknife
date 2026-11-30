//! Universal diagnostics, ASCII diagrams, and work-order payloads.

use serde::{Deserialize, Serialize};

/// Every blade in the CodeKnife suite plus core guardrails.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Blade {
    Comments,
    Arch,
    Clones,
    Dead,
    Slop,
    Sec,
    Tests,
    Mutate,
    Churn,
    Blast,
    Deps,
    Docs,
    Map,
    Guard,
}

impl Blade {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Blade::Comments => "comments",
            Blade::Arch => "arch",
            Blade::Clones => "clones",
            Blade::Dead => "dead",
            Blade::Slop => "slop",
            Blade::Sec => "sec",
            Blade::Tests => "tests",
            Blade::Mutate => "mutate",
            Blade::Churn => "churn",
            Blade::Blast => "blast",
            Blade::Deps => "deps",
            Blade::Docs => "docs",
            Blade::Map => "map",
            Blade::Guard => "guard",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Warning,
    Error,
}

impl Severity {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Warning => "warning",
            Severity::Error => "error",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Span {
    pub file: String,
    pub start_line: usize,
    pub end_line: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub start_byte: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub end_byte: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub symbol: Option<String>,
}

impl Span {
    #[must_use]
    pub fn lines(file: impl Into<String>, start_line: usize, end_line: usize) -> Self {
        Self {
            file: file.into(),
            start_line,
            end_line,
            start_byte: None,
            end_byte: None,
            symbol: None,
        }
    }

    #[must_use]
    pub fn with_symbol(mut self, symbol: impl Into<String>) -> Self {
        self.symbol = Some(symbol.into());
        self
    }

    #[must_use]
    pub fn with_bytes(mut self, start_byte: usize, end_byte: usize) -> Self {
        self.start_byte = Some(start_byte);
        self.end_byte = Some(end_byte);
        self
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelatedSpan {
    pub file: String,
    pub line: usize,
    pub label: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TextEdit {
    pub file: String,
    pub start_byte: usize,
    pub end_byte: usize,
    pub replacement: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PictureStep {
    pub member: String,
    pub site: String,
    pub uses: String,
}

/// 80-col box-drawing diagram rendered by `codeknife-format`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AsciiPicture {
    Circle {
        steps: Vec<PictureStep>,
        rest: Option<String>,
    },
    Spread {
        owner: String,
        field: String,
        modules: Vec<(String, usize)>,
        others: Vec<(String, usize)>,
    },
    Lists {
        shown: usize,
        hidden: usize,
        lists: Vec<(String, usize)>,
    },
    Bar {
        label: String,
        length: usize,
        most: usize,
    },
}

/// Universal diagnostic emitted by every blade.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Finding {
    pub id: String,
    pub rule: String,
    pub blade: Blade,
    pub severity: Severity,
    pub location: Span,
    pub message: String,
    pub fix_hint: String,
    pub impact_score: f32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metric_value: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub picture: Option<AsciiPicture>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence: Vec<RelatedSpan>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub autofix: Option<TextEdit>,
}

impl Finding {
    #[must_use]
    pub fn new(rule: impl Into<String>, blade: Blade, severity: Severity, location: Span) -> Self {
        let rule_s = rule.into();
        let sym = location.symbol.as_deref().unwrap_or("-");
        let key_src = format!(
            "{}\t{}\t{}\t{}",
            rule_s, location.file, sym, location.start_line
        );
        let id = crate::hash::xxh3_hex(key_src.as_bytes());
        Self {
            id,
            rule: rule_s,
            blade,
            severity,
            location,
            message: String::new(),
            fix_hint: String::new(),
            impact_score: match severity {
                Severity::Error => 70.0,
                Severity::Warning => 40.0,
                Severity::Info => 15.0,
            },
            metric_value: None,
            picture: None,
            evidence: Vec::new(),
            autofix: None,
        }
    }

    #[must_use]
    pub fn with_advice(mut self, message: impl Into<String>, fix_hint: impl Into<String>) -> Self {
        self.message = message.into();
        self.fix_hint = fix_hint.into();
        self
    }

    #[must_use]
    pub fn with_impact(mut self, impact: f32) -> Self {
        self.impact_score = impact.clamp(0.0, 100.0);
        self
    }

    #[must_use]
    pub fn with_metric(mut self, value: f64) -> Self {
        self.metric_value = Some(value);
        self
    }

    #[must_use]
    pub fn with_picture(mut self, pic: AsciiPicture) -> Self {
        self.picture = Some(pic);
        self
    }

    #[must_use]
    pub fn with_evidence(mut self, evidence: Vec<RelatedSpan>) -> Self {
        self.evidence = evidence;
        self
    }

    #[must_use]
    pub fn with_autofix(mut self, edit: TextEdit) -> Self {
        self.autofix = Some(edit);
        self
    }
}

/// Diff-level reviewability summary appended during `codeknife check --changed`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct PrRiskBrief {
    pub changed_files: usize,
    pub directories_touched: usize,
    pub diff_crap_max: Option<f64>,
    pub new_suppressions: usize,
    pub new_dependencies: usize,
    pub review_risk: String,
    pub hotspots: Vec<String>,
}

/// Top-level structured report emitted by CLI commands.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct RunReport {
    pub command: String,
    pub root: String,
    pub files_scanned: usize,
    pub elapsed_ms: u64,
    pub errors: usize,
    pub warnings: usize,
    pub infos: usize,
    pub passed: bool,
    pub findings: Vec<Finding>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub loosenings: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pr_brief: Option<PrRiskBrief>,
}

impl RunReport {
    pub fn tally(&mut self) {
        self.errors = self
            .findings
            .iter()
            .filter(|f| f.severity == Severity::Error)
            .count();
        self.warnings = self
            .findings
            .iter()
            .filter(|f| f.severity == Severity::Warning)
            .count();
        self.infos = self
            .findings
            .iter()
            .filter(|f| f.severity == Severity::Info)
            .count();
    }
}
