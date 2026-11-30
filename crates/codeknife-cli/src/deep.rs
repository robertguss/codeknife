//! Deep toolchain fusion (`codeknife check --deep`): ingests Clippy, Ruff, tsc, and `go vet`.

use std::collections::BTreeSet;
use std::path::Path;
use std::process::Command;

use codeknife_core::finding::{Blade, Finding, Severity, Span};
use serde_json::Value;

#[derive(Default)]
pub(crate) struct DeepOutput {
    pub findings: Vec<Finding>,
    pub notes: Vec<String>,
}

/// Executes available native compiler/linter tools for detected ecosystems in `root`.
pub(crate) fn run_deep_linters(root: &Path, changed: Option<&BTreeSet<String>>) -> DeepOutput {
    let mut out = DeepOutput::default();
    if root.join("Cargo.toml").is_file() {
        run_clippy(root, changed, &mut out);
    }
    if root.join("pyproject.toml").is_file() || root.join("requirements.txt").is_file() {
        run_ruff(root, changed, &mut out);
    }
    if root.join("tsconfig.json").is_file() {
        run_tsc(root, changed, &mut out);
    }
    if root.join("go.mod").is_file() {
        run_govet(root, changed, &mut out);
    }
    out
}

fn run_clippy(root: &Path, changed: Option<&BTreeSet<String>>, out: &mut DeepOutput) {
    let Some(stdout) = exec_tool(
        root,
        "cargo",
        &["clippy", "--message-format=json", "--all-targets"],
    ) else {
        out.notes
            .push("deep: skipped cargo clippy (not available)".into());
        return;
    };
    let parsed = parse_clippy_json(&stdout.0, root, changed);
    out.notes.push(format!(
        "deep: cargo clippy reported {} finding(s)",
        parsed.len()
    ));
    out.findings.extend(parsed);
}

fn run_ruff(root: &Path, changed: Option<&BTreeSet<String>>, out: &mut DeepOutput) {
    let Some((stdout, _)) = exec_tool(root, "ruff", &["check", "--output-format=json", "."]) else {
        out.notes.push("deep: skipped ruff (not installed)".into());
        return;
    };
    let parsed = parse_ruff_json(&stdout, root, changed);
    out.notes
        .push(format!("deep: ruff reported {} finding(s)", parsed.len()));
    out.findings.extend(parsed);
}

fn run_tsc(root: &Path, changed: Option<&BTreeSet<String>>, out: &mut DeepOutput) {
    let Some((stdout, stderr)) = exec_tool(
        root,
        "npx",
        &["--no-install", "tsc", "--noEmit", "--pretty", "false"],
    ) else {
        out.notes
            .push("deep: skipped tsc (npx/typescript not installed)".into());
        return;
    };
    let combined = format!("{stdout}\n{stderr}");
    let parsed = parse_tsc_output(&combined, root, changed);
    out.notes
        .push(format!("deep: tsc reported {} finding(s)", parsed.len()));
    out.findings.extend(parsed);
}

fn run_govet(root: &Path, changed: Option<&BTreeSet<String>>, out: &mut DeepOutput) {
    let Some((stdout, stderr)) = exec_tool(root, "go", &["vet", "./..."]) else {
        out.notes
            .push("deep: skipped go vet (go not installed)".into());
        return;
    };
    let combined = format!("{stderr}\n{stdout}");
    let parsed = parse_govet_output(&combined, root, changed);
    out.notes
        .push(format!("deep: go vet reported {} finding(s)", parsed.len()));
    out.findings.extend(parsed);
}

fn exec_tool(root: &Path, bin: &str, args: &[&str]) -> Option<(String, String)> {
    let output = Command::new(bin)
        .args(args)
        .current_dir(root)
        .output()
        .ok()?;
    Some((
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    ))
}

pub(crate) fn parse_clippy_json(
    raw: &str,
    root: &Path,
    changed: Option<&BTreeSet<String>>,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    for line in raw.lines() {
        if let Some(f) = parse_clippy_line(line, root, changed) {
            findings.push(f);
        }
    }
    findings
}

fn parse_clippy_line(
    line: &str,
    root: &Path,
    changed: Option<&BTreeSet<String>>,
) -> Option<Finding> {
    let v: Value = serde_json::from_str(line).ok()?;
    if v.get("reason")?.as_str()? != "compiler-message" {
        return None;
    }
    let msg = v.get("message")?;
    let (code, text, sev) = extract_clippy_meta(msg)?;
    let (file, sline, eline) = extract_primary_span(msg, root)?;
    if !allow_file(&file, changed) {
        return None;
    }
    let impact = if sev == Severity::Error { 80.0 } else { 50.0 };
    Some(
        Finding::new(
            "CK_DEEP_CLIPPY",
            Blade::Slop,
            sev,
            Span::lines(file, sline.max(1), eline.max(sline)).with_symbol(code),
        )
        .with_advice(
            format!("clippy ({code}): {text}"),
            "Resolve compiler/clippy diagnostic cleanly without suppression attributes.",
        )
        .with_impact(impact),
    )
}

fn extract_clippy_meta(msg: &Value) -> Option<(&str, &str, Severity)> {
    let level = msg.get("level")?.as_str()?;
    let sev = match level {
        "error" => Severity::Error,
        "warning" => Severity::Warning,
        _ => return None,
    };
    let code = msg
        .get("code")
        .and_then(|c| c.get("code"))
        .and_then(Value::as_str)
        .unwrap_or("rustc");
    let text = msg.get("message")?.as_str()?;
    Some((code, text, sev))
}

fn extract_primary_span(msg: &Value, root: &Path) -> Option<(String, usize, usize)> {
    let spans = msg.get("spans")?.as_array()?;
    let primary = spans
        .iter()
        .find(|s| s.get("is_primary").and_then(Value::as_bool) == Some(true))
        .or_else(|| spans.first())?;
    let file = normalize_rel(primary.get("file_name")?.as_str()?, root);
    let sline = primary.get("line_start")?.as_u64()? as usize;
    let eline = primary
        .get("line_end")
        .and_then(Value::as_u64)
        .unwrap_or(sline as u64) as usize;
    Some((file, sline, eline))
}

pub(crate) fn parse_ruff_json(
    raw: &str,
    root: &Path,
    changed: Option<&BTreeSet<String>>,
) -> Vec<Finding> {
    let Ok(Value::Array(items)) = serde_json::from_str(raw.trim()) else {
        return Vec::new();
    };
    items
        .into_iter()
        .filter_map(|item| parse_ruff_item(&item, root, changed))
        .collect()
}

fn parse_ruff_item(v: &Value, root: &Path, changed: Option<&BTreeSet<String>>) -> Option<Finding> {
    let file = normalize_rel(v.get("filename")?.as_str()?, root);
    if !allow_file(&file, changed) {
        return None;
    }
    let sline = v.get("location")?.get("row")?.as_u64()? as usize;
    let eline = v
        .get("end_location")
        .and_then(|l| l.get("row"))
        .and_then(Value::as_u64)
        .unwrap_or(sline as u64) as usize;
    let code = v.get("code")?.as_str()?;
    let msg = v.get("message")?.as_str()?;
    let hint = v
        .get("fix")
        .and_then(|f| f.get("message"))
        .and_then(Value::as_str)
        .unwrap_or("Fix the reported ruff diagnostic (or run `ruff check --fix`).");
    Some(
        Finding::new(
            "CK_DEEP_RUFF",
            Blade::Slop,
            Severity::Warning,
            Span::lines(file, sline.max(1), eline.max(sline)).with_symbol(code),
        )
        .with_advice(format!("ruff ({code}): {msg}"), hint)
        .with_impact(52.0),
    )
}

pub(crate) fn parse_tsc_output(
    raw: &str,
    root: &Path,
    changed: Option<&BTreeSet<String>>,
) -> Vec<Finding> {
    raw.lines()
        .filter_map(|l| parse_tsc_line(l, root, changed))
        .collect()
}

fn parse_tsc_line(line: &str, root: &Path, changed: Option<&BTreeSet<String>>) -> Option<Finding> {
    let (sev, marker) = if line.contains("): error TS") {
        (Severity::Error, "): error ")
    } else if line.contains("): warning TS") {
        (Severity::Warning, "): warning ")
    } else {
        return None;
    };
    let (lhs, rhs) = line.split_once(marker)?;
    let (raw_file, pos) = lhs.rsplit_once('(')?;
    let line_num: usize = pos.split(',').next()?.trim().parse().ok()?;
    let file = normalize_rel(raw_file.trim(), root);
    if !allow_file(&file, changed) {
        return None;
    }
    let (code, msg) = rhs.split_once(':').unwrap_or(("TS", rhs));
    Some(
        Finding::new(
            "CK_DEEP_TSC",
            Blade::Slop,
            sev,
            Span::lines(file, line_num.max(1), line_num.max(1)).with_symbol(code.trim()),
        )
        .with_advice(
            format!("tsc ({}): {}", code.trim(), msg.trim()),
            "Fix the TypeScript type error without `as any` or `@ts-ignore`.",
        )
        .with_impact(80.0),
    )
}

pub(crate) fn parse_govet_output(
    raw: &str,
    root: &Path,
    changed: Option<&BTreeSet<String>>,
) -> Vec<Finding> {
    raw.lines()
        .filter_map(|l| parse_govet_line(l, root, changed))
        .collect()
}

fn parse_govet_line(
    line: &str,
    root: &Path,
    changed: Option<&BTreeSet<String>>,
) -> Option<Finding> {
    let trimmed = line.trim();
    if trimmed.starts_with('#') || trimmed.is_empty() {
        return None;
    }
    let mut parts = trimmed.splitn(4, ':');
    let raw_file = parts.next()?.trim();
    let line_num: usize = parts.next()?.trim().parse().ok()?;
    let _col_or_msg = parts.next()?;
    let msg = parts.next().unwrap_or(_col_or_msg).trim();
    let file = normalize_rel(raw_file, root);
    if !allow_file(&file, changed) {
        return None;
    }
    Some(
        Finding::new(
            "CK_DEEP_GOVET",
            Blade::Slop,
            Severity::Warning,
            Span::lines(file, line_num.max(1), line_num.max(1)),
        )
        .with_advice(
            format!("go vet: {msg}"),
            "Fix the Go static analyzer warning.",
        )
        .with_impact(55.0),
    )
}

fn normalize_rel(raw: &str, root: &Path) -> String {
    let cleaned = raw.trim().trim_start_matches("./").replace('\\', "/");
    let root_str = root.to_string_lossy().replace('\\', "/");
    cleaned
        .strip_prefix(&format!("{root_str}/"))
        .unwrap_or(&cleaned)
        .to_string()
}

fn allow_file(file: &str, changed: Option<&BTreeSet<String>>) -> bool {
    changed.is_none_or(|set| set.contains(file))
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    #[test]
    fn parses_clippy_ruff_tsc_and_govet_diagnostics() {
        let root = PathBuf::from("/repo");

        let clippy = r#"{"reason":"compiler-message","message":{"code":{"code":"clippy::unwrap_used"},"level":"warning","message":"used `unwrap()`","spans":[{"file_name":"src/main.rs","line_start":12,"line_end":12,"is_primary":true}]}}"#;
        let cf = parse_clippy_json(clippy, &root, None);
        assert_eq!(cf.len(), 1);
        assert_eq!(cf[0].rule, "CK_DEEP_CLIPPY");

        let ruff = r#"[{"code":"F401","message":"`os` imported but unused","filename":"/repo/src/app.py","location":{"row":3},"end_location":{"row":3}}]"#;
        let rf = parse_ruff_json(ruff, &root, None);
        assert_eq!(rf.len(), 1);
        assert_eq!(rf[0].location.file, "src/app.py");

        let tsc =
            "src/web.ts(42,9): error TS2322: Type 'number' is not assignable to type 'string'.\n";
        let tf = parse_tsc_output(tsc, &root, None);
        assert_eq!(tf.len(), 1);
        assert_eq!(tf[0].severity, Severity::Error);
        assert_eq!(tf[0].location.start_line, 42);

        let govet = "./pkg/srv.go:19:5: printf: Sprintf format %s reads arg\n";
        let gf = parse_govet_output(govet, &root, None);
        assert_eq!(gf.len(), 1);
        assert_eq!(gf[0].location.file, "pkg/srv.go");
    }
}
