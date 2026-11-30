//! Universal coverage report parser supporting LCOV, llvm-cov JSON, Go coverprofile, Istanbul/V8 JSON, and Cobertura XML.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde_json::Value;

/// Per-line execution hit counts for a single source file.
#[derive(Debug, Clone, Default)]
pub struct FileCoverage {
    pub lines: BTreeMap<usize, u64>,
}

impl FileCoverage {
    #[must_use]
    pub fn function_coverage(&self, start_line: usize, end_line: usize) -> Option<f64> {
        let mut total = 0usize;
        let mut covered = 0usize;
        for (&line, &hits) in self.lines.range(start_line..=end_line) {
            let _ = line;
            total += 1;
            if hits > 0 {
                covered += 1;
            }
        }
        (total > 0).then(|| covered as f64 / total as f64)
    }

    #[must_use]
    pub fn is_line_covered(&self, line: usize) -> bool {
        self.lines.get(&line).copied().unwrap_or(0) > 0
    }

    fn record_range(&mut self, start: usize, end: usize, hits: u64) {
        for ln in start..=end.max(start) {
            let prev = self.lines.entry(ln).or_insert(0);
            *prev = (*prev).max(hits);
        }
    }
}

/// Normalized coverage report across an entire repository.
#[derive(Debug, Clone, Default)]
pub struct CoverageReport {
    pub format_name: String,
    pub files: HashMap<String, FileCoverage>,
}

impl CoverageReport {
    /// Auto-discovers standard coverage artifacts when no explicit `--coverage` path is supplied.
    pub fn discover(root: &Path, configured_paths: &[String]) -> Result<Option<Self>> {
        let mut candidates: Vec<PathBuf> = configured_paths.iter().map(|p| root.join(p)).collect();
        for std_path in [
            "lcov.info",
            "coverage/lcov.info",
            "coverage/coverage-final.json",
            "coverage/coverage.json",
            "coverage.out",
            "cover.out",
            "coverage.xml",
            "cobertura.xml",
            "target/llvm-cov/lcov.info",
            "target/llvm-cov.json",
        ] {
            candidates.push(root.join(std_path));
        }
        for path in candidates {
            if path.is_file() {
                return Ok(Some(Self::load_file(&path, root)?));
            }
        }
        Ok(None)
    }

    /// Parses a coverage report file, detecting format automatically by extension and content.
    pub fn load_file(path: &Path, root: &Path) -> Result<Self> {
        let content = std::fs::read_to_string(path)
            .with_context(|| format!("reading coverage report {}", path.display()))?;
        Self::parse(&content, path, root)
    }

    /// Parses coverage text given its path hint and project root.
    pub fn parse(content: &str, path_hint: &Path, root: &Path) -> Result<Self> {
        let trimmed = content.trim_start();
        let name = path_hint
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();

        if trimmed.starts_with("mode:") {
            return parse_go_coverprofile(content, root);
        }
        if trimmed.starts_with('{') {
            return parse_json_coverage(content, root);
        }
        if trimmed.starts_with('<') && (trimmed.contains("<coverage") || name.ends_with(".xml")) {
            return parse_cobertura_xml(content, root);
        }
        parse_lcov(content, root)
    }

    /// Matches a repository-relative source path against parsed coverage entries.
    #[must_use]
    pub fn lookup(&self, rel_path: &str) -> Option<&FileCoverage> {
        let norm = normalize_rel(rel_path);
        if let Some(exact) = self.files.get(&norm) {
            return Some(exact);
        }
        let suff_norm = format!("/{norm}");
        let mut best: Option<(&str, &FileCoverage)> = None;
        for (k, cov) in &self.files {
            let suff_k = format!("/{k}");
            if (k.ends_with(&suff_norm) || norm.ends_with(&suff_k))
                && best.map(|(b, _)| k.len() > b.len()).unwrap_or(true)
            {
                best = Some((k.as_str(), cov));
            }
        }
        best.map(|(_, cov)| cov)
    }
}

fn normalize_rel(raw: &str) -> String {
    raw.replace('\\', "/").trim_start_matches("./").to_string()
}

fn relativize(raw: &str, root: &Path) -> String {
    let clean = normalize_rel(raw);
    let root_norm = normalize_rel(&root.to_string_lossy());
    clean
        .strip_prefix(&root_norm)
        .map(|rest| rest.trim_start_matches('/').to_string())
        .unwrap_or(clean)
}

fn parse_lcov(content: &str, root: &Path) -> Result<CoverageReport> {
    let mut files: HashMap<String, FileCoverage> = HashMap::new();
    let mut current_file: Option<String> = None;

    for raw in content.lines() {
        let line = raw.trim();
        if let Some(path) = line.strip_prefix("SF:") {
            current_file = Some(relativize(path, root));
        } else if line == "end_of_record" {
            current_file = None;
        } else if let Some(da) = line.strip_prefix("DA:")
            && let Some(ref f) = current_file
        {
            record_lcov_da(da, files.entry(f.clone()).or_default());
        }
    }

    Ok(CoverageReport {
        format_name: "lcov".into(),
        files,
    })
}

fn record_lcov_da(da: &str, cov: &mut FileCoverage) {
    let Some((ln_s, hits_s)) = da.split_once(',') else {
        return;
    };
    let hits_tok = hits_s.split(',').next().unwrap_or("0").trim();
    if let (Ok(ln), Ok(hits)) = (ln_s.trim().parse::<usize>(), hits_tok.parse::<u64>()) {
        cov.record_range(ln, ln, hits);
    }
}

fn parse_go_coverprofile(content: &str, root: &Path) -> Result<CoverageReport> {
    let mut files: HashMap<String, FileCoverage> = HashMap::new();
    let go_mod_prefix = read_go_module_prefix(root);

    for raw in content.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with("mode:") {
            continue;
        }
        if let Some((rel, start_ln, end_ln, count)) =
            parse_go_cov_line(line, root, go_mod_prefix.as_deref())
        {
            files
                .entry(rel)
                .or_default()
                .record_range(start_ln, end_ln, count);
        }
    }

    Ok(CoverageReport {
        format_name: "go-coverprofile".into(),
        files,
    })
}

fn parse_go_cov_line(
    line: &str,
    root: &Path,
    go_mod_prefix: Option<&str>,
) -> Option<(String, usize, usize, u64)> {
    let (file_part, rest) = line.split_once(':')?;
    let mut parts = rest.split_whitespace();
    let span_part = parts.next()?;
    let _stmts = parts.next()?;
    let count = parts.next()?.parse::<u64>().ok()?;
    let (start_s, end_s) = span_part.split_once(',')?;
    let start_ln = parse_dot_line(start_s)?;
    let end_ln = parse_dot_line(end_s).unwrap_or(start_ln);

    let mut rel = relativize(file_part, root);
    if let Some(mod_name) = go_mod_prefix
        && let Some(stripped) = rel.strip_prefix(mod_name)
    {
        rel = stripped.trim_start_matches('/').to_string();
    }
    Some((rel, start_ln, end_ln, count))
}

fn parse_dot_line(raw: &str) -> Option<usize> {
    let ln = raw.split('.').next()?.parse::<usize>().ok()?;
    (ln > 0).then_some(ln)
}

fn read_go_module_prefix(root: &Path) -> Option<String> {
    let go_mod = std::fs::read_to_string(root.join("go.mod")).ok()?;
    go_mod.lines().find_map(|l| {
        l.trim()
            .strip_prefix("module ")
            .map(|r| r.trim().to_string())
    })
}

fn parse_json_coverage(content: &str, root: &Path) -> Result<CoverageReport> {
    let val: Value = serde_json::from_str(content).context("parsing JSON coverage")?;
    if let Some(data_arr) = val.get("data").and_then(|v| v.as_array()) {
        return Ok(parse_llvm_cov_json(data_arr, root));
    }
    Ok(parse_istanbul_json(&val, root))
}

fn parse_llvm_cov_json(data_arr: &[Value], root: &Path) -> CoverageReport {
    let mut files: HashMap<String, FileCoverage> = HashMap::new();
    for datum in data_arr {
        let Some(f_arr) = datum.get("files").and_then(|v| v.as_array()) else {
            continue;
        };
        for f in f_arr {
            record_llvm_file(f, root, &mut files);
        }
    }
    CoverageReport {
        format_name: "llvm-cov-json".into(),
        files,
    }
}

fn record_llvm_file(file_val: &Value, root: &Path, files: &mut HashMap<String, FileCoverage>) {
    let Some(fname) = file_val.get("filename").and_then(|s| s.as_str()) else {
        return;
    };
    let Some(segs) = file_val.get("segments").and_then(|s| s.as_array()) else {
        return;
    };
    let entry = files.entry(relativize(fname, root)).or_default();
    for seg in segs {
        let Some(arr) = seg.as_array() else {
            continue;
        };
        if arr.len() >= 4
            && let (Some(ln), Some(count), Some(true)) =
                (arr[0].as_u64(), arr[2].as_u64(), arr[3].as_bool())
        {
            entry.record_range(ln as usize, ln as usize, count);
        }
    }
}

fn parse_istanbul_json(val: &Value, root: &Path) -> CoverageReport {
    let mut files: HashMap<String, FileCoverage> = HashMap::new();
    if let Some(obj) = val.as_object() {
        for (raw_path, file_obj) in obj {
            let entry = files.entry(relativize(raw_path, root)).or_default();
            record_istanbul_file(file_obj, entry);
        }
    }
    CoverageReport {
        format_name: "istanbul-json".into(),
        files,
    }
}

fn record_istanbul_file(file_obj: &Value, cov: &mut FileCoverage) {
    let Some(stmt_map) = file_obj.get("statementMap").and_then(|v| v.as_object()) else {
        return;
    };
    let Some(counts) = file_obj.get("s").and_then(|v| v.as_object()) else {
        return;
    };
    for (id, hits_v) in counts {
        let hits = hits_v.as_u64().unwrap_or(0);
        if let Some(stmt) = stmt_map.get(id)
            && let Some(start_ln) = json_line(stmt, "start")
        {
            let end_ln = json_line(stmt, "end").unwrap_or(start_ln);
            cov.record_range(start_ln, end_ln, hits);
        }
    }
}

fn json_line(stmt: &Value, field: &str) -> Option<usize> {
    stmt.get(field)?.get("line")?.as_u64().map(|v| v as usize)
}

fn parse_cobertura_xml(content: &str, root: &Path) -> Result<CoverageReport> {
    let mut files: HashMap<String, FileCoverage> = HashMap::new();
    let mut cur_file: Option<String> = None;

    for chunk in content.split('<') {
        let t = chunk.trim();
        if t.starts_with("class ") {
            if let Some(fname) = extract_xml_attr(t, "filename") {
                cur_file = Some(relativize(fname, root));
            }
        } else if t.starts_with("/class") {
            cur_file = None;
        } else if t.starts_with("line ")
            && let Some(ref f) = cur_file
        {
            record_cobertura_line(t, files.entry(f.clone()).or_default());
        }
    }

    Ok(CoverageReport {
        format_name: "cobertura-xml".into(),
        files,
    })
}

fn record_cobertura_line(tag: &str, cov: &mut FileCoverage) {
    let (Some(num_s), Some(hits_s)) = (
        extract_xml_attr(tag, "number"),
        extract_xml_attr(tag, "hits"),
    ) else {
        return;
    };
    if let (Ok(ln), Ok(hits)) = (num_s.parse::<usize>(), hits_s.parse::<u64>()) {
        cov.record_range(ln, ln, hits);
    }
}

fn extract_xml_attr<'a>(tag: &'a str, attr: &str) -> Option<&'a str> {
    let needle = format!("{attr}=\"");
    let start = tag.find(&needle)? + needle.len();
    let rest = &tag[start..];
    let end = rest.find('"')?;
    Some(&rest[..end])
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn parses_all_five_coverage_formats() {
        let root = Path::new("/repo");

        let lcov = "SF:/repo/src/a.rs\nDA:10,3\nDA:11,0\nend_of_record\n";
        let r = CoverageReport::parse(lcov, Path::new("lcov.info"), root).unwrap();
        assert_eq!(r.format_name, "lcov");
        assert_eq!(
            r.lookup("src/a.rs").unwrap().function_coverage(10, 11),
            Some(0.5)
        );

        let gocov = "mode: set\ngithub.com/acme/app/pkg/srv.go:20.2,22.10 2 1\ngithub.com/acme/app/pkg/srv.go:23.2,23.10 1 0\n";
        let r = CoverageReport::parse(gocov, Path::new("coverage.out"), root).unwrap();
        assert_eq!(r.format_name, "go-coverprofile");
        assert!(r.lookup("pkg/srv.go").unwrap().is_line_covered(21));
        assert!(!r.lookup("pkg/srv.go").unwrap().is_line_covered(23));

        let llvm = r#"{"data":[{"files":[{"filename":"/repo/src/lib.rs","segments":[[5,1,2,true,true,false],[6,1,0,true,true,false]]}]}]}"#;
        let r = CoverageReport::parse(llvm, Path::new("llvm.json"), root).unwrap();
        assert_eq!(r.format_name, "llvm-cov-json");
        assert_eq!(
            r.lookup("src/lib.rs").unwrap().function_coverage(5, 6),
            Some(0.5)
        );

        let istanbul = r#"{"/repo/src/index.ts":{"statementMap":{"0":{"start":{"line":4},"end":{"line":4}},"1":{"start":{"line":5},"end":{"line":5}}},"s":{"0":5,"1":0}}}"#;
        let r = CoverageReport::parse(istanbul, Path::new("coverage-final.json"), root).unwrap();
        assert_eq!(r.format_name, "istanbul-json");
        assert_eq!(
            r.lookup("src/index.ts").unwrap().function_coverage(4, 5),
            Some(0.5)
        );

        let cob = r#"<coverage><packages><package><classes><class filename="app/calc.py"><lines><line number="8" hits="1"/><line number="9" hits="0"/></lines></class></classes></package></packages></coverage>"#;
        let r = CoverageReport::parse(cob, Path::new("coverage.xml"), root).unwrap();
        assert_eq!(r.format_name, "cobertura-xml");
        assert_eq!(
            r.lookup("app/calc.py").unwrap().function_coverage(8, 9),
            Some(0.5)
        );
    }
}
