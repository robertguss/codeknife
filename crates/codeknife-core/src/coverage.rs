//! Universal coverage report parser supporting LCOV, llvm-cov JSON, Go coverprofile, Istanbul/V8 JSON, and Cobertura XML.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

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
        if total == 0 {
            None
        } else {
            Some(covered as f64 / total as f64)
        }
    }

    #[must_use]
    pub fn is_line_covered(&self, line: usize) -> bool {
        self.lines.get(&line).copied().unwrap_or(0) > 0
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
        candidates.extend([
            root.join("lcov.info"),
            root.join("coverage/lcov.info"),
            root.join("coverage/coverage-final.json"),
            root.join("coverage/coverage.json"),
            root.join("coverage.out"),
            root.join("cover.out"),
            root.join("coverage.xml"),
            root.join("cobertura.xml"),
            root.join("target/llvm-cov/lcov.info"),
            root.join("target/llvm-cov.json"),
        ]);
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

    /// Matches a repository-relative source path against parsed coverage entries (exact first, then longest suffix).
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
            if k.ends_with(&suff_norm) || norm.ends_with(&suff_k) {
                let len = k.len();
                if best.map(|(b, _)| len > b.len()).unwrap_or(true) {
                    best = Some((k.as_str(), cov));
                }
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
    if let Some(rest) = clean.strip_prefix(&root_norm) {
        rest.trim_start_matches('/').to_string()
    } else {
        clean
    }
}

fn parse_lcov(content: &str, root: &Path) -> Result<CoverageReport> {
    let mut files: HashMap<String, FileCoverage> = HashMap::new();
    let mut current_file: Option<String> = None;

    for line in content.lines() {
        let line = line.trim();
        if let Some(path) = line.strip_prefix("SF:") {
            current_file = Some(relativize(path, root));
        } else if let Some(da) = line.strip_prefix("DA:") {
            if let Some(ref f) = current_file
                && let Some((ln_s, hits_s)) = da.split_once(',')
                && let (Ok(ln), Ok(hits)) = (
                    ln_s.trim().parse::<usize>(),
                    hits_s
                        .split(',')
                        .next()
                        .unwrap_or("0")
                        .trim()
                        .parse::<u64>(),
                )
            {
                let entry = files.entry(f.clone()).or_default();
                let prev = entry.lines.entry(ln).or_insert(0);
                *prev = (*prev).max(hits);
            }
        } else if line == "end_of_record" {
            current_file = None;
        }
    }

    Ok(CoverageReport {
        format_name: "lcov".into(),
        files,
    })
}

fn parse_go_coverprofile(content: &str, root: &Path) -> Result<CoverageReport> {
    let mut files: HashMap<String, FileCoverage> = HashMap::new();
    // Attempt to strip go.mod module prefix if present so paths match repo-relative files.
    let go_mod_prefix = read_go_module_prefix(root);

    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with("mode:") {
            continue;
        }
        // format: file.go:startLine.col,endLine.col numStmts count
        let Some((file_part, rest)) = line.split_once(':') else {
            continue;
        };
        let parts: Vec<&str> = rest.split_whitespace().collect();
        if parts.len() < 3 {
            continue;
        }
        let Ok(count) = parts[2].parse::<u64>() else {
            continue;
        };
        let Some((start_s, end_s)) = parts[0].split_once(',') else {
            continue;
        };
        let start_ln = start_s
            .split('.')
            .next()
            .and_then(|s| s.parse::<usize>().ok())
            .unwrap_or(0);
        let end_ln = end_s
            .split('.')
            .next()
            .and_then(|s| s.parse::<usize>().ok())
            .unwrap_or(start_ln);
        if start_ln == 0 {
            continue;
        }
        let mut rel = relativize(file_part, root);
        if let Some(ref mod_name) = go_mod_prefix
            && let Some(stripped) = rel.strip_prefix(mod_name.as_str())
        {
            rel = stripped.trim_start_matches('/').to_string();
        }
        let entry = files.entry(rel).or_default();
        for ln in start_ln..=end_ln.max(start_ln) {
            let prev = entry.lines.entry(ln).or_insert(0);
            *prev = (*prev).max(count);
        }
    }

    Ok(CoverageReport {
        format_name: "go-coverprofile".into(),
        files,
    })
}

fn read_go_module_prefix(root: &Path) -> Option<String> {
    let go_mod = std::fs::read_to_string(root.join("go.mod")).ok()?;
    for line in go_mod.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("module ") {
            return Some(rest.trim().to_string());
        }
    }
    None
}

fn parse_json_coverage(content: &str, root: &Path) -> Result<CoverageReport> {
    let val: serde_json::Value = serde_json::from_str(content).context("parsing JSON coverage")?;
    let mut files: HashMap<String, FileCoverage> = HashMap::new();

    // 1. llvm-cov JSON export format: { "data": [ { "files": [ { "filename": ..., "segments": [[line, col, count, ...], ...] } ] } ] }
    if let Some(data_arr) = val.get("data").and_then(|v| v.as_array()) {
        for datum in data_arr {
            if let Some(f_arr) = datum.get("files").and_then(|v| v.as_array()) {
                for f in f_arr {
                    let Some(fname) = f.get("filename").and_then(|s| s.as_str()) else {
                        continue;
                    };
                    let rel = relativize(fname, root);
                    let entry = files.entry(rel).or_default();
                    if let Some(segs) = f.get("segments").and_then(|s| s.as_array()) {
                        for seg in segs {
                            if let Some(arr) = seg.as_array()
                                && arr.len() >= 4
                                && let (Some(ln), Some(count), Some(has_count)) =
                                    (arr[0].as_u64(), arr[2].as_u64(), arr[3].as_bool())
                                && has_count
                            {
                                let prev = entry.lines.entry(ln as usize).or_insert(0);
                                *prev = (*prev).max(count);
                            }
                        }
                    }
                }
            }
        }
        return Ok(CoverageReport {
            format_name: "llvm-cov-json".into(),
            files,
        });
    }

    // 2. Istanbul / Vitest / Jest `coverage-final.json`: { "/abs/path.ts": { "statementMap": { "0": { "start": { "line": N } } }, "s": { "0": hits } } }
    if let Some(obj) = val.as_object() {
        for (raw_path, file_obj) in obj {
            let rel = relativize(raw_path, root);
            let entry = files.entry(rel).or_default();
            if let (Some(stmt_map), Some(counts)) = (
                file_obj.get("statementMap").and_then(|v| v.as_object()),
                file_obj.get("s").and_then(|v| v.as_object()),
            ) {
                for (id, hits_v) in counts {
                    let hits = hits_v.as_u64().unwrap_or(0);
                    if let Some(stmt) = stmt_map.get(id)
                        && let Some(start_ln) = stmt
                            .get("start")
                            .and_then(|s| s.get("line"))
                            .and_then(|l| l.as_u64())
                    {
                        let end_ln = stmt
                            .get("end")
                            .and_then(|s| s.get("line"))
                            .and_then(|l| l.as_u64())
                            .unwrap_or(start_ln);
                        for ln in start_ln..=end_ln.max(start_ln) {
                            let prev = entry.lines.entry(ln as usize).or_insert(0);
                            *prev = (*prev).max(hits);
                        }
                    }
                }
            }
        }
    }

    Ok(CoverageReport {
        format_name: "istanbul-json".into(),
        files,
    })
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
        } else if t.starts_with("line ") {
            if let (Some(f), Some(num_s), Some(hits_s)) = (
                &cur_file,
                extract_xml_attr(t, "number"),
                extract_xml_attr(t, "hits"),
            ) && let (Ok(ln), Ok(hits)) = (num_s.parse::<usize>(), hits_s.parse::<u64>())
            {
                let entry = files.entry(f.clone()).or_default();
                let prev = entry.lines.entry(ln).or_insert(0);
                *prev = (*prev).max(hits);
            }
        } else if t.starts_with("/class") {
            cur_file = None;
        }
    }

    Ok(CoverageReport {
        format_name: "cobertura-xml".into(),
        files,
    })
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

        // 1. LCOV
        let lcov = "SF:/repo/src/a.rs\nDA:10,3\nDA:11,0\nend_of_record\n";
        let r = CoverageReport::parse(lcov, Path::new("lcov.info"), root).unwrap();
        assert_eq!(r.format_name, "lcov");
        assert_eq!(
            r.lookup("src/a.rs").unwrap().function_coverage(10, 11),
            Some(0.5)
        );

        // 2. Go coverprofile
        let gocov = "mode: set\ngithub.com/acme/app/pkg/srv.go:20.2,22.10 2 1\ngithub.com/acme/app/pkg/srv.go:23.2,23.10 1 0\n";
        let r = CoverageReport::parse(gocov, Path::new("coverage.out"), root).unwrap();
        assert_eq!(r.format_name, "go-coverprofile");
        assert!(r.lookup("pkg/srv.go").unwrap().is_line_covered(21));
        assert!(!r.lookup("pkg/srv.go").unwrap().is_line_covered(23));

        // 3. llvm-cov JSON
        let llvm = r#"{"data":[{"files":[{"filename":"/repo/src/lib.rs","segments":[[5,1,2,true,true,false],[6,1,0,true,true,false]]}]}]}"#;
        let r = CoverageReport::parse(llvm, Path::new("llvm.json"), root).unwrap();
        assert_eq!(r.format_name, "llvm-cov-json");
        assert_eq!(
            r.lookup("src/lib.rs").unwrap().function_coverage(5, 6),
            Some(0.5)
        );

        // 4. Istanbul / V8 JSON
        let istanbul = r#"{"/repo/src/index.ts":{"statementMap":{"0":{"start":{"line":4},"end":{"line":4}},"1":{"start":{"line":5},"end":{"line":5}}},"s":{"0":5,"1":0}}}"#;
        let r = CoverageReport::parse(istanbul, Path::new("coverage-final.json"), root).unwrap();
        assert_eq!(r.format_name, "istanbul-json");
        assert_eq!(
            r.lookup("src/index.ts").unwrap().function_coverage(4, 5),
            Some(0.5)
        );

        // 5. Cobertura XML
        let cob = r#"<coverage><packages><package><classes><class filename="app/calc.py"><lines><line number="8" hits="1"/><line number="9" hits="0"/></lines></class></classes></package></packages></coverage>"#;
        let r = CoverageReport::parse(cob, Path::new("coverage.xml"), root).unwrap();
        assert_eq!(r.format_name, "cobertura-xml");
        assert_eq!(
            r.lookup("app/calc.py").unwrap().function_coverage(8, 9),
            Some(0.5)
        );
    }
}
