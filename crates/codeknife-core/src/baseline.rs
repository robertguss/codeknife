//! Ratcheting `codeknife.baseline`: sorted, shrink-only violation debt ledger + 3-way git merge driver.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use anyhow::{Context, Result, bail};

use crate::finding::{Finding, Severity};

pub const BASELINE_FILE: &str = "codeknife.baseline";
const HEADER: &str = "# codeknife baseline v1: shrink-only violation ratchet. Prune with `codeknife baseline prune`.";

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BaselineKey {
    pub rule: String,
    pub file: String,
    pub symbol: String,
}

impl BaselineKey {
    #[must_use]
    pub fn from_finding(f: &Finding) -> Self {
        Self {
            rule: f.rule.clone(),
            file: f.location.file.clone(),
            symbol: f
                .location
                .symbol
                .clone()
                .unwrap_or_else(|| format!("line:{}", f.location.start_line)),
        }
    }
}

/// Ordered map of `(rule, file, symbol)` -> integer metric/count (`>= 1`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Baseline {
    pub entries: BTreeMap<BaselineKey, u64>,
}

impl Baseline {
    pub fn load(root: &Path) -> Result<Option<Self>> {
        let path = root.join(BASELINE_FILE);
        if !path.exists() {
            return Ok(None);
        }
        let raw = std::fs::read_to_string(&path)
            .with_context(|| format!("reading {}", path.display()))?;
        Ok(Some(Self::parse(&raw)?))
    }

    pub fn parse(raw: &str) -> Result<Self> {
        let mut entries = BTreeMap::new();
        for (idx, line) in raw.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let parts: Vec<&str> = trimmed.split('\t').collect();
            if parts.len() != 4 {
                bail!(
                    "{BASELINE_FILE}:{}: expected 4 tab-separated columns, found {}",
                    idx + 1,
                    parts.len()
                );
            }
            let value: u64 = parts[3].parse().with_context(|| {
                format!(
                    "{BASELINE_FILE}:{}: invalid integer '{}'",
                    idx + 1,
                    parts[3]
                )
            })?;
            entries.insert(
                BaselineKey {
                    rule: parts[0].to_string(),
                    file: parts[1].to_string(),
                    symbol: parts[2].to_string(),
                },
                value,
            );
        }
        Ok(Self { entries })
    }

    #[must_use]
    pub fn render(&self) -> String {
        let mut out = String::from(HEADER);
        out.push('\n');
        for (k, v) in &self.entries {
            out.push_str(&format!("{}\t{}\t{}\t{v}\n", k.rule, k.file, k.symbol));
        }
        out
    }

    pub fn write(&self, root: &Path) -> Result<()> {
        let path = root.join(BASELINE_FILE);
        std::fs::write(&path, self.render())
            .with_context(|| format!("writing {}", path.display()))?;
        Ok(())
    }

    /// Captures all current findings into a fresh baseline map.
    #[must_use]
    pub fn from_findings(findings: &[Finding]) -> Self {
        let mut entries: BTreeMap<BaselineKey, u64> = BTreeMap::new();
        for f in findings {
            if f.severity == Severity::Info {
                continue;
            }
            let key = BaselineKey::from_finding(f);
            let val = f.metric_value.map(|v| v.ceil() as u64).unwrap_or(1).max(1);
            let cur = entries.entry(key).or_insert(0);
            *cur = (*cur).max(val);
        }
        Self { entries }
    }

    /// Returns only findings that are NEW or WORSE than what the baseline permits.
    #[must_use]
    pub fn filter_regressions(&self, findings: &[Finding]) -> (Vec<Finding>, usize) {
        let mut regressions = Vec::new();
        let mut baselined = 0usize;
        for f in findings {
            if f.severity == Severity::Info {
                regressions.push(f.clone());
                continue;
            }
            let key = BaselineKey::from_finding(f);
            let current_val = f.metric_value.map(|v| v.ceil() as u64).unwrap_or(1).max(1);
            match self.entries.get(&key) {
                Some(&limit) if current_val <= limit => {
                    baselined += 1;
                }
                _ => regressions.push(f.clone()),
            }
        }
        (regressions, baselined)
    }

    /// Shrink-only prune: drops resolved findings and lowers values that improved, never raising limits.
    #[must_use]
    pub fn prune(&self, findings: &[Finding]) -> Self {
        let current = Self::from_findings(findings);
        let mut next = BTreeMap::new();
        for (k, &old_v) in &self.entries {
            if let Some(&cur_v) = current.entries.get(k) {
                next.insert(k.clone(), old_v.min(cur_v));
            }
        }
        Self { entries: next }
    }

    /// Three-way shrink-favoring merge driver: lower value wins; removed-on-either-side stays removed.
    #[must_use]
    pub fn merge_three_way(base: &Self, ours: &Self, theirs: &Self) -> Self {
        let mut out = BTreeMap::new();
        let all_keys: BTreeSet<&BaselineKey> =
            ours.entries.keys().chain(theirs.entries.keys()).collect();
        for key in all_keys {
            let val = match (
                base.entries.get(key),
                ours.entries.get(key),
                theirs.entries.get(key),
            ) {
                (_, Some(&o), Some(&t)) => o.min(t),
                (Some(_), _, _) => continue,
                (None, Some(&v), None) | (None, None, Some(&v)) => v,
                (None, None, None) => continue,
            };
            out.insert(key.clone(), val);
        }
        Self { entries: out }
    }
}

/// Executes git's `%O %A %B` merge driver, writing merged result into `ours`.
pub fn run_merge_driver(base: &Path, ours: &Path, theirs: &Path) -> Result<i32> {
    let read_side = |p: &Path| -> Result<Option<Baseline>> {
        let txt = std::fs::read_to_string(p).with_context(|| format!("reading {}", p.display()))?;
        Ok(Baseline::parse(&txt).ok())
    };
    let (Some(b), Some(o), Some(t)) = (read_side(base)?, read_side(ours)?, read_side(theirs)?)
    else {
        return Ok(1);
    };
    let merged = Baseline::merge_three_way(&b, &o, &t);
    std::fs::write(ours, merged.render())?;
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::finding::{Blade, Span};

    fn sample_finding(sym: &str, metric: f64) -> Finding {
        Finding::new(
            "CK_ARCH_LONG_FN",
            Blade::Arch,
            Severity::Error,
            Span::lines("src/app.rs", 10, 80).with_symbol(sym),
            "too long",
            "split it",
        )
        .with_metric(metric)
    }

    #[test]
    fn baseline_ratchets_and_prunes_cleanly() {
        let f1 = sample_finding("run", 80.0);
        let b = Baseline::from_findings(&[f1]);
        let serialized = b.render();
        let reparsed = Baseline::parse(&serialized).unwrap();
        assert_eq!(b, reparsed);

        let same_better = sample_finding("run", 65.0);
        let (reg, baselined) = b.filter_regressions(std::slice::from_ref(&same_better));
        assert!(reg.is_empty());
        assert_eq!(baselined, 1);

        let worse = sample_finding("run", 95.0);
        let (reg2, _) = b.filter_regressions(&[worse]);
        assert_eq!(reg2.len(), 1);

        let pruned = b.prune(&[same_better]);
        let key = BaselineKey {
            rule: "CK_ARCH_LONG_FN".into(),
            file: "src/app.rs".into(),
            symbol: "run".into(),
        };
        assert_eq!(pruned.entries.get(&key), Some(&65));
    }

    #[test]
    fn three_way_merge_keeps_lower_value_and_respects_prune() {
        let k1 = BaselineKey {
            rule: "R1".into(),
            file: "a.rs".into(),
            symbol: "f1".into(),
        };
        let k2 = BaselineKey {
            rule: "R1".into(),
            file: "b.rs".into(),
            symbol: "f2".into(),
        };
        let k3 = BaselineKey {
            rule: "R1".into(),
            file: "c.rs".into(),
            symbol: "f3".into(),
        };

        let mut base = Baseline::default();
        base.entries.insert(k1.clone(), 100);
        base.entries.insert(k2.clone(), 50);

        let mut ours = Baseline::default();
        ours.entries.insert(k1.clone(), 80); // shrunk k1, pruned k2

        let mut theirs = Baseline::default();
        theirs.entries.insert(k1.clone(), 90);
        theirs.entries.insert(k2.clone(), 50);
        theirs.entries.insert(k3.clone(), 20); // added k3

        let merged = Baseline::merge_three_way(&base, &ours, &theirs);
        assert_eq!(merged.entries.get(&k1), Some(&80));
        assert_eq!(merged.entries.get(&k2), None);
        assert_eq!(merged.entries.get(&k3), Some(&20));
    }
}
