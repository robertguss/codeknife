//! Scan-only, survivor finding, and mutation-score summary formatting helpers.

use codeknife_core::finding::{Blade, Finding, Severity, Span};
use codeknife_lang::MutationSite;

use crate::MutateResult;
use crate::cache::{CachedMutant, MutantOutcome, MutateCache};

pub(crate) fn scan_only_result(
    all_sites: &[(MutationSite, String)],
    skipped_uncovered: usize,
) -> MutateResult {
    let findings = all_sites
        .iter()
        .map(|(site, _)| {
            Finding::new(
                "CK_MUTATE_SITE",
                Blade::Mutate,
                Severity::Info,
                Span::lines(&site.file, site.line, site.line).with_symbol(&site.fn_symbol),
            )
            .with_advice(
                format!("candidate mutant: {}", site.description),
                "Run `codeknife mutate` without `--scan` to test whether tests kill this mutant.",
            )
            .with_impact(10.0)
        })
        .collect();
    MutateResult {
        findings,
        total_sites: all_sites.len(),
        skipped_uncovered,
        notes: vec![format!(
            "scan: {} covered candidate mutation sites ({skipped_uncovered} uncovered skipped)",
            all_sites.len()
        )],
        ..Default::default()
    }
}

pub(crate) fn summarize_results(
    results: Vec<(String, MutationSite, String, MutantOutcome)>,
    cache: &mut MutateCache,
    (total_sites, cached_killed, skipped_uncovered): (usize, usize, usize),
) -> MutateResult {
    let mut findings = Vec::new();
    let (mut killed, mut survived, mut unviable) = (0usize, 0usize, 0usize);
    let executed = results.len();
    for (key, site, sha, outcome) in results {
        cache.record(
            key,
            CachedMutant {
                fn_symbol: site.fn_symbol.clone(),
                body_sha256: sha,
                outcome,
            },
        );
        match outcome {
            MutantOutcome::Killed | MutantOutcome::Timeout => killed += 1,
            MutantOutcome::Unviable => unviable += 1,
            MutantOutcome::Survived => {
                survived += 1;
                findings.push(survivor_finding(&site));
            }
        }
    }
    MutateResult {
        findings,
        total_sites,
        executed,
        killed,
        survived,
        unviable,
        cached_killed,
        skipped_uncovered,
        schemata_compiled: 0,
        blast_filtered: 0,
        notes: Vec::new(),
    }
}

pub(crate) fn format_score_note(res: &MutateResult) -> String {
    let total_killed = res.killed + res.cached_killed;
    let denom = total_killed + res.survived;
    let pct = if denom == 0 {
        100.0
    } else {
        (total_killed as f64 / denom as f64) * 100.0
    };
    let base = format!(
        "mutation score: {pct:.1}% ({} killed, {} cached, {} survived, {} unviable, {} uncovered skipped)",
        res.killed, res.cached_killed, res.survived, res.unviable, res.skipped_uncovered
    );
    if res.schemata_compiled == 0 && res.blast_filtered == 0 {
        return base;
    }
    format!(
        "{base}; schemata: {} mutant(s) compiled once; blast-filtered tests: {}/{}",
        res.schemata_compiled, res.blast_filtered, res.executed
    )
}

fn survivor_finding(site: &MutationSite) -> Finding {
    Finding::new(
        "CK_MUTATE_SURVIVOR",
        Blade::Mutate,
        Severity::Error,
        Span::lines(&site.file, site.line, site.line).with_symbol(&site.fn_symbol),
    )
    .with_advice(
        format!(
            "mutant survived in `{}`: {}",
            site.fn_symbol, site.description
        ),
        format!(
            "Add a test verifying behavior around `{}` -> `{}` so this mutant fails tests.",
            site.original, site.replacement
        ),
    )
    .with_impact(85.0)
}
