//! Comprehensive loosening detection across `codeknife.toml` and `arch.toml`.

use std::path::Path;

use anyhow::Result;

use crate::config::{
    ARCH_FILE, ArchConfig, BladeToggles, CONFIG_FILE, Config, Strictness, Thresholds,
};
use crate::git::GitContext;

pub(crate) struct GuardTarget<'a> {
    pub root: &'a Path,
    pub git: &'a GitContext,
    pub rev: &'a str,
    pub cfg: &'a Config,
}

pub(crate) fn check_config_loosenings(
    t: &GuardTarget<'_>,
    loosenings: &mut Vec<String>,
) -> Result<()> {
    let Some(old_raw) = t.git.read_file_in_scope(t.root, t.rev, CONFIG_FILE)? else {
        return Ok(());
    };
    let Ok(old_cfg) = Config::parse_toml(&old_raw) else {
        return Ok(());
    };
    check_int_threshold_raises(&old_cfg.thresholds, &t.cfg.thresholds, loosenings);
    check_float_threshold_raises(&old_cfg.thresholds, &t.cfg.thresholds, loosenings);
    check_blade_and_strict_loosenings(&old_cfg, t.cfg, loosenings);
    check_exclude_and_policy_loosenings(t, &old_cfg, loosenings);
    Ok(())
}

type IntField = (&'static str, fn(&Thresholds) -> usize);

const INT_THRESHOLDS: &[IntField] = &[
    ("max_file_lines", |t| t.max_file_lines),
    ("warn_file_lines", |t| t.warn_file_lines),
    ("max_fn_lines", |t| t.max_fn_lines),
    ("max_cognitive_complexity", |t| t.max_cognitive_complexity),
    ("max_nesting", |t| t.max_nesting),
    ("max_params", |t| t.max_params),
    ("max_bool_params", |t| t.max_bool_params),
    ("held_in_mind", |t| t.held_in_mind),
    ("max_dir_members", |t| t.max_dir_members),
    ("clone_min_lines", |t| t.clone_min_lines),
    ("clone_min_nodes", |t| t.clone_min_nodes),
    ("temporal_coupling_min_commits", |t| {
        t.temporal_coupling_min_commits
    }),
    ("thrash_min_edits", |t| t.thrash_min_edits),
];

fn check_int_threshold_raises(old_t: &Thresholds, new_t: &Thresholds, out: &mut Vec<String>) {
    for &(name, get) in INT_THRESHOLDS {
        let (old_v, new_v) = (get(old_t), get(new_t));
        if new_v > old_v {
            out.push(format!(
                "{CONFIG_FILE}: `{name}` raised from {old_v} to {new_v}"
            ));
        }
    }
}

fn check_float_threshold_raises(old_t: &Thresholds, new_t: &Thresholds, out: &mut Vec<String>) {
    let float_pairs = [
        ("max_crap", old_t.max_crap, new_t.max_crap),
        (
            "clone_similarity",
            old_t.clone_similarity,
            new_t.clone_similarity,
        ),
        (
            "dto_field_overlap",
            old_t.dto_field_overlap,
            new_t.dto_field_overlap,
        ),
        (
            "temporal_coupling_ratio",
            old_t.temporal_coupling_ratio,
            new_t.temporal_coupling_ratio,
        ),
    ];
    for (name, old_v, new_v) in float_pairs {
        if new_v > old_v {
            out.push(format!(
                "{CONFIG_FILE}: `{name}` raised from {old_v:.2} to {new_v:.2}"
            ));
        }
    }
}

pub(crate) fn check_blade_and_strict_loosenings(
    old_cfg: &Config,
    new_cfg: &Config,
    out: &mut Vec<String>,
) {
    if old_cfg.strictness == Strictness::Strict && new_cfg.strictness == Strictness::Default {
        out.push(format!(
            "{CONFIG_FILE}: downgraded `strictness` from strict to default"
        ));
    }
    for (name, old_on, new_on) in blade_flag_pairs(&old_cfg.blades, &new_cfg.blades) {
        if old_on && !new_on {
            out.push(format!("{CONFIG_FILE}: disabled blade `blades.{name}`"));
        }
    }
}

fn blade_flag_pairs(
    old_b: &BladeToggles,
    new_b: &BladeToggles,
) -> [(&'static str, bool, bool); 10] {
    [
        ("comments", old_b.comments, new_b.comments),
        ("arch", old_b.arch, new_b.arch),
        ("clones", old_b.clones, new_b.clones),
        ("dead", old_b.dead, new_b.dead),
        ("slop", old_b.slop, new_b.slop),
        ("sec", old_b.sec, new_b.sec),
        ("tests", old_b.tests, new_b.tests),
        ("churn", old_b.churn, new_b.churn),
        ("deps", old_b.deps, new_b.deps),
        ("docs", old_b.docs, new_b.docs),
    ]
}

fn check_exclude_and_policy_loosenings(
    t: &GuardTarget<'_>,
    old_cfg: &Config,
    loosenings: &mut Vec<String>,
) {
    for pat in &t.cfg.exclude {
        if !old_cfg.exclude.contains(pat) {
            loosenings.push(format!("{CONFIG_FILE}: added exclude pattern `{pat}`"));
        }
    }
    if !t.root.join(CONFIG_FILE).exists() {
        loosenings.push(format!("{CONFIG_FILE}: deleted"));
    }
    for removed in &old_cfg.suppressions.always_block {
        if !t.cfg.suppressions.always_block.contains(removed) {
            loosenings.push(format!(
                "{CONFIG_FILE}: removed `{removed}` from suppressions.always_block"
            ));
        }
    }
    if t.cfg.suppressions.max_days > old_cfg.suppressions.max_days {
        loosenings.push(format!(
            "{CONFIG_FILE}: `suppressions.max_days` raised from {} to {}",
            old_cfg.suppressions.max_days, t.cfg.suppressions.max_days
        ));
    }
    if old_cfg.suppressions.require_reason_and_expiry
        && !t.cfg.suppressions.require_reason_and_expiry
    {
        loosenings.push(format!(
            "{CONFIG_FILE}: disabled `suppressions.require_reason_and_expiry`"
        ));
    }
}

pub(crate) fn check_arch_loosenings(
    t: &GuardTarget<'_>,
    loosenings: &mut Vec<String>,
) -> Result<()> {
    let Some(old_raw) = t.git.read_file_in_scope(t.root, t.rev, ARCH_FILE)? else {
        return Ok(());
    };
    if !t.root.join(ARCH_FILE).exists() {
        loosenings.push(format!("{ARCH_FILE}: layer specification deleted"));
        return Ok(());
    }
    let (Ok(old_arch), Ok(Some(new_arch))) =
        (ArchConfig::parse_toml(&old_raw), ArchConfig::load(t.root))
    else {
        return Ok(());
    };
    diff_arch_rules(&old_arch, &new_arch, loosenings);
    Ok(())
}

pub(crate) fn diff_arch_rules(
    old_arch: &ArchConfig,
    new_arch: &ArchConfig,
    loosenings: &mut Vec<String>,
) {
    for rule in &old_arch.deny {
        if !new_arch
            .deny
            .iter()
            .any(|r| r.from == rule.from && r.to == rule.to)
        {
            loosenings.push(format!(
                "{ARCH_FILE}: removed `[[deny]]` rule `{} -> {}`",
                rule.from, rule.to
            ));
        }
    }
    diff_allow_only_rules(&old_arch.allow_only, &new_arch.allow_only, loosenings);
    for priv_glob in &old_arch.private_internals {
        if !new_arch.private_internals.contains(priv_glob) {
            loosenings.push(format!(
                "{ARCH_FILE}: removed `private_internals` glob `{priv_glob}`"
            ));
        }
    }
}

fn diff_allow_only_rules(
    old_rules: &[crate::config::AllowOnlyRule],
    new_rules: &[crate::config::AllowOnlyRule],
    loosenings: &mut Vec<String>,
) {
    for old_r in old_rules {
        let Some(new_r) = new_rules.iter().find(|r| r.from == old_r.from) else {
            loosenings.push(format!(
                "{ARCH_FILE}: removed `[[allow_only]]` for `{}`",
                old_r.from
            ));
            continue;
        };
        for added in new_r.allow.iter().filter(|a| !old_r.allow.contains(a)) {
            loosenings.push(format!(
                "{ARCH_FILE}: expanded `allow_only` for `{}` with `{added}`",
                old_r.from
            ));
        }
    }
}
