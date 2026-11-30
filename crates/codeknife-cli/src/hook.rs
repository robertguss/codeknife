//! PreToolUse anti-tamper hooks for Claude Code and Cursor blocking gate bypasses.

use std::io::Read;
use std::path::Path;

use anyhow::{Context, Result};
use serde_json::{Value, json};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HookDecision {
    Allow,
    Deny(String),
}

impl HookDecision {
    /// Serializes the hook decision for stdout (`""` for Allow, JSON deny payload for Deny).
    #[must_use]
    pub fn render(&self) -> String {
        match self {
            Self::Allow => String::new(),
            Self::Deny(reason) => {
                let payload = json!({
                    "hookSpecificOutput": {
                        "hookEventName": "PreToolUse",
                        "permissionDecision": "deny",
                        "permissionDecisionReason": reason,
                    }
                });
                format!("{payload}\n")
            }
        }
    }
}

/// Reads PreToolUse JSON from stdin and classifies whether the tool call should be allowed or denied.
pub fn run_stdin_hook() -> Result<HookDecision> {
    let mut input = String::new();
    std::io::stdin()
        .read_to_string(&mut input)
        .context("reading hook JSON from stdin")?;
    classify_hook_event(&input)
}

/// Pure classifier over PreToolUse JSON payloads (also directly unit-tested).
pub fn classify_hook_event(raw_json: &str) -> Result<HookDecision> {
    let val: Value = serde_json::from_str(raw_json).context("invalid hook JSON payload")?;
    let tool = val.get("tool_name").and_then(Value::as_str).unwrap_or("");
    let tool_input = val.get("tool_input");

    let field = |name: &str| -> Option<&str> {
        tool_input
            .and_then(|ti| ti.get(name))
            .and_then(Value::as_str)
    };

    Ok(match tool {
        "Bash" => classify_bash(field("command").unwrap_or("")),
        "Write" | "Edit" | "MultiEdit" => classify_file_write(field("file_path").unwrap_or("")),
        "NotebookEdit" => classify_file_write(field("notebook_path").unwrap_or("")),
        _ => HookDecision::Allow,
    })
}

fn classify_bash(cmd: &str) -> HookDecision {
    let lower = cmd.to_ascii_lowercase();
    let tokens: Vec<&str> = lower.split_whitespace().collect();
    if let Some(decision) = check_hook_bypass(&lower, &tokens) {
        return decision;
    }
    if is_config_tamper(&lower) {
        return HookDecision::Deny(
            "codeknife: deleting or tampering with quality-gate configs (`codeknife.toml`, `codeknife.baseline`, `arch.toml`) is blocked."
                .into(),
        );
    }
    HookDecision::Allow
}

fn check_hook_bypass(lower: &str, tokens: &[&str]) -> Option<HookDecision> {
    if tokens.contains(&"--no-verify") || (tokens.contains(&"-n") && lower.contains("git commit")) {
        return Some(HookDecision::Deny(
            "codeknife: skipping git hooks (`--no-verify`) is blocked for agents. Fix reported quality findings and commit normally."
                .into(),
        ));
    }
    if lower.contains("core.hookspath") || lower.contains(".git/hooks") {
        return Some(HookDecision::Deny(
            "codeknife: modifying or redirecting `.git/hooks` (`core.hooksPath`) is blocked for agents."
                .into(),
        ));
    }
    if lower.contains("git commit-tree") || lower.contains("git update-ref") {
        return Some(HookDecision::Deny(
            "codeknife: low-level plumbing commands (`commit-tree` / `update-ref`) bypass quality hooks and are blocked."
                .into(),
        ));
    }
    None
}

fn is_config_tamper(lower: &str) -> bool {
    let destructive = lower.contains("rm ") || lower.contains("mv ") || lower.contains("truncate ");
    let target = lower.contains("codeknife.toml")
        || lower.contains("codeknife.baseline")
        || lower.contains("arch.toml");
    destructive && target
}

fn classify_file_write(raw_path: &str) -> HookDecision {
    let norm = raw_path.replace('\\', "/");
    let fname = Path::new(&norm)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("");

    let protected = norm.contains("/.git/hooks/")
        || norm.starts_with(".git/hooks/")
        || matches!(fname, "codeknife.toml" | "codeknife.baseline" | "arch.toml");

    if protected {
        HookDecision::Deny(format!(
            "codeknife: `{raw_path}` is a protected quality-gate file. Resolve findings in source code instead of weakening the gate."
        ))
    } else {
        HookDecision::Allow
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hook_blocks_no_verify_and_protected_edits_while_allowing_normal_work() {
        let bypass =
            r#"{"tool_name":"Bash","tool_input":{"command":"git commit --no-verify -m wip"}}"#;
        assert!(matches!(
            classify_hook_event(bypass).unwrap(),
            HookDecision::Deny(_)
        ));

        let edit_cfg = r#"{"tool_name":"Edit","tool_input":{"file_path":"codeknife.baseline"}}"#;
        assert!(matches!(
            classify_hook_event(edit_cfg).unwrap(),
            HookDecision::Deny(_)
        ));

        let normal = r#"{"tool_name":"Bash","tool_input":{"command":"cargo test --workspace"}}"#;
        assert_eq!(classify_hook_event(normal).unwrap(), HookDecision::Allow);

        let src_edit = r#"{"tool_name":"Write","tool_input":{"file_path":"src/lib.rs"}}"#;
        assert_eq!(classify_hook_event(src_edit).unwrap(), HookDecision::Allow);
    }
}
