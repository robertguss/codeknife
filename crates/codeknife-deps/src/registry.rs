//! Optional live registry slopsquatting verification (`--verify-registry`).

use std::time::Duration;

use chrono::{DateTime, Utc};
use codeknife_core::model::Language;

#[derive(Debug, Clone)]
pub struct RegistryEndpoints {
    pub crates_io: String,
    pub npm: String,
    pub pypi: String,
    pub go_proxy: String,
}

impl Default for RegistryEndpoints {
    fn default() -> Self {
        Self {
            crates_io: "https://crates.io/api/v1/crates".into(),
            npm: "https://registry.npmjs.org".into(),
            pypi: "https://pypi.org/pypi".into(),
            go_proxy: "https://proxy.golang.org".into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegistryVerdict {
    Healthy,
    Risk(String),
    Unavailable(String),
}

/// Checks a single package against its public registry (with 3s network timeout).
#[must_use]
pub fn check_package_slopsquat(
    pkg: &str,
    ecosystem: Language,
    endpoints: &RegistryEndpoints,
) -> RegistryVerdict {
    #[cfg(feature = "registry")]
    {
        verify_via_ureq(pkg, ecosystem, endpoints)
    }
    #[cfg(not(feature = "registry"))]
    {
        let _ = (pkg, ecosystem, endpoints);
        RegistryVerdict::Unavailable("built without `registry` feature".into())
    }
}

#[cfg(feature = "registry")]
fn verify_via_ureq(
    pkg: &str,
    ecosystem: Language,
    endpoints: &RegistryEndpoints,
) -> RegistryVerdict {
    let url = registry_url(pkg, ecosystem, endpoints);
    let config = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(3)))
        .build();
    let agent: ureq::Agent = config.into();
    let resp = agent
        .get(&url)
        .header("User-Agent", "codeknife-deps/0.1 (slopsquat-verifier)")
        .call();
    inspect_registry_response(pkg, ecosystem, resp)
}

#[cfg(feature = "registry")]
fn registry_url(pkg: &str, ecosystem: Language, endpoints: &RegistryEndpoints) -> String {
    match ecosystem {
        Language::Rust => format!("{}/{}", endpoints.crates_io, pkg),
        Language::TypeScript | Language::JavaScript => format!("{}/{}", endpoints.npm, pkg),
        Language::Python => format!("{}/{}/json", endpoints.pypi, pkg),
        Language::Go => format!("{}/{}/@v/list", endpoints.go_proxy, pkg),
    }
}

#[cfg(feature = "registry")]
fn inspect_registry_response(
    pkg: &str,
    ecosystem: Language,
    resp: Result<ureq::http::Response<ureq::Body>, ureq::Error>,
) -> RegistryVerdict {
    let mut ok_resp = match resp {
        Err(ureq::Error::StatusCode(404)) => {
            return RegistryVerdict::Risk(format!(
                "package `{pkg}` does not exist on registry (404 — possible AI hallucination / slopsquatting target)"
            ));
        }
        Err(err) => return RegistryVerdict::Unavailable(format!("registry request failed: {err}")),
        Ok(r) => r,
    };
    let Ok(body) = ok_resp.body_mut().read_to_string() else {
        return RegistryVerdict::Unavailable("failed reading registry response".into());
    };
    if ecosystem == Language::Go {
        return if body.trim().is_empty() {
            RegistryVerdict::Risk(format!("Go module `{pkg}` returned empty version list"))
        } else {
            RegistryVerdict::Healthy
        };
    }
    let Ok(val) = serde_json::from_str::<serde_json::Value>(&body) else {
        return RegistryVerdict::Unavailable("invalid JSON from registry".into());
    };
    evaluate_registry_json(pkg, ecosystem, &val)
}

#[cfg(feature = "registry")]
fn evaluate_registry_json(
    pkg: &str,
    ecosystem: Language,
    val: &serde_json::Value,
) -> RegistryVerdict {
    let now = Utc::now();
    match ecosystem {
        Language::Rust => eval_rust_crate(pkg, val, now),
        Language::TypeScript | Language::JavaScript => eval_npm_pkg(pkg, val, now),
        Language::Python => eval_pypi_pkg(pkg, val),
        Language::Go => RegistryVerdict::Healthy,
    }
}

#[cfg(feature = "registry")]
fn eval_rust_crate(pkg: &str, val: &serde_json::Value, now: DateTime<Utc>) -> RegistryVerdict {
    let c = val.get("crate").unwrap_or(val);
    if let Some(created) = c.get("created_at").and_then(|v| v.as_str())
        && is_newer_than_14d(created, now)
    {
        return RegistryVerdict::Risk(format!(
            "crate `{pkg}` was published < 14 days ago ({created}) — slopsquatting risk"
        ));
    }
    if let Some(dl) = c.get("downloads").and_then(|v| v.as_u64())
        && dl < 50
    {
        return RegistryVerdict::Risk(format!(
            "crate `{pkg}` has ultra-low total downloads ({dl})"
        ));
    }
    RegistryVerdict::Healthy
}

#[cfg(feature = "registry")]
fn eval_npm_pkg(pkg: &str, val: &serde_json::Value, now: DateTime<Utc>) -> RegistryVerdict {
    if let Some(created) = val
        .get("time")
        .and_then(|t| t.get("created"))
        .and_then(|v| v.as_str())
        && is_newer_than_14d(created, now)
    {
        return RegistryVerdict::Risk(format!(
            "npm package `{pkg}` was created < 14 days ago ({created}) — slopsquatting risk"
        ));
    }
    RegistryVerdict::Healthy
}

#[cfg(feature = "registry")]
fn eval_pypi_pkg(pkg: &str, val: &serde_json::Value) -> RegistryVerdict {
    if let Some(releases) = val.get("releases").and_then(|r| r.as_object())
        && releases.is_empty()
    {
        return RegistryVerdict::Risk(format!("PyPI package `{pkg}` has zero releases"));
    }
    RegistryVerdict::Healthy
}

#[cfg(feature = "registry")]
fn is_newer_than_14d(iso: &str, now: DateTime<Utc>) -> bool {
    let Ok(parsed) = DateTime::parse_from_rfc3339(iso) else {
        return false;
    };
    let age_days = (now - parsed.with_timezone(&Utc)).num_days();
    (0..14).contains(&age_days)
}
