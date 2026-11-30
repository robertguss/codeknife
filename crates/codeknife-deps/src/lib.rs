//! Blade 11: Manifest/Lockfile dependency bloat & opt-in registry slopsquatting verifier.

mod builtins;
mod lockfiles;
pub mod manifests;
pub mod registry;
mod scan;

use std::collections::BTreeSet;

use anyhow::Result;
use codeknife_core::finding::Finding;
use codeknife_core::model::CodeModel;

use crate::manifests::collect_manifests;
use crate::registry::RegistryEndpoints;
use crate::scan::DepsScanner;

#[derive(Debug, Clone, Default)]
pub struct DepsOptions {
    pub verify_registry: bool,
    pub endpoints: RegistryEndpoints,
}

#[derive(Debug, Clone, Default)]
pub struct DepsResult {
    pub findings: Vec<Finding>,
    pub notes: Vec<String>,
}

/// Analyzes declared vs imported dependencies, lockfile major duplicates, and optional registry health.
pub fn analyze(
    model: &CodeModel,
    changed_files: Option<&BTreeSet<String>>,
    opts: &DepsOptions,
) -> Result<DepsResult> {
    let inv = collect_manifests(&model.root);
    Ok(DepsScanner::new(model, changed_files, &inv).run(opts))
}

#[cfg(test)]
mod tests {
    use super::*;
    use codeknife_core::config::Config;
    use codeknife_lang::build_code_model;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use tempfile::TempDir;

    fn spawn_mock_registry() -> std::net::SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            for _ in 0..2 {
                if let Ok((mut stream, _)) = listener.accept() {
                    let mut buf = [0u8; 1024];
                    let _ = stream.read(&mut buf);
                    let req = String::from_utf8_lossy(&buf);
                    let resp = if req.contains("phantom-hallucinated-pkg") {
                        "HTTP/1.1 404 Not Found\r\nContent-Length: 2\r\n\r\n{}"
                    } else {
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 55\r\n\r\n{\"crate\":{\"created_at\":\"2020-01-01T00:00:00Z\",\"downloads\":5000}}"
                    };
                    let _ = stream.write_all(resp.as_bytes());
                }
            }
        });
        addr
    }

    #[test]
    fn detects_unused_phantom_and_slopsquat_404_against_mock_registry() {
        let addr = spawn_mock_registry();

        let dir = TempDir::new().unwrap();
        std::fs::create_dir_all(dir.path().join("src")).unwrap();
        std::fs::write(
            dir.path().join("Cargo.toml"),
            "[package]\nname=\"demo\"\nversion=\"0.1.0\"\n\n[dependencies]\nphantom-hallucinated-pkg = \"0.1\"\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("src/main.rs"),
            "use undeclared_ghost::run;\nfn main() { run(); }\n",
        )
        .unwrap();

        let model = build_code_model(dir.path(), &Config::default()).unwrap();
        let base = format!("http://{addr}");
        let res = analyze(
            &model,
            None,
            &DepsOptions {
                verify_registry: true,
                endpoints: RegistryEndpoints {
                    crates_io: base.clone(),
                    npm: base.clone(),
                    pypi: base.clone(),
                    go_proxy: base,
                },
            },
        )
        .unwrap();

        assert!(res.findings.iter().any(|f| f.rule == "CK_DEP_UNUSED"));
        assert!(res.findings.iter().any(|f| f.rule == "CK_DEP_PHANTOM"));
        assert!(
            res.findings
                .iter()
                .any(|f| f.rule == "CK_DEP_SLOPSQUAT_RISK")
        );
    }

    #[test]
    fn recognizes_go_subpackages_python_stdlib_aliases_and_rust_workspace_paths() {
        let dir = TempDir::new().unwrap();
        let root = dir.path();

        std::fs::create_dir_all(root.join("goapp/internal/auth")).unwrap();
        std::fs::write(
            root.join("goapp/go.mod"),
            "module example.com/myservice\ngo 1.22\nrequire golang.org/x/crypto v0.20.0\n",
        )
        .unwrap();
        std::fs::write(
            root.join("goapp/internal/auth/hash.go"),
            "package auth\nimport (\n\t\"crypto/sha256\"\n\t\"golang.org/x/crypto/argon2\"\n)\nfunc Sum() { _ = sha256.New(); _ = argon2.IDKey }\n",
        )
        .unwrap();

        std::fs::create_dir_all(root.join("pyapp/src/mytool")).unwrap();
        std::fs::write(
            root.join("pyapp/pyproject.toml"),
            "[project]\nname = \"my-tool\"\ndependencies = [\"pyyaml>=6.0\"]\n",
        )
        .unwrap();
        std::fs::write(
            root.join("pyapp/src/mytool/main.py"),
            "import calendar\nimport yaml\nimport my_tool\ndef f(): return calendar.isleap(2024)\n",
        )
        .unwrap();

        std::fs::create_dir_all(root.join("rsws/core/src")).unwrap();
        std::fs::create_dir_all(root.join("rsws/cli/src")).unwrap();
        std::fs::write(
            root.join("rsws/Cargo.toml"),
            "[workspace]\nmembers = [\"core\", \"cli\"]\n[workspace.dependencies]\ntoml = \"0.8\"\n",
        )
        .unwrap();
        std::fs::write(
            root.join("rsws/core/Cargo.toml"),
            "[package]\nname = \"ws-core\"\nversion = \"0.1.0\"\n",
        )
        .unwrap();
        std::fs::write(
            root.join("rsws/core/src/lib.rs"),
            "pub fn ok() -> bool { true }\n",
        )
        .unwrap();
        std::fs::write(
            root.join("rsws/cli/Cargo.toml"),
            "[package]\nname = \"ws-cli\"\nversion = \"0.1.0\"\n[dependencies]\nws-core = { path = \"../core\" }\ntoml = { workspace = true }\n",
        )
        .unwrap();
        std::fs::write(
            root.join("rsws/cli/src/main.rs"),
            "use ws_core::ok;\nfn main() { let _ = toml::Value::Boolean(ok()); }\n",
        )
        .unwrap();

        let model = build_code_model(root, &Config::default()).unwrap();
        let res = analyze(&model, None, &DepsOptions::default()).unwrap();
        assert!(
            res.findings.is_empty(),
            "expected zero false positives across go/python/rust deps, got: {:?}",
            res.findings
        );
    }
}
