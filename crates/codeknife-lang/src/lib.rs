//! Polyglot Tree-sitter language adapters for CodeKnife (Rust, TypeScript/JS, Python, Go).

pub mod adapter;
pub mod common;
pub mod go_lang;
pub mod python;
pub mod rust_lang;
pub mod shared_extract;
pub mod typescript;

use codeknife_core::model::Language;

pub use adapter::{
    LanguageAdapter, MutationOp, MutationSite, TestCommandSpec, build_code_model,
    build_code_model_for_files,
};
pub use common::{parse_source, ts_language};

/// Returns the Tier-1 `LanguageAdapter` implementation for `lang`.
#[must_use]
pub fn adapter_for(lang: Language) -> Box<dyn LanguageAdapter> {
    match lang {
        Language::Rust => Box::new(rust_lang::RustAdapter),
        Language::TypeScript => Box::new(typescript::TypeScriptAdapter {
            language: Language::TypeScript,
        }),
        Language::JavaScript => Box::new(typescript::TypeScriptAdapter {
            language: Language::JavaScript,
        }),
        Language::Python => Box::new(python::PythonAdapter),
        Language::Go => Box::new(go_lang::GoAdapter),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use codeknife_core::config::Config;
    use codeknife_core::model::ItemKind;
    use tempfile::TempDir;

    #[test]
    fn builds_polyglot_code_model_across_all_four_languages() {
        let dir = TempDir::new().unwrap();
        let root = dir.path();

        // Rust package
        std::fs::create_dir_all(root.join("rs/src")).unwrap();
        std::fs::write(
            root.join("rs/Cargo.toml"),
            "[package]\nname = \"demo\"\nversion = \"0.1.0\"\n",
        )
        .unwrap();
        std::fs::write(
            root.join("rs/src/lib.rs"),
            "pub mod sub;\npub struct Boxed { pub count: usize }\nimpl Boxed { pub fn get_count(&self) -> usize { self.count } }\n#[test]\nfn check_it() { assert_eq!(1, 1); }\n",
        )
        .unwrap();
        std::fs::write(
            root.join("rs/src/sub.rs"),
            "use crate::Boxed;\npub fn peek(b: &Boxed) -> usize { if b.get_count() > 0 { return b.count; } 0 }\n",
        )
        .unwrap();

        // TypeScript
        std::fs::create_dir_all(root.join("web/src")).unwrap();
        std::fs::write(
            root.join("web/package.json"),
            r#"{"name":"web","main":"src/index.ts"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("web/src/index.ts"),
            "import { helper } from './util';\nexport function run(flag: boolean): number { return flag ? helper(1) : 0; }\n",
        )
        .unwrap();
        std::fs::write(
            root.join("web/src/util.ts"),
            "export function helper(x: number): number { return x + 1; }\n",
        )
        .unwrap();

        // Python
        std::fs::create_dir_all(root.join("py/app")).unwrap();
        std::fs::write(
            root.join("py/pyproject.toml"),
            "[project]\nname = \"pyapp\"\n",
        )
        .unwrap();
        std::fs::write(root.join("py/app/__init__.py"), "").unwrap();
        std::fs::write(
            root.join("py/app/calc.py"),
            "# step 1\ndef compute(x: int) -> int:\n    if x > 0:\n        return x\n    return 0\n",
        )
        .unwrap();
        std::fs::write(
            root.join("py/app/test_calc.py"),
            "def test_compute():\n    compute(5)\n",
        )
        .unwrap();

        // Go
        std::fs::create_dir_all(root.join("gosvc/pkg")).unwrap();
        std::fs::write(root.join("gosvc/go.mod"), "module example.com/gosvc\n").unwrap();
        std::fs::write(
            root.join("gosvc/pkg/svc.go"),
            "package pkg\ntype Store struct { count int }\nfunc (s *Store) Count() int { return s.count }\n",
        )
        .unwrap();

        let model = build_code_model(root, &Config::default()).unwrap();
        assert!(model.files.len() >= 6);
        assert!(
            model
                .items
                .iter()
                .any(|i| i.name == "Boxed" && i.kind == ItemKind::Struct)
        );
        assert!(
            model
                .items
                .iter()
                .any(|i| i.name == "run" && i.kind == ItemKind::Function)
        );
        assert!(
            model
                .items
                .iter()
                .any(|i| i.name == "compute" && i.metrics.cyclomatic >= 2)
        );
        assert!(
            model
                .items
                .iter()
                .any(|i| i.name == "Count" && i.owner_name.as_deref() == Some("Store"))
        );
        assert!(
            !model.wrappers.is_empty(),
            "should detect field accessor wrappers"
        );
        assert!(!model.imports.is_empty(), "should resolve internal imports");
        assert_eq!(
            model.tests.len(),
            2,
            "Rust #[test] and Python test_compute()"
        );

        // Verify mutation sites extracted cleanly for non-test file
        let py_file = model
            .files
            .iter()
            .find(|f| f.path.ends_with("calc.py"))
            .unwrap();
        let tree = parse_source(Language::Python, &py_file.path, &py_file.source).unwrap();
        let sites = adapter_for(Language::Python).mutation_sites(py_file, &tree, &model.items);
        assert!(!sites.is_empty(), "should find mutation sites in calc.py");
    }
}
