//! Polyglot Tree-sitter language adapters for CodeKnife (Rust, TypeScript/JS, Python, Go).

pub mod adapter;
mod builder;
pub mod cache;
pub mod comments_extract;
pub mod common;
pub mod complexity;
pub mod go_lang;
pub mod mutants_extract;
pub mod python;
mod registry;
pub mod resolve;
pub mod rust_lang;
pub mod shared_extract;
pub mod test_extract;
pub mod types;
pub mod typescript;

pub use adapter::{
    LanguageAdapter, MutationOp, MutationSite, TestCommandSpec, build_code_model,
    build_code_model_for_files, build_code_model_with_cache,
};
pub use common::{parse_source, ts_language};
pub use registry::adapter_for;

#[cfg(test)]
mod tests {
    use super::*;
    use codeknife_core::config::Config;
    use codeknife_core::model::{ItemKind, Language};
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

    #[test]
    fn resolves_tsconfig_barrels_rust_braced_aliases_go_grouped_params_and_python_relatives() {
        let dir = TempDir::new().unwrap();
        let root = dir.path();

        // Rust: braced aliases, pub(crate) use, #[cfg(test)] mod
        std::fs::create_dir_all(root.join("rs/src")).unwrap();
        std::fs::write(
            root.join("rs/Cargo.toml"),
            "[package]\nname = \"rpkg\"\nversion = \"0.1.0\"\n",
        )
        .unwrap();
        std::fs::write(
            root.join("rs/src/util.rs"),
            "pub fn alpha() -> i32 { 1 }\npub fn beta() -> i32 { 2 }\n",
        )
        .unwrap();
        std::fs::write(
            root.join("rs/src/lib.rs"),
            "pub mod util;\npub(crate) use util::{alpha, beta as b_alias};\n#[cfg(test)]\nmod tests {\n  use nonexistent_test_helper::x;\n}\n",
        )
        .unwrap();

        // TypeScript: JSONC tsconfig with /* inside "@/*", barrel re-export, private members, .mts
        std::fs::create_dir_all(root.join("ts/src/sub")).unwrap();
        std::fs::write(root.join("ts/package.json"), r#"{"name":"web"}"#).unwrap();
        std::fs::write(
            root.join("ts/tsconfig.json"),
            "{\n  // alias config\n  \"compilerOptions\": {\n    \"baseUrl\": \".\",\n    \"paths\": { \"@/*\": [\"src/*\"] }\n  },\n}\n",
        )
        .unwrap();
        std::fs::write(
            root.join("ts/src/sub/core.mts"),
            "export class Vault { private secret: string = 'x'; #pin = 1; public open() { return this.secret; } }\n",
        )
        .unwrap();
        std::fs::write(
            root.join("ts/src/index.ts"),
            "export { Vault } from '@/sub/core';\n",
        )
        .unwrap();

        // Go: grouped params and constants
        std::fs::create_dir_all(root.join("go/pkg")).unwrap();
        std::fs::write(root.join("go/go.mod"), "module example.com/gp\n").unwrap();
        std::fs::write(
            root.join("go/pkg/math.go"),
            "package pkg\nconst MaxRetry = 3\nfunc Add3(a, b, c int) int { return a + b + c }\n",
        )
        .unwrap();

        // Python: from . import helpers (both __init__.py & submodule) + typed class fields
        std::fs::create_dir_all(root.join("py/app")).unwrap();
        std::fs::write(root.join("py/pyproject.toml"), "[project]\nname=\"py\"\n").unwrap();
        std::fs::write(root.join("py/app/__init__.py"), "from . import helpers\n").unwrap();
        std::fs::write(
            root.join("py/app/helpers.py"),
            "class Config:\n    retries: int = 3\n    _secret: str\n",
        )
        .unwrap();
        std::fs::write(root.join("py/app/use_it.py"), "from . import helpers\n").unwrap();

        let model = build_code_model(root, &Config::default()).unwrap();
        assert!(
            model.imports.iter().any(|e| {
                model.file(e.from_file).path == "ts/src/index.ts"
                    && model
                        .tree
                        .get(e.to_module)
                        .is_some_and(|n| n.qual_name == "ts/src/sub/core")
            }),
            "TS barrel re-export via tsconfig @/* should resolve to ts/src/sub/core, got: {:?}",
            model.imports
        );
        assert!(
            model.items.iter().any(|i| i.name == "secret"
                && i.visibility == codeknife_core::model::Visibility::Private),
            "TS private field must have Private visibility"
        );
        assert!(
            model
                .items
                .iter()
                .any(|i| i.name == "#pin"
                    && i.visibility == codeknife_core::model::Visibility::Private),
            "TS #private field must have Private visibility"
        );
        let add3 = model.items.iter().find(|i| i.name == "Add3").unwrap();
        assert_eq!(
            add3.params.len(),
            3,
            "Go grouped params should yield 3 params"
        );
        assert!(
            model
                .items
                .iter()
                .any(|i| i.name == "MaxRetry" && i.kind == ItemKind::Const)
        );
        assert!(
            model.imports.iter().any(|e| {
                model.file(e.from_file).path == "py/app/__init__.py"
                    && model
                        .tree
                        .get(e.to_module)
                        .is_some_and(|n| n.qual_name == "py.app.helpers")
            }),
            "Python __init__.py `from . import helpers` must resolve to py.app.helpers"
        );
        assert!(
            model.items.iter().any(|i| i.name == "retries"
                && i.kind == ItemKind::Field
                && i.owner_name.as_deref() == Some("Config")),
            "Python typed class field should be extracted"
        );
    }
}
