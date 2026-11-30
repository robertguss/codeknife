//! Registry mapping each `Language` variant to its stateless `LanguageAdapter`.

use codeknife_core::model::Language;

use crate::types::LanguageAdapter;
use crate::{go_lang, python, rust_lang, typescript};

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
