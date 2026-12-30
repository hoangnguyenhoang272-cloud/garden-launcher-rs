//! Global runtime bilingual localization engine (English default + Vietnamese).
//! Mirrors `ModGarden/Localization.m` with atomic lock-free reads and `.garden/sdv_lang.cfg` persistence.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use crate::error::Result;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Language {
    En,
    Vi,
}

impl Language {
    pub fn from_code(code: &str) -> Self {
        match code.trim().to_ascii_lowercase().as_str() {
            "vi" | "vn" | "vi-vn" => Language::Vi,
            _ => Language::En,
        }
    }

    pub fn as_code(self) -> &'static str {
        match self {
            Language::En => "en",
            Language::Vi => "vi",
        }
    }
}

static LANG_IS_VI: AtomicBool = AtomicBool::new(false);
static LANG_LOADED: AtomicBool = AtomicBool::new(false);

/// Returns `<docs_path>/.garden/sdv_lang.cfg`.
pub fn lang_config_path(docs_path: &Path) -> PathBuf {
    docs_path.join(".garden").join("sdv_lang.cfg")
}

/// Loads persisted language preference from `<docs_path>/.garden/sdv_lang.cfg`.
pub fn load_language(docs_path: &Path) -> Language {
    let cfg = lang_config_path(docs_path);
    if let Ok(raw) = fs::read_to_string(&cfg) {
        let lang = Language::from_code(&raw);
        LANG_IS_VI.store(lang == Language::Vi, Ordering::Release);
        LANG_LOADED.store(true, Ordering::Release);
        return lang;
    }
    LANG_LOADED.store(true, Ordering::Release);
    current_language()
}

/// Returns true if `<docs_path>/.garden/sdv_lang.cfg` does not yet exist.
pub fn needs_first_launch_picker(docs_path: &Path) -> bool {
    !lang_config_path(docs_path).is_file()
}

/// Sets the active language in memory and persists it to `<docs_path>/.garden/sdv_lang.cfg`.
pub fn set_language(lang: Language, docs_path: Option<&Path>) -> Result<()> {
    LANG_IS_VI.store(lang == Language::Vi, Ordering::Release);
    LANG_LOADED.store(true, Ordering::Release);
    if let Some(docs) = docs_path {
        let cfg = lang_config_path(docs);
        if let Some(parent) = cfg.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(cfg, lang.as_code())?;
    }
    Ok(())
}

#[inline]
pub fn is_vietnamese() -> bool {
    LANG_IS_VI.load(Ordering::Acquire)
}

#[inline]
pub fn current_language() -> Language {
    if is_vietnamese() {
        Language::Vi
    } else {
        Language::En
    }
}

/// Zero-overhead runtime bilingual selector (mirrors `SDVL(en, vi)`).
#[inline]
pub fn tr<'a>(en: &'a str, vi: &'a str) -> &'a str {
    if is_vietnamese() {
        if vi.is_empty() { en } else { vi }
    } else if en.is_empty() {
        vi
    } else {
        en
    }
}
