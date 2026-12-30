//! C FFI surface for iOS Objective-C / SwiftUI bridge (`ios/include/garden_core.h`).
//! Every returned `*mut c_char` must be freed by the caller via `garden_free_string`.

use std::collections::BTreeMap;
use std::ffi::{c_char, c_int, CStr, CString};
use std::path::Path;

use crate::config::{PerfConfig, UiConfig};
use crate::history::HistoryManager;
use crate::json::JsonValue;
use crate::localization::{current_language, load_language, set_language, Language};
use crate::mods::{
    diagnose_mods, fix_apfs_case_sensitivity, install_mod_zip, scan_mods, set_mod_enabled,
    ModProfiles,
};
use crate::network::probe_local_network;
use crate::ram::{reset_peak, sample_ram, RamSnapshot};
use crate::saves::{export_save_zip, import_save_zip, list_saves};

unsafe fn cstr_to_str<'a>(ptr: *const c_char) -> Option<&'a str> {
    if ptr.is_null() {
        return None;
    }
    CStr::from_ptr(ptr).to_str().ok()
}

fn into_c_string(s: String) -> *mut c_char {
    CString::new(s.replace('\0', " "))
        .unwrap_or_else(|_| CString::new("").unwrap())
        .into_raw()
}

fn json_ok(payload: JsonValue) -> *mut c_char {
    let mut root = BTreeMap::new();
    root.insert("ok".into(), JsonValue::Bool(true));
    root.insert("data".into(), payload);
    into_c_string(JsonValue::Object(root).to_json_string())
}

fn json_err(msg: impl ToString) -> *mut c_char {
    let mut root = BTreeMap::new();
    root.insert("ok".into(), JsonValue::Bool(false));
    root.insert("error".into(), JsonValue::String(msg.to_string()));
    into_c_string(JsonValue::Object(root).to_json_string())
}

/// Frees a UTF-8 C string allocated by any `garden_*` FFI function.
#[no_mangle]
pub unsafe extern "C" fn garden_free_string(ptr: *mut c_char) {
    if !ptr.is_null() {
        drop(CString::from_raw(ptr));
    }
}

/// Returns the Rust core version string (caller must free via `garden_free_string`).
#[no_mangle]
pub extern "C" fn garden_core_version() -> *mut c_char {
    into_c_string(env!("CARGO_PKG_VERSION").to_string())
}

// ---- Localization ----

#[no_mangle]
pub unsafe extern "C" fn garden_lang_load(docs_path: *const c_char) -> *mut c_char {
    let Some(docs) = cstr_to_str(docs_path) else {
        return into_c_string(current_language().as_code().to_string());
    };
    let lang = load_language(Path::new(docs));
    into_c_string(lang.as_code().to_string())
}

#[no_mangle]
pub unsafe extern "C" fn garden_lang_set(
    lang_code: *const c_char,
    docs_path: *const c_char,
) -> c_int {
    let Some(code) = cstr_to_str(lang_code) else {
        return -1;
    };
    let docs = cstr_to_str(docs_path).map(Path::new);
    match set_language(Language::from_code(code), docs) {
        Ok(()) => 0,
        Err(_) => -1,
    }
}

// ---- RAM Monitor ----

#[no_mangle]
pub extern "C" fn garden_ram_sample() -> RamSnapshot {
    sample_ram()
}

#[no_mangle]
pub extern "C" fn garden_ram_reset_peak() {
    reset_peak();
}

// ---- Config ----

#[no_mangle]
pub unsafe extern "C" fn garden_uiconfig_load_json(docs_path: *const c_char) -> *mut c_char {
    let Some(docs) = cstr_to_str(docs_path) else {
        return json_err("docs_path is NULL");
    };
    let cfg = UiConfig::load_from_documents(Path::new(docs));
    json_ok(cfg.to_json_value())
}

#[no_mangle]
pub unsafe extern "C" fn garden_perf_save(
    docs_path: *const c_char,
    render_mode: u8,
    trim_logs: bool,
) -> c_int {
    let Some(docs) = cstr_to_str(docs_path) else {
        return -1;
    };
    let cfg = PerfConfig {
        render_mode,
        trim_logs,
    };
    if cfg.save(Path::new(docs)).is_ok() { 0 } else { -1 }
}

// ---- LAN Co-op Probe ----

#[no_mangle]
pub unsafe extern "C" fn garden_network_probe_json(app_name: *const c_char) -> *mut c_char {
    let name = cstr_to_str(app_name).unwrap_or("Garden Launcher");
    let res = probe_local_network(name);
    let mut m = BTreeMap::new();
    m.insert("ready".into(), JsonValue::Bool(res.ready));
    m.insert("message".into(), JsonValue::String(res.message));
    m.insert(
        "interfaces".into(),
        JsonValue::Array(res.interfaces.iter().map(|i| i.to_json_value()).collect()),
    );
    json_ok(JsonValue::Object(m))
}

// ---- Mod Manager ----

#[no_mangle]
pub unsafe extern "C" fn garden_mods_scan_json(docs_path: *const c_char) -> *mut c_char {
    let Some(docs) = cstr_to_str(docs_path) else {
        return json_err("docs_path is NULL");
    };
    match scan_mods(Path::new(docs)) {
        Ok(mods) => {
            let diags = diagnose_mods(&mods);
            let mut m = BTreeMap::new();
            m.insert(
                "mods".into(),
                JsonValue::Array(mods.iter().map(|x| x.to_json_value()).collect()),
            );
            m.insert(
                "diagnostics".into(),
                JsonValue::Array(diags.iter().map(|d| d.to_json_value()).collect()),
            );
            json_ok(JsonValue::Object(m))
        }
        Err(e) => json_err(e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn garden_mods_install_zip_json(
    docs_path: *const c_char,
    zip_path: *const c_char,
    support_dir: *const c_char,
) -> *mut c_char {
    let (Some(docs), Some(zip)) = (cstr_to_str(docs_path), cstr_to_str(zip_path)) else {
        return json_err("docs_path or zip_path is NULL");
    };
    let hm = cstr_to_str(support_dir).map(|s| HistoryManager::new(Path::new(s), Path::new(docs)));
    match install_mod_zip(Path::new(docs), Path::new(zip), hm.as_ref()) {
        Ok(installed) => json_ok(JsonValue::Array(
            installed.iter().map(|m| m.to_json_value()).collect(),
        )),
        Err(e) => json_err(e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn garden_mods_set_enabled(
    mod_path: *const c_char,
    enabled: bool,
) -> *mut c_char {
    let Some(p) = cstr_to_str(mod_path) else {
        return json_err("mod_path is NULL");
    };
    match set_mod_enabled(Path::new(p), enabled) {
        Ok(new_path) => json_ok(JsonValue::String(new_path.to_string_lossy().into_owned())),
        Err(e) => json_err(e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn garden_mods_fix_apfs(docs_path: *const c_char) -> c_int {
    let Some(docs) = cstr_to_str(docs_path) else {
        return -1;
    };
    match fix_apfs_case_sensitivity(&Path::new(docs).join("Mods")) {
        Ok(n) => n as c_int,
        Err(_) => -1,
    }
}

#[no_mangle]
pub unsafe extern "C" fn garden_profiles_apply_json(
    docs_path: *const c_char,
    profile_name: *const c_char,
) -> *mut c_char {
    let (Some(docs), Some(name)) = (cstr_to_str(docs_path), cstr_to_str(profile_name)) else {
        return json_err("docs_path or profile_name is NULL");
    };
    let profiles = ModProfiles::load(Path::new(docs));
    match profiles.apply(Path::new(docs), name) {
        Ok(changed) => json_ok(JsonValue::Number(changed as f64)),
        Err(e) => json_err(e),
    }
}

// ---- Save Manager ----

#[no_mangle]
pub unsafe extern "C" fn garden_saves_list_json(docs_path: *const c_char) -> *mut c_char {
    let Some(docs) = cstr_to_str(docs_path) else {
        return json_err("docs_path is NULL");
    };
    match list_saves(Path::new(docs)) {
        Ok(saves) => json_ok(JsonValue::Array(
            saves.iter().map(|s| s.to_json_value()).collect(),
        )),
        Err(e) => json_err(e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn garden_saves_import_zip_json(
    docs_path: *const c_char,
    zip_path: *const c_char,
) -> *mut c_char {
    let (Some(docs), Some(zip)) = (cstr_to_str(docs_path), cstr_to_str(zip_path)) else {
        return json_err("docs_path or zip_path is NULL");
    };
    match import_save_zip(Path::new(docs), Path::new(zip)) {
        Ok(meta) => json_ok(meta.to_json_value()),
        Err(e) => json_err(e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn garden_saves_export_zip_json(
    docs_path: *const c_char,
    folder_name: *const c_char,
    out_zip: *const c_char,
) -> *mut c_char {
    let (Some(docs), Some(folder), Some(out)) = (
        cstr_to_str(docs_path),
        cstr_to_str(folder_name),
        cstr_to_str(out_zip),
    ) else {
        return json_err("NULL argument");
    };
    match export_save_zip(Path::new(docs), folder, Path::new(out)) {
        Ok(count) => json_ok(JsonValue::Number(count as f64)),
        Err(e) => json_err(e),
    }
}

// ---- History Undo ----

#[no_mangle]
pub unsafe extern "C" fn garden_history_undo_json(
    support_dir: *const c_char,
    docs_path: *const c_char,
    force_best_effort: bool,
) -> *mut c_char {
    let (Some(sup), Some(docs)) = (cstr_to_str(support_dir), cstr_to_str(docs_path)) else {
        return json_err("NULL argument");
    };
    let hm = HistoryManager::new(Path::new(sup), Path::new(docs));
    match hm.undo_latest(force_best_effort) {
        Ok(restored) => json_ok(JsonValue::Number(restored as f64)),
        Err(e) => json_err(e),
    }
}
