//! SMAPI Mod Manager: scanning, ZIP installation, profiles, APFS case-fix,
//! `config.json` editing, and dependency/conflict diagnostics.
//! Mirrors `ModGarden/Garden.m`.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::config::hidden_garden_dir;
use crate::error::{GardenError, Result};
use crate::history::HistoryManager;
use crate::json::{parse_json_bytes, JsonValue};
use crate::localization::tr;
use crate::zip_io::extract_zip_to_dir;

const MAX_MOD_SCAN_DEPTH: usize = 5;
static CASE_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModDependency {
    pub unique_id: String,
    pub is_required: bool,
    pub minimum_version: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModManifest {
    pub name: String,
    pub author: String,
    pub version: String,
    pub description: String,
    pub unique_id: String,
    pub entry_dll: Option<String>,
    pub content_pack_for: Option<String>,
    pub minimum_api_version: Option<String>,
    pub dependencies: Vec<ModDependency>,
}

#[derive(Debug, Clone)]
pub struct InstalledMod {
    pub folder_name: String,
    pub path: PathBuf,
    pub enabled: bool,
    pub has_config: bool,
    pub manifest: ModManifest,
}

impl InstalledMod {
    pub fn is_csharp_mod(&self) -> bool {
        self.manifest
            .entry_dll
            .as_deref()
            .map(|s| !s.trim().is_empty())
            .unwrap_or(false)
    }

    pub fn to_json_value(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("folderName".into(), JsonValue::String(self.folder_name.clone()));
        m.insert("path".into(), JsonValue::String(self.path.to_string_lossy().into_owned()));
        m.insert("enabled".into(), JsonValue::Bool(self.enabled));
        m.insert("hasConfig".into(), JsonValue::Bool(self.has_config));
        m.insert("isCSharp".into(), JsonValue::Bool(self.is_csharp_mod()));
        m.insert("name".into(), JsonValue::String(self.manifest.name.clone()));
        m.insert("author".into(), JsonValue::String(self.manifest.author.clone()));
        m.insert("version".into(), JsonValue::String(self.manifest.version.clone()));
        m.insert("description".into(), JsonValue::String(self.manifest.description.clone()));
        m.insert("uniqueId".into(), JsonValue::String(self.manifest.unique_id.clone()));
        if let Some(dll) = &self.manifest.entry_dll {
            m.insert("entryDll".into(), JsonValue::String(dll.clone()));
        }
        if let Some(cp) = &self.manifest.content_pack_for {
            m.insert("contentPackFor".into(), JsonValue::String(cp.clone()));
        }
        JsonValue::Object(m)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DiagnosticSeverity {
    Warning,
    Error,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModDiagnostic {
    pub severity: DiagnosticSeverity,
    pub mod_id: String,
    pub message: String,
}

impl ModDiagnostic {
    pub fn to_json_value(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert(
            "severity".into(),
            JsonValue::String(match self.severity {
                DiagnosticSeverity::Warning => "warning".into(),
                DiagnosticSeverity::Error => "error".into(),
            }),
        );
        m.insert("modId".into(), JsonValue::String(self.mod_id.clone()));
        m.insert("message".into(), JsonValue::String(self.message.clone()));
        JsonValue::Object(m)
    }
}

pub fn mods_dir(docs_path: &Path) -> PathBuf {
    docs_path.join("Mods")
}

/// Parses a SMAPI `manifest.json` (tolerates UTF-8 BOM, JSON5 comments, trailing commas, and casing).
pub fn parse_manifest_file(path: &Path) -> Result<ModManifest> {
    let raw = fs::read(path)?;
    let val = parse_json_bytes(&raw)?;

    let name = val
        .get_ci("Name")
        .and_then(|v| v.as_str())
        .unwrap_or("Unknown Mod")
        .trim()
        .to_string();
    let author = val
        .get_ci("Author")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    let version = val
        .get_ci("Version")
        .map(|v| match v {
            JsonValue::String(s) => s.clone(),
            JsonValue::Object(_) => {
                let maj = v.get_ci("MajorVersion").and_then(|n| n.as_i64()).unwrap_or(0);
                let min = v.get_ci("MinorVersion").and_then(|n| n.as_i64()).unwrap_or(0);
                let pat = v.get_ci("PatchVersion").and_then(|n| n.as_i64()).unwrap_or(0);
                format!("{maj}.{min}.{pat}")
            }
            _ => "0.0.0".to_string(),
        })
        .unwrap_or_else(|| "0.0.0".to_string());
    let description = val
        .get_ci("Description")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    let unique_id = val
        .get_ci("UniqueID")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    if unique_id.is_empty() {
        return Err(GardenError::InvalidFormat(format!(
            "Missing UniqueID in {}",
            path.display()
        )));
    }
    let entry_dll = val
        .get_ci("EntryDll")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let content_pack_for = val
        .get_ci("ContentPackFor")
        .and_then(|v| v.get_ci("UniqueID"))
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let minimum_api_version = val
        .get_ci("MinimumApiVersion")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let mut dependencies = Vec::new();
    if let Some(arr) = val.get_ci("Dependencies").and_then(|v| v.as_array()) {
        for dep in arr {
            if let Some(uid) = dep.get_ci("UniqueID").and_then(|v| v.as_str()) {
                let is_required = dep
                    .get_ci("IsRequired")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(true);
                let minimum_version = dep
                    .get_ci("MinimumVersion")
                    .and_then(|v| v.as_str())
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty());
                dependencies.push(ModDependency {
                    unique_id: uid.trim().to_string(),
                    is_required,
                    minimum_version,
                });
            }
        }
    }

    Ok(ModManifest {
        name,
        author,
        version,
        description,
        unique_id,
        entry_dll,
        content_pack_for,
        minimum_api_version,
        dependencies,
    })
}

fn is_skipped_mod_subdir(name_lower: &str) -> bool {
    matches!(
        name_lower,
        "assets" | "i18n" | ".git" | "__macosx" | "saveslots" | "screenshots" | "cache"
    )
}

fn is_protected_system_mod_folder(folder_name: &str) -> bool {
    let clean = folder_name.trim_start_matches('.');
    clean.eq_ignore_ascii_case("SDViOSTouchControls")
        || clean.eq_ignore_ascii_case("SDVMobileControls")
}

fn is_system_mod_id(unique_id_lower: &str) -> bool {
    unique_id_lower == "com.deadakj.sdviostouchcontrols"
        || unique_id_lower == "gardenlauncher.mobilecontrols"
}

/// Scans `<docs_path>/Mods` recursively for installed SMAPI mods.
pub fn scan_mods(docs_path: &Path) -> Result<Vec<InstalledMod>> {
    let root = mods_dir(docs_path);
    if !root.is_dir() {
        return Ok(Vec::new());
    }
    let mut found = Vec::new();
    scan_mods_recursive(&root, 0, false, &mut found)?;
    found.sort_by(|a, b| {
        a.manifest
            .name
            .to_ascii_lowercase()
            .cmp(&b.manifest.name.to_ascii_lowercase())
    });
    Ok(found)
}

fn find_file_ci(dir: &Path, target_lower: &str) -> Option<PathBuf> {
    let entries = fs::read_dir(dir).ok()?;
    for e in entries.flatten() {
        let Ok(ft) = e.file_type() else { continue };
        if !ft.is_file() {
            continue;
        }
        let name = e.file_name().to_string_lossy().to_ascii_lowercase();
        if name == target_lower {
            return Some(e.path());
        }
    }
    None
}

fn scan_mods_recursive(
    cur: &Path,
    depth: usize,
    inherited_disabled: bool,
    out: &mut Vec<InstalledMod>,
) -> Result<()> {
    for entry in fs::read_dir(cur)? {
        let entry = entry?;
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if !ft.is_dir() {
            continue;
        }
        let folder_name = entry.file_name().to_string_lossy().into_owned();
        let name_lo = folder_name.to_ascii_lowercase();
        if name_lo == "__macosx" || name_lo == ".git" {
            continue;
        }
        if depth > 0 && is_skipped_mod_subdir(&name_lo) {
            continue;
        }
        let path = entry.path();
        let is_disabled = inherited_disabled || folder_name.starts_with('.');

        // Single-pass directory inspection for manifest.json, config.json, content.json, and child dirs
        let Ok(rd) = fs::read_dir(&path) else {
            continue;
        };
        let mut manifest_path: Option<PathBuf> = None;
        let mut has_config = false;
        let mut has_content = false;
        let mut child_dirs: Vec<(String, PathBuf)> = Vec::new();

        for sub in rd.flatten() {
            let Ok(sft) = sub.file_type() else {
                continue;
            };
            let sname = sub.file_name().to_string_lossy().into_owned();
            let slo = sname.to_ascii_lowercase();
            if sft.is_file() {
                if slo == "manifest.json" && manifest_path.is_none() {
                    manifest_path = Some(sub.path());
                } else if slo == "config.json" {
                    has_config = true;
                } else if slo == "content.json" {
                    has_content = true;
                }
            } else if sft.is_dir() && !is_skipped_mod_subdir(&slo) {
                child_dirs.push((slo, sub.path()));
            }
        }

        if let Some(mpath) = manifest_path {
            if let Ok(manifest) = parse_manifest_file(&mpath) {
                out.push(InstalledMod {
                    folder_name,
                    path,
                    enabled: !is_disabled,
                    has_config,
                    manifest,
                });
                continue;
            }
        }

        // Recurse into nested modpack / sub-collection folders up to MAX_MOD_SCAN_DEPTH
        if depth + 1 < MAX_MOD_SCAN_DEPTH {
            for (child_lo, child_path) in child_dirs {
                if has_content && child_lo == "data" {
                    continue;
                }
                let child_disabled = is_disabled || child_lo.starts_with('.');
                scan_mod_dir_candidate(&child_path, depth + 1, child_disabled, out)?;
            }
        }
    }
    Ok(())
}

/// Inspects a single candidate subdirectory already discovered during a parent pass.
fn scan_mod_dir_candidate(
    path: &Path,
    depth: usize,
    is_disabled: bool,
    out: &mut Vec<InstalledMod>,
) -> Result<()> {
    let Ok(rd) = fs::read_dir(path) else {
        return Ok(());
    };
    let mut manifest_path: Option<PathBuf> = None;
    let mut has_config = false;
    let mut has_content = false;
    let mut child_dirs: Vec<(String, PathBuf)> = Vec::new();

    for sub in rd.flatten() {
        let Ok(sft) = sub.file_type() else {
            continue;
        };
        let sname = sub.file_name().to_string_lossy().into_owned();
        let slo = sname.to_ascii_lowercase();
        if sft.is_file() {
            if slo == "manifest.json" && manifest_path.is_none() {
                manifest_path = Some(sub.path());
            } else if slo == "config.json" {
                has_config = true;
            } else if slo == "content.json" {
                has_content = true;
            }
        } else if sft.is_dir() && !is_skipped_mod_subdir(&slo) {
            child_dirs.push((slo, sub.path()));
        }
    }

    if let Some(mpath) = manifest_path {
        if let Ok(manifest) = parse_manifest_file(&mpath) {
            let folder_name = path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            out.push(InstalledMod {
                folder_name,
                path: path.to_path_buf(),
                enabled: !is_disabled,
                has_config,
                manifest,
            });
            return Ok(());
        }
    }

    if depth + 1 < MAX_MOD_SCAN_DEPTH {
        for (child_lo, child_path) in child_dirs {
            if has_content && child_lo == "data" {
                continue;
            }
            let child_disabled = is_disabled || child_lo.starts_with('.');
            scan_mod_dir_candidate(&child_path, depth + 1, child_disabled, out)?;
        }
    }
    Ok(())
}

/// Toggles a mod folder between enabled (`MyMod`) and disabled (`.MyMod`, SMAPI convention).
pub fn set_mod_enabled(mod_path: &Path, enabled: bool) -> Result<PathBuf> {
    let parent = mod_path
        .parent()
        .ok_or_else(|| GardenError::InvalidPath("Mod folder has no parent".into()))?;
    let name = mod_path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| GardenError::InvalidPath("Invalid mod folder name".into()))?;
    let clean = name.trim_start_matches('.');
    let new_name = if enabled {
        clean.to_string()
    } else {
        format!(".{clean}")
    };
    let target = parent.join(new_name);
    if target != mod_path {
        if target.exists() {
            return Err(GardenError::InvalidPath(format!(
                "Target mod folder already exists: {}",
                target.display()
            )));
        }
        fs::rename(mod_path, &target)?;
    }
    Ok(target)
}

/// Safely deletes an installed mod folder inside `<docs_path>/Mods` along with any
/// opposite-state twin (`.Folder` / `Folder`) so future reinstalls never collide.
/// Refuses to delete protected system touch-control mods (`SDViOSTouchControls`, `SDVMobileControls`).
pub fn delete_mod(docs_path: &Path, mod_path: &Path) -> Result<()> {
    let name = mod_path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| GardenError::InvalidPath("Invalid mod folder name".into()))?;
    if is_protected_system_mod_folder(name) {
        return Err(GardenError::bilingual(
            "Cannot delete system touch controls mod.",
            "Không thể xóa mod điều khiển hệ thống.",
        ));
    }

    let mods_root = mods_dir(docs_path);
    if !mods_root.is_dir() {
        return Err(GardenError::InvalidPath(format!(
            "Mods directory not found: {}",
            mods_root.display()
        )));
    }
    if mod_path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(GardenError::InvalidPath(
            "Mod path must not contain parent traversal (..)".into(),
        ));
    }
    if !mod_path.exists() {
        return Err(GardenError::InvalidPath(format!(
            "Mod folder not found: {}",
            mod_path.display()
        )));
    }

    let canon_root = fs::canonicalize(&mods_root)?;
    let canon_mod = fs::canonicalize(mod_path)?;
    if canon_mod == canon_root || !canon_mod.starts_with(&canon_root) {
        return Err(GardenError::InvalidPath(format!(
            "Refusing to delete path outside Mods directory: {}",
            mod_path.display()
        )));
    }

    if canon_mod.is_dir() {
        fs::remove_dir_all(&canon_mod)?;
    } else {
        fs::remove_file(&canon_mod)?;
    }

    // Remove opposite-state twin (.Folder <-> Folder) in the same parent if present
    if let Some(parent) = canon_mod.parent() {
        let clean = name.trim_start_matches('.');
        let twin_name = if name.starts_with('.') {
            clean.to_string()
        } else {
            format!(".{clean}")
        };
        let twin_path = parent.join(twin_name);
        if twin_path.exists() && twin_path != canon_mod {
            if twin_path.is_dir() {
                let _ = fs::remove_dir_all(&twin_path);
            } else {
                let _ = fs::remove_file(&twin_path);
            }
        }
    }
    Ok(())
}

/// Repairs common APFS case-sensitivity mismatches inside `<docs_path>/Mods`:
/// - `Manifest.json` -> `manifest.json`
/// - `Content.json` -> `content.json`
/// - `Config.json` -> `config.json`
/// - `Assets` / `ASSETS` -> `assets`
/// - `I18n` / `I18N` -> `i18n` (and lowercases `i18n/*.json` locale files)
/// - Matches `EntryDll` file name casing to `manifest.json`
/// Handles nested modpack folders cleanly and avoids unnecessary renames or clobbering distinct files.
/// Returns the number of items renamed.
pub fn fix_apfs_case_sensitivity(mods_root: &Path) -> Result<usize> {
    if !mods_root.is_dir() {
        return Ok(0);
    }
    let mut fixed = 0usize;
    fix_apfs_dir_recursive(mods_root, 0, &mut fixed)?;
    Ok(fixed)
}

#[cfg(unix)]
fn is_distinct_existing_path(src: &Path, dst: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let (Ok(sa), Ok(sb)) = (fs::symlink_metadata(src), fs::symlink_metadata(dst)) else {
        return false;
    };
    sa.ino() != sb.ino() || sa.dev() != sb.dev()
}

#[cfg(not(unix))]
fn is_distinct_existing_path(_src: &Path, dst: &Path) -> bool {
    dst.exists()
}

fn rename_case_safe(src: &Path, dst: &Path) -> Result<bool> {
    if src == dst {
        return Ok(false);
    }
    if !src.exists() {
        return Ok(false);
    }
    if dst.exists() && is_distinct_existing_path(src, dst) {
        // Distinct file/directory already exists with exact target casing — never clobber it.
        return Ok(false);
    }
    let parent = src
        .parent()
        .ok_or_else(|| GardenError::InvalidPath("Path has no parent".into()))?;
    let seq = CASE_TMP_SEQ.fetch_add(1, AtomicOrdering::Relaxed);
    let tmp = parent.join(format!(".garden_case_tmp_{}_{seq}", std::process::id()));
    fs::rename(src, &tmp)?;
    if let Err(e) = fs::rename(&tmp, dst) {
        let _ = fs::rename(&tmp, src);
        return Err(e.into());
    }
    Ok(true)
}

fn fix_apfs_i18n_dir(i18n_dir: &Path, fixed: &mut usize) -> Result<()> {
    let entries: Vec<(String, PathBuf)> = fs::read_dir(i18n_dir)?
        .flatten()
        .filter_map(|e| {
            let ft = e.file_type().ok()?;
            if !ft.is_file() {
                return None;
            }
            let name = e.file_name().to_str()?.to_string();
            Some((name, e.path()))
        })
        .collect();

    for (name, path) in entries {
        let lo = name.to_ascii_lowercase();
        if lo.ends_with(".json") && name != lo {
            let dst = i18n_dir.join(&lo);
            if rename_case_safe(&path, &dst)? {
                *fixed += 1;
            }
        }
    }
    Ok(())
}

fn fix_apfs_dir_recursive(dir: &Path, depth: usize, fixed: &mut usize) -> Result<()> {
    let mut files: Vec<(String, PathBuf)> = Vec::new();
    let mut dirs: Vec<(String, PathBuf)> = Vec::new();

    for entry in fs::read_dir(dir)?.flatten() {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        let Some(name) = entry.file_name().to_str().map(|s| s.to_string()) else {
            continue;
        };
        let path = entry.path();
        if ft.is_file() {
            files.push((name, path));
        } else if ft.is_dir() {
            dirs.push((name, path));
        }
    }

    let mut has_manifest = false;
    for (name, path) in &mut files {
        let lo = name.to_ascii_lowercase();
        let canonical = match lo.as_str() {
            "manifest.json" => {
                has_manifest = true;
                if name != "manifest.json" {
                    Some("manifest.json")
                } else {
                    None
                }
            }
            "content.json" if name != "content.json" => Some("content.json"),
            "config.json" if name != "config.json" => Some("config.json"),
            _ => None,
        };
        if let Some(canon) = canonical {
            let dst = dir.join(canon);
            if rename_case_safe(path, &dst)? {
                *fixed += 1;
                *name = canon.to_string();
                *path = dst;
            }
        }
    }

    // Align EntryDll file casing with manifest.json using the already-read file list
    if has_manifest {
        let manifest_path = dir.join("manifest.json");
        if let Ok(man) = parse_manifest_file(&manifest_path) {
            if let Some(expected_dll) = man.entry_dll {
                if !expected_dll.contains('/') && !expected_dll.contains('\\') {
                    let has_exact = files.iter().any(|(n, _)| n == &expected_dll);
                    if !has_exact {
                        let expected_lo = expected_dll.to_ascii_lowercase();
                        if let Some((_, actual_path)) = files
                            .iter()
                            .find(|(n, _)| n.to_ascii_lowercase() == expected_lo)
                        {
                            let expected_path = dir.join(&expected_dll);
                            if rename_case_safe(actual_path, &expected_path)? {
                                *fixed += 1;
                            }
                        }
                    }
                }
            }
        }
    }

    for (name, path) in dirs {
        let lo = name.to_ascii_lowercase();
        if lo == "__macosx" || lo == ".git" {
            continue;
        }
        if lo == "assets" {
            if name != "assets" {
                let dst = dir.join("assets");
                if rename_case_safe(&path, &dst)? {
                    *fixed += 1;
                }
            }
            // Do not recurse into assets/ (contains thousands of PNG/XNB files)
            continue;
        }
        if lo == "i18n" {
            let mut i18n_path = path;
            if name != "i18n" {
                let dst = dir.join("i18n");
                if rename_case_safe(&i18n_path, &dst)? {
                    *fixed += 1;
                    i18n_path = dst;
                }
            }
            fix_apfs_i18n_dir(&i18n_path, fixed)?;
            continue;
        }
        if depth < MAX_MOD_SCAN_DEPTH {
            fix_apfs_dir_recursive(&path, depth + 1, fixed)?;
        }
    }

    Ok(())
}

/// Installs all SMAPI mods found inside a `.zip` archive into `<docs_path>/Mods`.
/// Optionally records every written file in a `HistoryManager` transaction for one-tap Undo.
pub fn install_mod_zip(
    docs_path: &Path,
    zip_path: &Path,
    history: Option<&HistoryManager>,
) -> Result<Vec<InstalledMod>> {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let staging = std::env::temp_dir().join(format!("garden_mod_stage_{ts}"));
    let _ = fs::remove_dir_all(&staging);
    extract_zip_to_dir(zip_path, &staging)?;

    let res = (|| -> Result<Vec<InstalledMod>> {
        let mut mod_roots = Vec::new();
        collect_mod_roots(&staging, 0, &mut mod_roots)?;
        if mod_roots.is_empty() {
            return Err(GardenError::bilingual(
                "No valid SMAPI mod (manifest.json) found in archive.",
                "Không tìm thấy mod SMAPI hợp lệ (manifest.json) trong tệp nén.",
            ));
        }

        let target_mods_dir = mods_dir(docs_path);
        fs::create_dir_all(&target_mods_dir)?;

        let mut tx = match history {
            Some(hm) => Some(hm.begin()?),
            None => None,
        };

        let mut installed = Vec::new();
        for src_mod_dir in mod_roots {
            let folder_name = src_mod_dir
                .file_name()
                .and_then(|n| n.to_str())
                .map(|s| s.to_string())
                .filter(|s| !s.is_empty() && s != "." && !s.starts_with("garden_mod_stage_"))
                .unwrap_or_else(|| {
                    zip_path
                        .file_stem()
                        .and_then(|s| s.to_str())
                        .unwrap_or("InstalledMod")
                        .to_string()
                });
            let dst_mod_dir = target_mods_dir.join(&folder_name);
            let _ = fix_apfs_case_sensitivity(&src_mod_dir);
            copy_dir_with_history(
                &src_mod_dir,
                &dst_mod_dir,
                docs_path,
                history,
                tx.as_mut(),
            )?;
            if let Some(mpath) = find_file_ci(&dst_mod_dir, "manifest.json") {
                if let Ok(manifest) = parse_manifest_file(&mpath) {
                    let has_config = find_file_ci(&dst_mod_dir, "config.json").is_some();
                    installed.push(InstalledMod {
                        folder_name,
                        path: dst_mod_dir,
                        enabled: true,
                        has_config,
                        manifest,
                    });
                }
            }
        }

        if let (Some(hm), Some(t)) = (history, tx.as_ref()) {
            hm.commit(t, 12)?;
        }
        Ok(installed)
    })();

    let _ = fs::remove_dir_all(&staging);
    res
}

fn collect_mod_roots(dir: &Path, depth: usize, out: &mut Vec<PathBuf>) -> Result<()> {
    let mut has_manifest = false;
    let mut subdirs = Vec::new();

    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        let name_lo = entry.file_name().to_string_lossy().to_ascii_lowercase();
        if ft.is_file() && name_lo == "manifest.json" {
            has_manifest = true;
            break;
        } else if ft.is_dir() && !is_skipped_mod_subdir(&name_lo) {
            subdirs.push(entry.path());
        }
    }

    if has_manifest {
        out.push(dir.to_path_buf());
        return Ok(());
    }
    if depth < MAX_MOD_SCAN_DEPTH {
        for sub in subdirs {
            collect_mod_roots(&sub, depth + 1, out)?;
        }
    }
    Ok(())
}

fn copy_dir_with_history(
    src: &Path,
    dst: &Path,
    docs_root: &Path,
    history: Option<&HistoryManager>,
    mut tx: Option<&mut crate::history::HistoryTransaction>,
) -> Result<()> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let sp = entry.path();
        let dp = dst.join(entry.file_name());
        if sp.is_dir() {
            copy_dir_with_history(&sp, &dp, docs_root, history, tx.as_deref_mut())?;
        } else if sp.is_file() {
            let data = fs::read(&sp)?;
            if let (Some(hm), Some(t)) = (history, tx.as_deref_mut()) {
                let rel = dp
                    .strip_prefix(docs_root)
                    .map_err(|e| GardenError::InvalidPath(e.to_string()))?
                    .to_string_lossy()
                    .replace('\\', "/");
                hm.record_write(t, &rel, &data)?;
            } else {
                fs::write(&dp, data)?;
            }
        }
    }
    Ok(())
}

fn semver_suffix_rank(raw: &str) -> i64 {
    let trimmed = raw.trim();
    let no_build = trimmed.split('+').next().unwrap_or(trimmed);
    let Some((_, suf)) = no_build.split_once('-') else {
        return 0; // Clean release
    };
    if suf.is_empty() {
        return 0;
    }
    let lo = suf.to_ascii_lowercase();
    if lo.starts_with('p') || lo.starts_with("hotfix") || lo.starts_with("hf") {
        let digits: String = lo.chars().filter(|c| c.is_ascii_digit()).collect();
        let n = digits.parse::<i64>().unwrap_or(1);
        return n.max(1); // Post-release hot-patch (-p1 > base > -rc1)
    }
    -1 // Pre-release (-alpha, -beta, -rc) < base release
}

/// Compares two SMAPI / SemVer version strings (mirrors `sdvCompareSemver` in `Garden.m`).
/// Supports optional leading `v`/`V`, up to 6 numeric dot-separated segments, pre-release
/// suffixes (`-alpha`, `-beta`, `-rc` < release), post-release hotfixes (`-p1`, `-hf1` > release),
/// and ignores `+build` metadata.
pub fn compare_semver(a: &str, b: &str) -> Ordering {
    let ta = a.trim().trim_start_matches(['v', 'V']).trim();
    let tb = b.trim().trim_start_matches(['v', 'V']).trim();
    match (ta.is_empty(), tb.is_empty()) {
        (true, true) => return Ordering::Equal,
        (true, false) => return Ordering::Less,
        (false, true) => return Ordering::Greater,
        (false, false) => {}
    }

    let ca = ta.split(['-', '+', ' ', '\t']).next().unwrap_or("");
    let cb = tb.split(['-', '+', ' ', '\t']).next().unwrap_or("");

    let pa: Vec<i64> = ca
        .split('.')
        .take(6)
        .map(|p| {
            let digits: String = p.chars().take_while(|c| c.is_ascii_digit()).collect();
            digits.parse::<i64>().unwrap_or(0)
        })
        .collect();
    let pb: Vec<i64> = cb
        .split('.')
        .take(6)
        .map(|p| {
            let digits: String = p.chars().take_while(|c| c.is_ascii_digit()).collect();
            digits.parse::<i64>().unwrap_or(0)
        })
        .collect();

    let max_parts = pa.len().max(pb.len()).clamp(4, 6);
    for i in 0..max_parts {
        let va = pa.get(i).copied().unwrap_or(0);
        let vb = pb.get(i).copied().unwrap_or(0);
        match va.cmp(&vb) {
            Ordering::Equal => {}
            ord => return ord,
        }
    }

    let ra = semver_suffix_rank(ta);
    let rb = semver_suffix_rank(tb);
    match ra.cmp(&rb) {
        Ordering::Equal => {}
        ord => return ord,
    }
    if ra == 0 {
        return Ordering::Equal;
    }

    let sa = ta
        .split_once('-')
        .map(|(_, s)| s.split('+').next().unwrap_or(""))
        .unwrap_or("")
        .to_ascii_lowercase();
    let sb = tb
        .split_once('-')
        .map(|(_, s)| s.split('+').next().unwrap_or(""))
        .unwrap_or("")
        .to_ascii_lowercase();
    sa.cmp(&sb)
}

fn is_android_nrt_version(version: &str) -> bool {
    let lo = version.to_ascii_lowercase();
    lo.contains("-nrt") || lo.contains("nrt.") || lo.contains("-android")
}

/// Runs conflict & dependency diagnostics across installed mods.
pub fn diagnose_mods(mods: &[InstalledMod]) -> Vec<ModDiagnostic> {
    let mut diags = Vec::new();
    let mut id_counts: HashMap<String, usize> = HashMap::new();
    let mut enabled_versions: HashMap<String, &str> = HashMap::new();

    for m in mods {
        let key = m.manifest.unique_id.to_ascii_lowercase();
        *id_counts.entry(key.clone()).or_insert(0) += 1;
        if m.enabled {
            enabled_versions
                .entry(key)
                .or_insert(m.manifest.version.as_str());
        }
    }

    for m in mods {
        let id_lo = m.manifest.unique_id.to_ascii_lowercase();
        if id_counts.get(&id_lo).copied().unwrap_or(0) > 1 {
            diags.push(ModDiagnostic {
                severity: DiagnosticSeverity::Error,
                mod_id: m.manifest.unique_id.clone(),
                message: format!(
                    "{}: {}",
                    tr("Duplicate UniqueID detected", "Phát hiện trùng UniqueID"),
                    m.folder_name
                ),
            });
        }
        if !m.enabled {
            continue;
        }
        if !is_system_mod_id(&id_lo) && is_android_nrt_version(&m.manifest.version) {
            diags.push(ModDiagnostic {
                severity: DiagnosticSeverity::Warning,
                mod_id: m.manifest.unique_id.clone(),
                message: format!(
                    "{}: {} ({}) — {}",
                    tr("Android fork build detected", "Phát hiện bản fork Android"),
                    m.manifest.name,
                    m.manifest.version,
                    tr(
                        "Install the official PC 1.6.15 version from Nexus Mods instead of SMAPI Android (-nrt) forks.",
                        "Khuyên tải bản PC 1.6.15 chính thức từ Nexus Mods thay vì bản fork SMAPI Android (-nrt)."
                    )
                ),
            });
        }
        if let Some(dll) = &m.manifest.entry_dll {
            if !m.path.join(dll).is_file() {
                diags.push(ModDiagnostic {
                    severity: DiagnosticSeverity::Error,
                    mod_id: m.manifest.unique_id.clone(),
                    message: format!(
                        "{}: {dll}",
                        tr("Missing EntryDll file", "Thiếu tệp EntryDll")
                    ),
                });
            }
        }
        if let Some(cp_id) = &m.manifest.content_pack_for {
            if !enabled_versions.contains_key(&cp_id.to_ascii_lowercase()) {
                diags.push(ModDiagnostic {
                    severity: DiagnosticSeverity::Error,
                    mod_id: m.manifest.unique_id.clone(),
                    message: format!(
                        "{}: {cp_id}",
                        tr("Missing ContentPackFor framework", "Thiếu mod nền ContentPackFor")
                    ),
                });
            }
        }
        for dep in &m.manifest.dependencies {
            let dep_lo = dep.unique_id.to_ascii_lowercase();
            match enabled_versions.get(&dep_lo) {
                None => {
                    if dep.is_required {
                        diags.push(ModDiagnostic {
                            severity: DiagnosticSeverity::Warning,
                            mod_id: m.manifest.unique_id.clone(),
                            message: format!(
                                "{}: {}",
                                tr("Missing required dependency", "Thiếu mod phụ thuộc bắt buộc"),
                                dep.unique_id
                            ),
                        });
                    }
                }
                Some(installed_ver) => {
                    if let Some(min_ver) = dep.minimum_version.as_deref() {
                        if !min_ver.is_empty()
                            && !installed_ver.is_empty()
                            && compare_semver(installed_ver, min_ver) == Ordering::Less
                        {
                            diags.push(ModDiagnostic {
                                severity: if dep.is_required {
                                    DiagnosticSeverity::Error
                                } else {
                                    DiagnosticSeverity::Warning
                                },
                                mod_id: m.manifest.unique_id.clone(),
                                message: format!(
                                    "{}: {} >= v{} (v{})",
                                    tr("Outdated dependency", "Mod phụ thuộc quá cũ"),
                                    dep.unique_id,
                                    min_ver,
                                    installed_ver
                                ),
                            });
                        }
                    }
                }
            }
        }
    }
    diags
}

/// Reads and parses a mod's `config.json` (BOM + JSON5 safe).
pub fn read_mod_config(mod_path: &Path) -> Result<JsonValue> {
    let cfg_path = find_file_ci(mod_path, "config.json").ok_or_else(|| {
        GardenError::InvalidPath(format!("config.json not found in {}", mod_path.display()))
    })?;
    let raw = fs::read(cfg_path)?;
    parse_json_bytes(&raw)
}

/// Writes a formatted `config.json` back to the mod folder.
pub fn write_mod_config(mod_path: &Path, config: &JsonValue) -> Result<()> {
    let cfg_path = mod_path.join("config.json");
    fs::write(cfg_path, config.to_json_pretty())?;
    Ok(())
}

/// Named Mod Profile persistence (`<docs_path>/.garden/profiles.json`).
#[derive(Debug, Clone, Default)]
pub struct ModProfiles {
    pub profiles: BTreeMap<String, Vec<String>>,
}

impl ModProfiles {
    fn file_path(docs_path: &Path) -> PathBuf {
        hidden_garden_dir(docs_path).join("profiles.json")
    }

    pub fn load(docs_path: &Path) -> Self {
        let p = Self::file_path(docs_path);
        let Ok(raw) = fs::read(p) else {
            return Self::default();
        };
        let Ok(JsonValue::Object(obj)) = parse_json_bytes(&raw) else {
            return Self::default();
        };
        let mut profiles = BTreeMap::new();
        for (name, val) in obj {
            if let Some(arr) = val.as_array() {
                let ids = arr
                    .iter()
                    .filter_map(|v| v.as_str().map(|s| s.to_string()))
                    .collect();
                profiles.insert(name, ids);
            }
        }
        Self { profiles }
    }

    pub fn save(&self, docs_path: &Path) -> Result<()> {
        let gd = hidden_garden_dir(docs_path);
        fs::create_dir_all(&gd)?;
        let mut obj = BTreeMap::new();
        for (name, ids) in &self.profiles {
            obj.insert(
                name.clone(),
                JsonValue::Array(ids.iter().cloned().map(JsonValue::String).collect()),
            );
        }
        fs::write(
            Self::file_path(docs_path),
            JsonValue::Object(obj).to_json_pretty(),
        )?;
        Ok(())
    }

    /// Snapshots all currently enabled mod UniqueIDs into a named profile.
    pub fn snapshot_current(&mut self, docs_path: &Path, profile_name: &str) -> Result<usize> {
        let mods = scan_mods(docs_path)?;
        let enabled: Vec<String> = mods
            .into_iter()
            .filter(|m| m.enabled)
            .map(|m| m.manifest.unique_id)
            .collect();
        let count = enabled.len();
        self.profiles.insert(profile_name.to_string(), enabled);
        self.save(docs_path)?;
        Ok(count)
    }

    /// Applies a saved profile by enabling listed UniqueIDs and disabling all others.
    pub fn apply(&self, docs_path: &Path, profile_name: &str) -> Result<usize> {
        let ids = self.profiles.get(profile_name).ok_or_else(|| {
            GardenError::InvalidFormat(format!("Profile not found: {profile_name}"))
        })?;
        let wanted: BTreeSet<String> = ids.iter().map(|s| s.to_ascii_lowercase()).collect();
        let mods = scan_mods(docs_path)?;
        let mut changed = 0usize;
        for m in mods {
            let should_enable = wanted.contains(&m.manifest.unique_id.to_ascii_lowercase());
            if m.enabled != should_enable {
                set_mod_enabled(&m.path, should_enable)?;
                changed += 1;
            }
        }
        Ok(changed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp_dir(tag: &str) -> PathBuf {
        let ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let seq = CASE_TMP_SEQ.fetch_add(1, AtomicOrdering::Relaxed);
        let p = std::env::temp_dir().join(format!("garden_mods_unit_{tag}_{ns}_{seq}"));
        fs::create_dir_all(&p).unwrap();
        p
    }

    fn write_manifest(dir: &Path, unique_id: &str, name: &str, version: &str) {
        fs::create_dir_all(dir).unwrap();
        let json = format!(
            r#"{{ "Name": "{name}", "Author": "Dev", "Version": "{version}", "UniqueID": "{unique_id}" }}"#
        );
        fs::write(dir.join("manifest.json"), json).unwrap();
    }

    #[test]
    fn test_compare_semver_ordering() {
        assert_eq!(compare_semver("1.2.3", "1.2.3"), Ordering::Equal);
        assert_eq!(compare_semver("v1.2.0", "1.2"), Ordering::Equal);
        assert_eq!(compare_semver("1.2.3", "1.2.4"), Ordering::Less);
        assert_eq!(compare_semver("1.10.0", "1.2.9"), Ordering::Greater);
        assert_eq!(compare_semver("1.2.3-beta.1", "1.2.3"), Ordering::Less);
        assert_eq!(compare_semver("1.2.3-alpha", "1.2.3-beta"), Ordering::Less);
        assert_eq!(compare_semver("1.2.3-p1", "1.2.3"), Ordering::Greater);
        assert_eq!(compare_semver("1.2.3-p2", "1.2.3-p1"), Ordering::Greater);
        assert_eq!(compare_semver("1.2.3+build99", "1.2.3"), Ordering::Equal);
    }

    #[test]
    fn test_scan_mods_nested_modpacks_and_skips_assets() {
        let docs = tmp_dir("scan");
        let mods_root = mods_dir(&docs);

        // Nested modpack with two sub-mods (one enabled, one disabled)
        let pack_a = mods_root.join("SVE_Pack").join("[CP] SVE");
        let pack_b = mods_root.join("SVE_Pack").join(".[FTM] SVE");
        write_manifest(&pack_a, "FlashShifter.SVE.CP", "SVE CP", "1.15.0");
        fs::write(pack_a.join("config.json"), "{}").unwrap();
        write_manifest(&pack_b, "FlashShifter.SVE.FTM", "SVE FTM", "1.15.0");

        // Fake manifest inside assets/ should be skipped
        let fake_assets = mods_root.join("SVE_Pack").join("assets").join("Nested");
        write_manifest(&fake_assets, "Fake.AssetMod", "Fake Asset", "1.0.0");

        let scanned = scan_mods(&docs).unwrap();
        assert_eq!(scanned.len(), 2);
        assert_eq!(scanned[0].manifest.unique_id, "FlashShifter.SVE.CP");
        assert!(scanned[0].enabled);
        assert!(scanned[0].has_config);
        assert_eq!(scanned[1].manifest.unique_id, "FlashShifter.SVE.FTM");
        assert!(!scanned[1].enabled);

        let _ = fs::remove_dir_all(&docs);
    }

    #[test]
    fn test_fix_apfs_case_sensitivity_assets_i18n_nested_and_idempotent() {
        let docs = tmp_dir("apfs");
        let pack_mod = mods_dir(&docs).join("MegaPack").join("SubMod");
        fs::create_dir_all(pack_mod.join("Assets").join("Sprites")).unwrap();
        fs::create_dir_all(pack_mod.join("I18N")).unwrap();

        let manifest = r#"{
            "Name": "SubMod",
            "Author": "Dev",
            "Version": "1.0.0",
            "UniqueID": "Dev.SubMod",
            "EntryDll": "SubMod.dll"
        }"#;
        fs::write(pack_mod.join("Manifest.json"), manifest).unwrap();
        fs::write(pack_mod.join("Content.json"), "{}").unwrap();
        fs::write(pack_mod.join("Config.json"), "{}").unwrap();
        fs::write(pack_mod.join("submod.dll"), b"MZ").unwrap();
        fs::write(pack_mod.join("I18N").join("Default.JSON"), "{}").unwrap();
        fs::write(pack_mod.join("Assets").join("Sprites").join("Icon.PNG"), b"PNG").unwrap();

        let fixed = fix_apfs_case_sensitivity(&mods_dir(&docs)).unwrap();
        // Manifest.json, Content.json, Config.json, submod.dll, Assets/, I18N/, Default.JSON = 7
        assert_eq!(fixed, 7);
        assert!(pack_mod.join("manifest.json").is_file());
        assert!(pack_mod.join("content.json").is_file());
        assert!(pack_mod.join("config.json").is_file());
        assert!(pack_mod.join("SubMod.dll").is_file());
        assert!(pack_mod.join("assets").is_dir());
        assert!(pack_mod.join("i18n").join("default.json").is_file());
        // Files inside assets/ should not be touched
        assert!(pack_mod.join("assets").join("Sprites").join("Icon.PNG").is_file());

        // Second pass must be a no-op (zero unnecessary renames)
        assert_eq!(fix_apfs_case_sensitivity(&mods_dir(&docs)).unwrap(), 0);

        let _ = fs::remove_dir_all(&docs);
    }

    #[test]
    fn test_delete_mod_removes_twin_and_protects_system_mods() {
        let docs = tmp_dir("delete");
        let mods_root = mods_dir(&docs);

        let mod_a = mods_root.join("CoolMod");
        let mod_a_twin = mods_root.join(".CoolMod");
        write_manifest(&mod_a, "Dev.CoolMod", "CoolMod", "1.0.0");
        write_manifest(&mod_a_twin, "Dev.CoolMod", "CoolMod", "1.0.0");

        let sys_mod = mods_root.join("SDViOSTouchControls");
        write_manifest(&sys_mod, "com.deadakj.sdviostouchcontrols", "Touch", "1.0.0");

        assert!(delete_mod(&docs, &sys_mod).is_err());
        assert!(sys_mod.is_dir());

        // Deleting outside Mods/ must fail
        assert!(delete_mod(&docs, &docs).is_err());

        // Deleting CoolMod removes both CoolMod and .CoolMod
        delete_mod(&docs, &mod_a).unwrap();
        assert!(!mod_a.exists());
        assert!(!mod_a_twin.exists());

        let _ = fs::remove_dir_all(&docs);
    }

    #[test]
    fn test_diagnose_mods_semver_duplicates_and_android_nrt() {
        let docs = tmp_dir("diag");
        let base_dir = mods_dir(&docs).join("BaseCore");
        fs::create_dir_all(&base_dir).unwrap();

        let mk_mod = |folder: &str, uid: &str, ver: &str, deps: Vec<ModDependency>| InstalledMod {
            folder_name: folder.into(),
            path: base_dir.clone(),
            enabled: true,
            has_config: false,
            manifest: ModManifest {
                name: folder.into(),
                author: "Dev".into(),
                version: ver.into(),
                description: String::new(),
                unique_id: uid.into(),
                entry_dll: None,
                content_pack_for: None,
                minimum_api_version: None,
                dependencies: deps,
            },
        };

        let mods = vec![
            mk_mod("SpaceCore", "spacechase0.SpaceCore", "1.20.0", vec![]),
            mk_mod(
                "ConsumerMod",
                "Dev.Consumer",
                "1.0.0-nrt",
                vec![ModDependency {
                    unique_id: "spacechase0.SpaceCore".into(),
                    is_required: true,
                    minimum_version: Some("1.25.0".into()),
                }],
            ),
            mk_mod("DupA", "Dev.Dup", "1.0.0", vec![]),
            mk_mod("DupB", "dev.dup", "1.0.0", vec![]),
        ];

        let diags = diagnose_mods(&mods);
        assert!(diags.iter().any(|d| d.mod_id == "Dev.Consumer"
            && d.severity == DiagnosticSeverity::Warning
            && d.message.contains("-nrt")));
        assert!(diags.iter().any(|d| d.mod_id == "Dev.Consumer"
            && d.severity == DiagnosticSeverity::Error
            && d.message.contains("1.25.0")
            && d.message.contains("1.20.0")));
        assert_eq!(
            diags
                .iter()
                .filter(|d| d.mod_id.eq_ignore_ascii_case("Dev.Dup")
                    && d.severity == DiagnosticSeverity::Error)
                .count(),
            2
        );

        let _ = fs::remove_dir_all(&docs);
    }
}
