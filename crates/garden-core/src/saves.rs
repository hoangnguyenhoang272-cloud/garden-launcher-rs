//! Cross-Platform Stardew Valley Save File Manager (Import, Repair, Export & QuickSave).
//! Mirrors `ModGarden/SaveManager.m` with exact iOS .NET 8 / SMAPI live paths:
//! - Live Saves:     `<Documents>/.config/StardewValley/Saves/<FolderName>/`
//! - QuickSave JSON: `<Documents>/Mods/SDViOSTouchControls/data/<FolderName>_quicksave.json`
//! - Save Slots:     `<Documents>/Mods/SDVMobileControls/SaveSlots/<FolderName>/`

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::config::hidden_garden_dir;
use crate::error::{GardenError, Result};
use crate::json::{strip_utf8_bom, JsonValue};
use crate::localization::tr;
use crate::zip_io::{extract_zip_to_dir, zip_directory};

static SAVE_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SaveMetadata {
    pub folder_name: String,
    pub path: PathBuf,
    pub farmer_name: String,
    pub farm_name: String,
    pub season: String,
    pub season_label: String,
    pub day: u32,
    pub year: u32,
    pub money: u64,
    pub game_version: String,
    pub unique_id: String,
    pub has_quicksave: bool,
    pub save_slot_count: usize,
}

impl SaveMetadata {
    pub fn to_json_value(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("folderName".into(), JsonValue::String(self.folder_name.clone()));
        m.insert("path".into(), JsonValue::String(self.path.to_string_lossy().into_owned()));
        m.insert("farmerName".into(), JsonValue::String(self.farmer_name.clone()));
        m.insert("farmName".into(), JsonValue::String(self.farm_name.clone()));
        m.insert("season".into(), JsonValue::String(self.season.clone()));
        m.insert("seasonLabel".into(), JsonValue::String(self.season_label.clone()));
        m.insert("day".into(), JsonValue::Number(self.day as f64));
        m.insert("year".into(), JsonValue::Number(self.year as f64));
        m.insert("money".into(), JsonValue::Number(self.money as f64));
        m.insert("gameVersion".into(), JsonValue::String(self.game_version.clone()));
        m.insert("uniqueId".into(), JsonValue::String(self.unique_id.clone()));
        m.insert("hasQuickSave".into(), JsonValue::Bool(self.has_quicksave));
        m.insert("saveSlotCount".into(), JsonValue::Number(self.save_slot_count as f64));
        JsonValue::Object(m)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SaveSlotInfo {
    pub name: String,
    pub folder_name: String,
    pub path: PathBuf,
    pub size_bytes: u64,
    pub modified_unix: u64,
}

impl SaveSlotInfo {
    pub fn to_json_value(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("name".into(), JsonValue::String(self.name.clone()));
        m.insert("folderName".into(), JsonValue::String(self.folder_name.clone()));
        m.insert("path".into(), JsonValue::String(self.path.to_string_lossy().into_owned()));
        m.insert("sizeBytes".into(), JsonValue::Number(self.size_bytes as f64));
        m.insert("modifiedUnix".into(), JsonValue::Number(self.modified_unix as f64));
        JsonValue::Object(m)
    }
}

pub fn live_saves_dir(docs_path: &Path) -> PathBuf {
    docs_path.join(".config").join("StardewValley").join("Saves")
}

pub fn quicksave_json_path(docs_path: &Path, folder_name: &str) -> PathBuf {
    docs_path
        .join("Mods")
        .join("SDViOSTouchControls")
        .join("data")
        .join(format!("{folder_name}_quicksave.json"))
}

pub fn save_slots_dir(docs_path: &Path, folder_name: &str) -> PathBuf {
    docs_path
        .join("Mods")
        .join("SDVMobileControls")
        .join("SaveSlots")
        .join(folder_name)
}

fn garden_save_slots_dir(docs_path: &Path, folder_name: &str) -> PathBuf {
    hidden_garden_dir(docs_path)
        .join("SaveSlots")
        .join(folder_name)
}

pub fn season_label(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "0" | "spring" | "" => tr("Spring", "Xuân").to_string(),
        "1" | "summer" => tr("Summer", "Hè").to_string(),
        "2" | "fall" => tr("Fall", "Thu").to_string(),
        "3" | "winter" => tr("Winter", "Đông").to_string(),
        other => other.to_string(),
    }
}

/// Zero-allocation slice extractor for `<tag>...</tag>` inside an XML string.
pub fn xml_extract_tag_str<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    if xml.is_empty() || tag.is_empty() {
        return None;
    }
    let hay = xml.as_bytes();
    let tb = tag.as_bytes();
    let tlen = tb.len();
    let hlen = hay.len();

    // Find `<tag>` without heap allocation
    let mut i = 0;
    let content_start = loop {
        if i + tlen + 2 > hlen {
            return None;
        }
        if hay[i] == b'<' && hay[i + 1 + tlen] == b'>' && &hay[i + 1..i + 1 + tlen] == tb {
            break i + tlen + 2;
        }
        i += 1;
    };

    // Find `</tag>` starting at content_start
    let mut j = content_start;
    let content_end = loop {
        if j + tlen + 3 > hlen {
            return None;
        }
        if hay[j] == b'<'
            && hay[j + 1] == b'/'
            && hay[j + 2 + tlen] == b'>'
            && &hay[j + 2..j + 2 + tlen] == tb
        {
            break j;
        }
        j += 1;
    };

    Some(xml[content_start..content_end].trim())
}

/// Extracts the text inside `<tag>...</tag>` from an XML slice.
pub fn xml_extract_tag(xml: &str, tag: &str) -> Option<String> {
    xml_extract_tag_str(xml, tag).map(str::to_string)
}

fn decode_utf8_slice(buf: &[u8], trim_leading_cont: bool, trim_trailing_incomplete: bool) -> String {
    let mut start = 0usize;
    let mut end = buf.len();
    if !trim_leading_cont {
        let stripped = strip_utf8_bom(buf);
        start = buf.len() - stripped.len();
    } else {
        let mut skipped = 0usize;
        while start < end && skipped < 4 && (buf[start] & 0xC0) == 0x80 {
            start += 1;
            skipped += 1;
        }
    }
    if trim_trailing_incomplete && end > start {
        let scan_back = (end - start).min(4);
        for k in 1..=scan_back {
            let c = buf[end - k];
            if (c & 0x80) == 0 {
                break;
            }
            if (c & 0xC0) == 0xC0 {
                let need = if (c & 0xE0) == 0xC0 {
                    2
                } else if (c & 0xF0) == 0xE0 {
                    3
                } else {
                    4
                };
                if k < need {
                    end -= k;
                }
                break;
            }
        }
    }
    if end <= start {
        return String::new();
    }
    String::from_utf8_lossy(&buf[start..end]).into_owned()
}

fn read_prefix_utf8(path: &Path, max_bytes: usize) -> Option<String> {
    let mut f = File::open(path).ok()?;
    let mut buf = vec![0u8; max_bytes];
    let n = f.read(&mut buf).ok()?;
    buf.truncate(n);
    Some(decode_utf8_slice(&buf, false, true))
}

fn read_tail_utf8(path: &Path, max_bytes: usize) -> Option<String> {
    let mut f = File::open(path).ok()?;
    let len = f.metadata().ok()?.len();
    if len == 0 {
        return None;
    }
    let off = len.saturating_sub(max_bytes as u64);
    if off > 0 {
        f.seek(SeekFrom::Start(off)).ok()?;
    }
    let mut buf = Vec::new();
    f.read_to_end(&mut buf).ok()?;
    Some(decode_utf8_slice(&buf, off > 0, false))
}

pub fn looks_like_main_save_xml(path: &Path) -> bool {
    if !path.is_file() {
        return false;
    }
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    let lo = name.to_ascii_lowercase();
    if lo.starts_with('.')
        || lo == "savegameinfo"
        || lo.ends_with("_old")
        || lo.ends_with("_svbak")
        || lo.starts_with("emergency_save")
        || lo.ends_with(".json")
        || lo.ends_with(".png")
        || lo.ends_with(".jpg")
        || lo.ends_with(".txt")
        || lo.ends_with(".bak")
        || lo.ends_with(".zip")
    {
        return false;
    }
    read_prefix_utf8(path, 2048)
        .map(|s| s.contains("<SaveGame"))
        .unwrap_or(false)
}

pub fn looks_like_savegameinfo_xml(path: &Path) -> bool {
    if !path.is_file() {
        return false;
    }
    read_prefix_utf8(path, 1024)
        .map(|s| s.contains("<Farmer"))
        .unwrap_or(false)
}

/// Strips leading UTF-8 BOM in-place from a file; returns true if modified.
pub fn strip_utf8_bom_in_place(path: &Path) -> Result<bool> {
    let raw = fs::read(path)?;
    let clean = strip_utf8_bom(&raw);
    if clean.len() < raw.len() {
        fs::write(path, clean)?;
        return Ok(true);
    }
    Ok(false)
}

/// Synthesizes a valid `SaveGameInfo` XML from the `<player ...>...</player>` block
/// inside a main Stardew Valley `<SaveGame>` XML file.
fn synthesize_savegameinfo_from_main(main_data: &[u8]) -> Option<Vec<u8>> {
    let clean = strip_utf8_bom(main_data);
    let scan_lim = clean.len().min(4 * 1024 * 1024);
    let open_prefix = b"<player";
    let close_pat = b"</player>";

    let mut search = 0usize;
    let mut body_start = None;
    while search + open_prefix.len() < scan_lim {
        if let Some(rel) = clean[search..scan_lim]
            .windows(open_prefix.len())
            .position(|w| w == open_prefix)
        {
            let pos = search + rel;
            let after = pos + open_prefix.len();
            if after < clean.len()
                && matches!(clean[after], b'>' | b' ' | b'\t' | b'\r' | b'\n')
            {
                if let Some(gt_rel) = clean[after..].iter().position(|&b| b == b'>') {
                    body_start = Some(after + gt_rel + 1);
                    break;
                }
            }
            search = pos + 1;
        } else {
            break;
        }
    }
    let start = body_start?;
    let end_rel = clean[start..]
        .windows(close_pat.len())
        .position(|w| w == close_pat)?;
    let inner = &clean[start..start + end_rel];

    const HDR: &[u8] = b"<?xml version=\"1.0\" encoding=\"utf-8\"?><Farmer xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\" xmlns:xsd=\"http://www.w3.org/2001/XMLSchema\">";
    const FTR: &[u8] = b"</Farmer>";
    let mut out = Vec::with_capacity(HDR.len() + inner.len() + FTR.len());
    out.extend_from_slice(HDR);
    out.extend_from_slice(inner);
    out.extend_from_slice(FTR);
    Some(out)
}

fn validate_safe_segment(label: &str, name: &str) -> Result<()> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.starts_with('.')
        || name.contains('/')
        || name.contains('\\')
        || name.contains('\0')
    {
        return Err(GardenError::InvalidPath(format!(
            "Invalid {label}: {name}"
        )));
    }
    Ok(())
}

fn dir_size_and_mtime(path: &Path) -> (u64, u64) {
    let mut size = 0u64;
    let mut mtime = 0u64;
    if path.is_file() {
        if let Ok(meta) = fs::metadata(path) {
            size = meta.len();
            mtime = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_secs())
                .unwrap_or(0);
        }
        return (size, mtime);
    }
    if let Ok(rd) = fs::read_dir(path) {
        for e in rd.flatten() {
            let p = e.path();
            if let Ok(meta) = e.metadata() {
                if meta.is_file() {
                    size = size.saturating_add(meta.len());
                    let mt = meta
                        .modified()
                        .ok()
                        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                        .map(|d| d.as_secs())
                        .unwrap_or(0);
                    if mt > mtime {
                        mtime = mt;
                    }
                } else if meta.is_dir() {
                    let (sub_sz, sub_mt) = dir_size_and_mtime(&p);
                    size = size.saturating_add(sub_sz);
                    if sub_mt > mtime {
                        mtime = sub_mt;
                    }
                }
            }
        }
    }
    (size, mtime)
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> Result<()> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        let sp = entry.path();
        let dp = dst.join(entry.file_name());
        if ft.is_dir() {
            copy_dir_recursive(&sp, &dp)?;
        } else if ft.is_file() {
            fs::copy(&sp, &dp)?;
        }
    }
    Ok(())
}

/// Lists all SaveSlots for a given save folder across both `Mods/SDVMobileControls/SaveSlots`
/// and `.garden/SaveSlots` (deduplicated by lowercase slot name).
pub fn list_save_slots(docs_path: &Path, folder_name: &str) -> Result<Vec<SaveSlotInfo>> {
    validate_safe_segment("save folder name", folder_name)?;
    let roots = [
        save_slots_dir(docs_path, folder_name),
        garden_save_slots_dir(docs_path, folder_name),
    ];
    let mut seen = BTreeSet::new();
    let mut slots = Vec::new();
    for root in &roots {
        if !root.is_dir() {
            continue;
        }
        for entry in fs::read_dir(root)? {
            let entry = entry?;
            let p = entry.path();
            let Some(name) = entry.file_name().to_str().map(|s| s.to_string()) else {
                continue;
            };
            if name.starts_with('.') {
                continue;
            }
            let key = name.to_ascii_lowercase();
            if !seen.insert(key) {
                continue;
            }
            let (size_bytes, modified_unix) = dir_size_and_mtime(&p);
            slots.push(SaveSlotInfo {
                name,
                folder_name: folder_name.to_string(),
                path: p,
                size_bytes,
                modified_unix,
            });
        }
    }
    slots.sort_by(|a, b| a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()));
    Ok(slots)
}

/// Backs up a live save folder into a named SaveSlot (`Mods/SDVMobileControls/SaveSlots/<folder_name>/<slot_name>`).
pub fn backup_save_to_slot(
    docs_path: &Path,
    folder_name: &str,
    slot_name: &str,
) -> Result<SaveSlotInfo> {
    validate_safe_segment("save folder name", folder_name)?;
    validate_safe_segment("slot name", slot_name)?;
    let src = live_saves_dir(docs_path).join(folder_name);
    if !src.is_dir() {
        return Err(GardenError::InvalidPath(format!(
            "Save folder not found: {folder_name}"
        )));
    }
    let slots_root = save_slots_dir(docs_path, folder_name);
    fs::create_dir_all(&slots_root)?;
    let dst = slots_root.join(slot_name);
    if dst.exists() {
        fs::remove_dir_all(&dst)?;
    }
    copy_dir_recursive(&src, &dst)?;
    let (size_bytes, modified_unix) = dir_size_and_mtime(&dst);
    Ok(SaveSlotInfo {
        name: slot_name.to_string(),
        folder_name: folder_name.to_string(),
        path: dst,
        size_bytes,
        modified_unix,
    })
}

/// Restores a named SaveSlot back into Live Saves (`<docs_path>/.config/StardewValley/Saves/<folder_name>`).
pub fn restore_save_from_slot(
    docs_path: &Path,
    folder_name: &str,
    slot_name: &str,
) -> Result<SaveMetadata> {
    validate_safe_segment("save folder name", folder_name)?;
    validate_safe_segment("slot name", slot_name)?;
    let primary = save_slots_dir(docs_path, folder_name).join(slot_name);
    let fallback = garden_save_slots_dir(docs_path, folder_name).join(slot_name);
    let src = if primary.is_dir() {
        primary
    } else if fallback.is_dir() {
        fallback
    } else {
        return Err(GardenError::InvalidPath(format!(
            "Save slot not found: {folder_name}/{slot_name}"
        )));
    };

    let dst = live_saves_dir(docs_path).join(folder_name);
    if dst.exists() {
        fs::remove_dir_all(&dst)?;
    }
    copy_dir_recursive(&src, &dst)?;
    // Ensure main XML & SaveGameInfo are BOM-free
    let main_p = dst.join(folder_name);
    if main_p.is_file() {
        let _ = strip_utf8_bom_in_place(&main_p);
    }
    let info_p = dst.join("SaveGameInfo");
    if info_p.is_file() {
        let _ = strip_utf8_bom_in_place(&info_p);
    }
    inspect_save_folder(docs_path, &dst)
}

/// Deletes the QuickSave JSON for a save folder if present.
/// Returns `Ok(true)` if a QuickSave file was removed, or `Ok(false)` if none existed.
pub fn delete_quicksave(docs_path: &Path, folder_name: &str) -> Result<bool> {
    validate_safe_segment("save folder name", folder_name)?;
    let qs = quicksave_json_path(docs_path, folder_name);
    if qs.is_file() {
        fs::remove_file(&qs)?;
        return Ok(true);
    }
    Ok(false)
}

/// Parses metadata from a live Stardew Valley save folder using fast head/tail reads.
pub fn inspect_save_folder(docs_path: &Path, save_dir: &Path) -> Result<SaveMetadata> {
    let folder_name = save_dir
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| GardenError::InvalidPath("Invalid save folder name".into()))?
        .to_string();

    let mut main_xml: Option<PathBuf> = None;
    let mut info_xml: Option<PathBuf> = None;

    for entry in fs::read_dir(save_dir)? {
        let entry = entry?;
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if !ft.is_file() {
            continue;
        }
        let p = entry.path();
        let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
        if name == "savegameinfo" && looks_like_savegameinfo_xml(&p) {
            info_xml = Some(p);
        } else if main_xml.is_none() && looks_like_main_save_xml(&p) {
            main_xml = Some(p);
        }
    }

    let head = info_xml
        .as_deref()
        .and_then(|p| read_prefix_utf8(p, 8192))
        .or_else(|| main_xml.as_deref().and_then(|p| read_prefix_utf8(p, 8192)))
        .ok_or_else(|| GardenError::Xml(format!("No valid save XML in {}", save_dir.display())))?;

    let tail = main_xml
        .as_deref()
        .and_then(|p| read_tail_utf8(p, 65536))
        .unwrap_or_else(|| head.clone());

    let farmer_name = xml_extract_tag_str(&head, "name")
        .map(str::to_string)
        .unwrap_or_else(|| folder_name.clone());
    let farm_name = xml_extract_tag_str(&head, "farmName")
        .map(str::to_string)
        .unwrap_or_default();
    let money = xml_extract_tag_str(&head, "money")
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0);

    let season = xml_extract_tag_str(&tail, "currentSeason")
        .or_else(|| xml_extract_tag_str(&head, "seasonForSaveGame"))
        .unwrap_or("spring")
        .to_string();
    let day = xml_extract_tag_str(&tail, "dayOfMonth")
        .or_else(|| xml_extract_tag_str(&head, "dayOfMonthForSaveGame"))
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(1);
    let year = xml_extract_tag_str(&tail, "year")
        .or_else(|| xml_extract_tag_str(&head, "yearForSaveGame"))
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(1);
    let game_version = xml_extract_tag_str(&tail, "gameVersion")
        .or_else(|| xml_extract_tag_str(&head, "gameVersion"))
        .map(str::to_string)
        .unwrap_or_default();
    let unique_id = xml_extract_tag_str(&tail, "uniqueIDForThisGame")
        .or_else(|| xml_extract_tag_str(&head, "uniqueIDForThisGame"))
        .map(str::to_string)
        .unwrap_or_default();

    let has_quicksave = quicksave_json_path(docs_path, &folder_name).is_file();
    let save_slot_count = list_save_slots(docs_path, &folder_name)
        .map(|v| v.len())
        .unwrap_or(0);

    Ok(SaveMetadata {
        folder_name,
        path: save_dir.to_path_buf(),
        farmer_name,
        farm_name,
        season_label: season_label(&season),
        season,
        day,
        year,
        money,
        game_version,
        unique_id,
        has_quicksave,
        save_slot_count,
    })
}

/// Lists all valid Stardew Valley saves in `<docs_path>/.config/StardewValley/Saves`.
pub fn list_saves(docs_path: &Path) -> Result<Vec<SaveMetadata>> {
    let dir = live_saves_dir(docs_path);
    if !dir.is_dir() {
        return Ok(Vec::new());
    }
    let mut saves = Vec::new();
    for entry in fs::read_dir(&dir)? {
        let entry = entry?;
        let p = entry.path();
        if p.is_dir() {
            if let Ok(meta) = inspect_save_folder(docs_path, &p) {
                saves.push(meta);
            }
        }
    }
    saves.sort_by(|a, b| a.folder_name.cmp(&b.folder_name));
    Ok(saves)
}

/// Imports a PC / Android / iOS Stardew Valley save ZIP into Live Saves,
/// normalizing APFS file names (`SaveGameInfo` + `<FolderName>`), handling nested
/// PC/Android archive layouts, synthesizing missing `SaveGameInfo`, restoring
/// companion QuickSave JSONs, and stripping UTF-8 BOMs.
pub fn import_save_zip(docs_path: &Path, zip_path: &Path) -> Result<SaveMetadata> {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = SAVE_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let staging = std::env::temp_dir().join(format!("garden_save_stage_{ts}_{seq}"));
    let _ = fs::remove_dir_all(&staging);
    extract_zip_to_dir(zip_path, &staging)?;

    let res = (|| -> Result<SaveMetadata> {
        let mut candidates = Vec::new();
        collect_main_saves_recursive(&staging, &mut candidates);
        if candidates.is_empty() {
            return Err(GardenError::bilingual(
                "No Stardew Valley SaveGame XML found in archive.",
                "Không tìm thấy tệp SaveGame XML của Stardew Valley trong tệp nén.",
            ));
        }

        // Prefer non-backup, shallower paths first (matches SaveManager.m)
        candidates.sort_by(|a, b| {
            let a_bk = a.to_string_lossy().to_ascii_lowercase().contains("backup");
            let b_bk = b.to_string_lossy().to_ascii_lowercase().contains("backup");
            a_bk.cmp(&b_bk)
                .then_with(|| a.components().count().cmp(&b.components().count()))
                .then_with(|| a.cmp(b))
        });

        let main_xml = &candidates[0];
        let src_dir = main_xml
            .parent()
            .ok_or_else(|| GardenError::InvalidPath("Invalid staged save path".into()))?;
        let orig_file = main_xml
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| GardenError::InvalidPath("Invalid save file name".into()))?;

        let main_raw = fs::read(main_xml)?;
        let main_clean = strip_utf8_bom(&main_raw);

        // Derive canonical folder name: handle generic "SaveGame" files in nested Android/PC ZIPs
        let folder_name = if orig_file.eq_ignore_ascii_case("savegame") || orig_file.len() < 2 {
            let parent_name = src_dir
                .file_name()
                .and_then(|n| n.to_str())
                .filter(|s| !s.starts_with("garden_save_stage_") && !s.starts_with('.'));
            if let Some(pn) = parent_name {
                pn.to_string()
            } else {
                let head = read_prefix_utf8(main_xml, 8192).unwrap_or_default();
                let tail = read_tail_utf8(main_xml, 65536).unwrap_or_default();
                let farmer = xml_extract_tag_str(&head, "name").unwrap_or("Farmer");
                let uid = xml_extract_tag_str(&tail, "uniqueIDForThisGame")
                    .or_else(|| xml_extract_tag_str(&head, "uniqueIDForThisGame"))
                    .unwrap_or("100000000");
                format!("{farmer}_{uid}")
            }
        } else {
            orig_file.to_string()
        };

        let dst_dir = live_saves_dir(docs_path).join(&folder_name);
        fs::create_dir_all(&dst_dir)?;

        // Write main XML (stripped of UTF-8 BOM)
        fs::write(dst_dir.join(&folder_name), main_clean)?;

        // Copy SaveGameInfo (normalized exact APFS casing) and restore companion QuickSave JSON
        let mut wrote_info = false;
        for entry in fs::read_dir(src_dir)? {
            let entry = entry?;
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            let p = entry.path();
            if !ft.is_file() || p == *main_xml {
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            let lo = name.to_ascii_lowercase();
            if lo == "savegameinfo" && looks_like_savegameinfo_xml(&p) {
                let raw = fs::read(&p)?;
                fs::write(dst_dir.join("SaveGameInfo"), strip_utf8_bom(&raw))?;
                wrote_info = true;
            } else if lo.contains("quicksave") && lo.ends_with(".json") {
                let raw = fs::read(&p)?;
                if raw.len() > 2 {
                    let qs_dst = quicksave_json_path(docs_path, &folder_name);
                    if let Some(qp) = qs_dst.parent() {
                        fs::create_dir_all(qp)?;
                    }
                    fs::write(qs_dst, raw)?;
                }
            }
        }

        // Synthesize SaveGameInfo if missing from the archive
        if !wrote_info {
            if let Some(synth) = synthesize_savegameinfo_from_main(main_clean) {
                fs::write(dst_dir.join("SaveGameInfo"), synth)?;
            }
        }

        inspect_save_folder(docs_path, &dst_dir)
    })();

    let _ = fs::remove_dir_all(&staging);
    res
}

fn collect_main_saves_recursive(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut subdirs = Vec::new();
    for e in entries.flatten() {
        let Ok(ft) = e.file_type() else {
            continue;
        };
        let name = e.file_name().to_string_lossy().into_owned();
        if name == "__MACOSX" || name == ".git" || name.starts_with("._") || name == ".DS_Store" {
            continue;
        }
        let p = e.path();
        if ft.is_file() && looks_like_main_save_xml(&p) {
            out.push(p);
        } else if ft.is_dir() {
            subdirs.push(p);
        }
    }
    for sub in subdirs {
        collect_main_saves_recursive(&sub, out);
    }
}

/// Exports a live save folder into a portable `.zip` archive (`<FolderName>/...`).
pub fn export_save_zip(docs_path: &Path, folder_name: &str, out_zip: &Path) -> Result<usize> {
    let src = live_saves_dir(docs_path).join(folder_name);
    if !src.is_dir() {
        return Err(GardenError::InvalidPath(format!(
            "Save folder not found: {folder_name}"
        )));
    }
    zip_directory(&src, out_zip, Some(folder_name))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::zip_io::write_zip_entries;

    fn tmp_dir(tag: &str) -> PathBuf {
        let ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let seq = SAVE_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!("garden_saves_unit_{tag}_{ns}_{seq}"));
        fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn test_xml_extract_tag_zero_alloc_and_edge_cases() {
        let xml = "<SaveGame><player><name>  Hoàng  </name><money>42000</money></player><currentSeason>winter</currentSeason></SaveGame>";
        assert_eq!(xml_extract_tag_str(xml, "name"), Some("Hoàng"));
        assert_eq!(xml_extract_tag_str(xml, "money"), Some("42000"));
        assert_eq!(xml_extract_tag_str(xml, "currentSeason"), Some("winter"));
        assert_eq!(xml_extract_tag(xml, "name"), Some("Hoàng".to_string()));
        assert_eq!(xml_extract_tag_str(xml, "missing"), None);
        assert_eq!(xml_extract_tag_str(xml, ""), None);
        assert_eq!(xml_extract_tag_str("<tag>unclosed", "tag"), None);
    }

    #[test]
    fn test_nested_android_save_zip_and_synthesized_savegameinfo() {
        let docs = tmp_dir("android_zip");
        let zip_path = docs.join("android_nested.zip");

        let main_xml = b"<?xml version=\"1.0\" encoding=\"utf-8\"?><SaveGame><player><name>Minh</name><farmName>Lotus</farmName><money>9999</money></player><dayOfMonth>21</dayOfMonth><currentSeason>summer</currentSeason><year>3</year><uniqueIDForThisGame>112233445</uniqueIDForThisGame><gameVersion>1.6.15</gameVersion></SaveGame>";
        let backup_xml = b"<?xml version=\"1.0\" encoding=\"utf-8\"?><SaveGame><player><name>OldBackup</name><farmName>Old</farmName><money>1</money></player><dayOfMonth>1</dayOfMonth><currentSeason>spring</currentSeason><year>1</year></SaveGame>";

        write_zip_entries(
            &zip_path,
            &[
                ("__MACOSX/._Minh_112233445".into(), b"junk".to_vec()),
                (
                    "Android/data/com.chucklefish.stardewvalley/files/Saves/backup/Minh_112233445/Minh_112233445".into(),
                    backup_xml.to_vec(),
                ),
                (
                    "Android/data/com.chucklefish.stardewvalley/files/Saves/Minh_112233445/Minh_112233445".into(),
                    main_xml.to_vec(),
                ),
                (
                    "Android/data/com.chucklefish.stardewvalley/files/Saves/Minh_112233445/Minh_112233445_quicksave.json".into(),
                    br#"{"day":21,"x":10}"#.to_vec(),
                ),
            ],
        )
        .unwrap();

        let meta = import_save_zip(&docs, &zip_path).unwrap();
        assert_eq!(meta.folder_name, "Minh_112233445");
        assert_eq!(meta.farmer_name, "Minh");
        assert_eq!(meta.farm_name, "Lotus");
        assert_eq!(meta.money, 9999);
        assert_eq!(meta.day, 21);
        assert_eq!(meta.year, 3);
        assert_eq!(meta.season, "summer");
        assert!(meta.has_quicksave);
        // SaveGameInfo was missing in archive -> must have been synthesized
        assert!(meta.path.join("SaveGameInfo").is_file());
        assert!(looks_like_savegameinfo_xml(&meta.path.join("SaveGameInfo")));

        let _ = fs::remove_dir_all(&docs);
    }

    #[test]
    fn test_save_slots_backup_list_restore_and_delete_quicksave() {
        let docs = tmp_dir("slots");
        let folder = "Lan_555666777";
        let live_dir = live_saves_dir(&docs).join(folder);
        fs::create_dir_all(&live_dir).unwrap();

        let orig_xml = b"<?xml version=\"1.0\"?><SaveGame><player><name>Lan</name><farmName>Breeze</farmName><money>500</money></player><dayOfMonth>5</dayOfMonth><currentSeason>spring</currentSeason><year>1</year></SaveGame>";
        fs::write(live_dir.join(folder), orig_xml).unwrap();

        // Create a QuickSave JSON
        let qs_path = quicksave_json_path(&docs, folder);
        fs::create_dir_all(qs_path.parent().unwrap()).unwrap();
        fs::write(&qs_path, br#"{"saved":true}"#).unwrap();

        // Backup live save to Slot1
        let slot = backup_save_to_slot(&docs, folder, "Slot1").unwrap();
        assert_eq!(slot.name, "Slot1");
        assert!(slot.size_bytes > 0);

        let slots = list_save_slots(&docs, folder).unwrap();
        assert_eq!(slots.len(), 1);
        assert_eq!(slots[0].name, "Slot1");

        // Mutate live save money to 99999
        let mutated_xml = b"<?xml version=\"1.0\"?><SaveGame><player><name>Lan</name><farmName>Breeze</farmName><money>99999</money></player><dayOfMonth>6</dayOfMonth><currentSeason>spring</currentSeason><year>1</year></SaveGame>";
        fs::write(live_dir.join(folder), mutated_xml).unwrap();
        assert_eq!(inspect_save_folder(&docs, &live_dir).unwrap().money, 99999);

        // Restore Slot1 -> money reverts to 500
        let restored = restore_save_from_slot(&docs, folder, "Slot1").unwrap();
        assert_eq!(restored.money, 500);
        assert_eq!(restored.day, 5);
        assert_eq!(restored.save_slot_count, 1);
        assert!(restored.has_quicksave);

        // Delete QuickSave
        assert!(delete_quicksave(&docs, folder).unwrap());
        assert!(!delete_quicksave(&docs, folder).unwrap());
        assert!(!inspect_save_folder(&docs, &live_dir).unwrap().has_quicksave);

        // Path traversal rejected
        assert!(backup_save_to_slot(&docs, folder, "../evil").is_err());
        assert!(delete_quicksave(&docs, "../evil").is_err());

        let _ = fs::remove_dir_all(&docs);
    }
}
