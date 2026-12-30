//! `garden-core` — Rust rewrite of Garden Launcher iOS core engine.
//!
//! Modules:
//! - [`localization`] — Bilingual VI/EN runtime localization
//! - [`config`] — `UiConfig` (`sdv_menubar.cfg`, `touch_overlay_config.json`) & `PerfConfig`
//! - [`network`] — POSIX IPv4 LAN interface discovery & Stardew Co-op UDP 24642 probe
//! - [`ram`] — RAM footprint & Jetsam budget monitor
//! - [`history`] — Transactional install journal with SHA-256 rollback verification
//! - [`mods`] — SMAPI Mod Manager (ZIP install, profiles, APFS case-fix, diagnostics)
//! - [`saves`] — Cross-platform Stardew Valley Save Manager (XML head/tail, BOM strip, ZIP)
//! - [`harmony`] — Dual Harmony Engine (0% JIT Interpreter Detour + ARM64 JIT C ABI)
//! - [`ffi`] — C FFI exports for iOS UIKit / SwiftUI bridge

pub mod config;
pub mod error;
pub mod ffi;
pub mod harmony;
pub mod history;
pub mod json;
pub mod localization;
pub mod mods;
pub mod network;
pub mod ram;
pub mod saves;
pub mod sha256;
pub mod zip_io;

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn tmp_dir(tag: &str) -> std::path::PathBuf {
        let ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let p = std::env::temp_dir().join(format!("garden_rs_test_{tag}_{ns}"));
        fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn test_sha256_known_vector() {
        assert_eq!(
            sha256::sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256::sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn test_json5_bom_comments_and_trailing_commas() {
        let raw = "\u{FEFF}{\n  // SMAPI comment\n  \"Name\": \"SpaceCore\", /* inline */\n  \"Version\": \"1.25.0\",\n  \"Dependencies\": [{\"UniqueID\": \"a.b\",},],\n}";
        let val = json::parse_json_bytes(raw.as_bytes()).unwrap();
        assert_eq!(val.get_ci("name").unwrap().as_str(), Some("SpaceCore"));
        assert_eq!(val.get_ci("version").unwrap().as_str(), Some("1.25.0"));
        assert_eq!(val.get_ci("dependencies").unwrap().as_array().unwrap().len(), 1);
    }

    #[test]
    fn test_uiconfig_roundtrip_and_clamping() {
        let docs = tmp_dir("uiconfig");
        let mut cfg = config::UiConfig::default();
        cfg.menu_bar_scale = 1.45;
        cfg.left_handed = true;
        cfg.mouse_mode = 1;
        cfg.save_to_documents(&docs).unwrap();

        let loaded = config::UiConfig::load_from_documents(&docs);
        assert!((loaded.menu_bar_scale - 1.45).abs() < 0.01);
        assert!(loaded.left_handed);
        assert_eq!(loaded.mouse_mode, 1);

        let _ = fs::remove_dir_all(&docs);
    }

    #[test]
    fn test_mod_zip_install_apfs_fix_profiles_and_undo() {
        let docs = tmp_dir("mods_docs");
        let support = tmp_dir("mods_sup");
        let zip_path = docs.join("test_mod.zip");

        let manifest = r#"{
            // Test SMAPI Mod
            "Name": "Awesome Mod",
            "Author": "Tester",
            "Version": "1.0.0",
            "UniqueID": "Tester.AwesomeMod",
            "EntryDll": "AwesomeMod.dll",
            "Dependencies": [
                { "UniqueID": "Missing.Core", "IsRequired": true },
            ],
        }"#;
        zip_io::write_zip_entries(
            &zip_path,
            &[
                ("AwesomeMod/Manifest.json".into(), manifest.as_bytes().to_vec()),
                ("AwesomeMod/awesomemod.dll".into(), b"MZ-FAKE-DLL".to_vec()),
                ("AwesomeMod/Config.json".into(), b"{\"Enabled\": true}".to_vec()),
            ],
        )
        .unwrap();

        let hm = history::HistoryManager::new(&support, &docs);
        let installed = mods::install_mod_zip(&docs, &zip_path, Some(&hm)).unwrap();
        assert_eq!(installed.len(), 1);
        assert_eq!(installed[0].manifest.unique_id, "Tester.AwesomeMod");
        // APFS case fix should have renamed Manifest.json -> manifest.json & awesomemod.dll -> AwesomeMod.dll
        assert!(docs.join("Mods/AwesomeMod/manifest.json").is_file());
        assert!(docs.join("Mods/AwesomeMod/AwesomeMod.dll").is_file());
        assert!(docs.join("Mods/AwesomeMod/config.json").is_file());

        let scanned = mods::scan_mods(&docs).unwrap();
        assert_eq!(scanned.len(), 1);
        assert!(scanned[0].enabled);
        assert!(scanned[0].has_config);

        let diags = mods::diagnose_mods(&scanned);
        assert_eq!(diags.len(), 1);
        assert!(diags[0].message.contains("Missing.Core"));

        // Profile snapshot & toggle
        let mut profiles = mods::ModProfiles::default();
        assert_eq!(profiles.snapshot_current(&docs, "Default").unwrap(), 1);
        let disabled_path = mods::set_mod_enabled(&scanned[0].path, false).unwrap();
        assert!(disabled_path
            .file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .starts_with('.'));
        assert_eq!(profiles.apply(&docs, "Default").unwrap(), 1);
        assert!(mods::scan_mods(&docs).unwrap()[0].enabled);

        // Strict SHA-256 Undo install should cleanly remove all 3 installed files
        let restored = hm.undo_latest(false).unwrap();
        assert_eq!(restored, 3);
        assert!(!docs.join("Mods/AwesomeMod/manifest.json").exists());

        let _ = fs::remove_dir_all(&docs);
        let _ = fs::remove_dir_all(&support);
    }

    #[test]
    fn test_save_import_inspect_and_export() {
        let docs = tmp_dir("saves");
        let in_zip = docs.join("farm_import.zip");
        let out_zip = docs.join("farm_export.zip");

        let mut main_xml = vec![0xEF, 0xBB, 0xBF]; // UTF-8 BOM
        main_xml.extend_from_slice(
            b"<?xml version=\"1.0\" encoding=\"utf-8\"?><SaveGame><player><name>Hoang</name><farmName>Garden</farmName><money>12500</money></player><locations></locations><dayOfMonth>14</dayOfMonth><currentSeason>fall</currentSeason><year>2</year><uniqueIDForThisGame>987654321</uniqueIDForThisGame><gameVersion>1.6.15</gameVersion></SaveGame>",
        );
        let info_xml = b"<Farmer><name>Hoang</name><farmName>Garden</farmName><money>12500</money></Farmer>";

        zip_io::write_zip_entries(
            &in_zip,
            &[
                ("Hoang_987654321/Hoang_987654321".into(), main_xml),
                ("Hoang_987654321/savegameinfo".into(), info_xml.to_vec()),
            ],
        )
        .unwrap();

        let meta = saves::import_save_zip(&docs, &in_zip).unwrap();
        assert_eq!(meta.farmer_name, "Hoang");
        assert_eq!(meta.farm_name, "Garden");
        assert_eq!(meta.money, 12500);
        assert_eq!(meta.day, 14);
        assert_eq!(meta.year, 2);
        assert_eq!(meta.season, "fall");
        assert_eq!(meta.game_version, "1.6.15");

        // Verify BOM stripped & SaveGameInfo normalized
        let live_main = fs::read(meta.path.join("Hoang_987654321")).unwrap();
        assert!(!live_main.starts_with(&[0xEF, 0xBB, 0xBF]));
        assert!(meta.path.join("SaveGameInfo").is_file());

        // Export back to ZIP
        let exported_count = saves::export_save_zip(&docs, "Hoang_987654321", &out_zip).unwrap();
        assert_eq!(exported_count, 2);
        assert!(out_zip.is_file());

        let _ = fs::remove_dir_all(&docs);
    }

    #[test]
    fn test_harmony_engine_detour_lifecycle() {
        let mut fake_orig: u64 = 1;
        let mut fake_repl: u64 = 2;
        let orig_ptr = (&mut fake_orig as *mut u64) as *mut std::ffi::c_void;
        let repl_ptr = (&mut fake_repl as *mut u64) as *mut std::ffi::c_void;

        assert_eq!(harmony::sdv_harmony_is_enabled(), 1);
        assert_eq!(
            harmony::sdv_harmony_get_mode(),
            harmony::HarmonyMode::InterpreterDetour as i32
        );
        unsafe {
            assert_eq!(harmony::sdv_harmony_detour(orig_ptr, repl_ptr), 0);
            assert!(harmony::sdv_harmony_get_detour_count() >= 1);
            assert_eq!(harmony::sdv_harmony_undetour(orig_ptr), 0);
        }
    }
}
