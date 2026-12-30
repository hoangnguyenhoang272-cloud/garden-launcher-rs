//! `garden-packager` — Rust CLI replacing `scripts/package_embedded.py`.
//! Supports inspecting, preparing, validating 64-bit Mach-O binaries and packaging iOS `.ipa` files.

mod macho;

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process;
use std::time::{SystemTime, UNIX_EPOCH};

use garden_core::zip_io::{
    extract_zip_to_dir, read_zip_entries, sanitize_zip_entry_path, zip_directory,
};

const FRAMEWORK_NAME: &str = "SDVModGarden";
const APP_PREFIX: &str = "Payload/SDViOS.app";

const MIT_RUNTIME_HELPERS: &[&str] = &[
    "System.Data.HashFunction.Interfaces.dll",
    "System.Data.HashFunction.xxHash.dll",
    "TextCopy.dll",
];

const COMPAT_HELPER_DLLS: &[&str] = &[
    "GalaxyCSharp.dll",
    "Steamworks.NET.dll",
    "Microsoft.Extensions.DependencyInjection.Abstractions.dll",
    "System.Data.HashFunction.Core.dll",
];

fn print_usage() {
    eprintln!(
        "garden-packager v{}\n\
         Usage:\n\
         \x20 garden-packager inspect <macho>\n\
         \x20 garden-packager prepare <macho> [--inject-dylib <path>] [--sig-capacity <bytes>]\n\
         \x20 garden-packager validate <macho> [--dylib] [--no-chained] [--no-sig-magic]\n\
         \x20 garden-packager package --base <base.ipa> --dylib <SDVModGarden> --out <out.ipa> \\\n\
         \x20   [--launcher-only] [--smapi-from <ipa>] [--jit] [--universal-js <path>] [--min-ios <ver>]",
        env!("CARGO_PKG_VERSION")
    );
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || args[0] == "-h" || args[0] == "--help" {
        print_usage();
        return;
    }

    let result = match args[0].as_str() {
        "inspect" => cmd_inspect(&args[1..]),
        "prepare" => cmd_prepare(&args[1..]),
        "validate" => cmd_validate(&args[1..]),
        "package" => cmd_package(&args[1..]),
        other => Err(format!("Unknown subcommand: {other}")),
    };

    if let Err(e) = result {
        eprintln!("Error: {e}");
        process::exit(1);
    }
}

fn cmd_inspect(args: &[String]) -> Result<(), String> {
    let path = args.first().ok_or("Missing <macho> path")?;
    let data = fs::read(path).map_err(|e| format!("Read {path}: {e}"))?;
    let rep = macho::inspect_macho(&data)?;
    println!("File: {path} ({} bytes)", rep.file_len);
    println!(
        "Type: {} | Load commands: {} ({} bytes)",
        match rep.filetype {
            macho::MH_EXECUTE => "MH_EXECUTE",
            macho::MH_DYLIB => "MH_DYLIB",
            other => {
                println!("  raw filetype: {other}");
                "OTHER"
            }
        },
        rep.ncmds,
        rep.sizeofcmds
    );
    if let Some(id) = &rep.id_dylib {
        println!("Install Name (LC_ID_DYLIB): {id}");
    }
    println!(
        "Chained Fixups: {} | Dylinker: {} | Code Signature: {:?}",
        rep.has_chained_fixups, rep.has_dylinker, rep.code_signature
    );
    println!("Segments ({}):", rep.segments.len());
    for seg in &rep.segments {
        println!(
            "  {:14} vm=0x{:012x}+0x{:x} file=0x{:x}+0x{:x} sects={}",
            seg.name, seg.vmaddr, seg.vmsize, seg.fileoff, seg.filesize, seg.nsects
        );
    }
    if !rep.dylibs.is_empty() {
        println!("Linked Dylibs ({}):", rep.dylibs.len());
        for d in &rep.dylibs {
            println!("  {d}");
        }
    }
    Ok(())
}

fn cmd_prepare(args: &[String]) -> Result<(), String> {
    let path = args.first().ok_or("Missing <macho> path")?;
    let mut inject: Option<String> = None;
    let mut sig_cap: usize = 128 * 1024;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--inject-dylib" => {
                i += 1;
                inject = Some(args.get(i).ok_or("Missing value for --inject-dylib")?.clone());
            }
            "--sig-capacity" => {
                i += 1;
                let s = args.get(i).ok_or("Missing value for --sig-capacity")?;
                sig_cap = s.parse::<usize>().map_err(|_| "Invalid --sig-capacity")?;
            }
            other => return Err(format!("Unknown flag: {other}")),
        }
        i += 1;
    }
    macho::prepare_binary_file(Path::new(path), inject.as_deref(), sig_cap)?;
    println!("Prepared Mach-O binary: {path}");
    Ok(())
}

fn cmd_validate(args: &[String]) -> Result<(), String> {
    let path = args.first().ok_or("Missing <macho> path")?;
    let mut is_dylib = false;
    let mut require_chained = true;
    let mut require_sig_magic = true;
    for flag in &args[1..] {
        match flag.as_str() {
            "--dylib" => is_dylib = true,
            "--no-chained" => require_chained = false,
            "--no-sig-magic" => require_sig_magic = false,
            other => return Err(format!("Unknown flag: {other}")),
        }
    }
    let data = fs::read(path).map_err(|e| format!("Read {path}: {e}"))?;
    macho::validate_macho(&data, path, is_dylib, require_chained, require_sig_magic)?;
    println!("VALID Mach-O: {path}");
    Ok(())
}

/// Recursively copies `src` directory into `dst`, skipping `.xml` doc files.
fn copy_dir_skip_xml(src: &Path, dst: &Path) -> Result<(), String> {
    fs::create_dir_all(dst).map_err(|e| format!("Create {}: {e}", dst.display()))?;
    for entry in fs::read_dir(src).map_err(|e| format!("ReadDir {}: {e}", src.display()))? {
        let entry = entry.map_err(|e| e.to_string())?;
        let path = entry.path();
        let target = dst.join(entry.file_name());
        if path.is_dir() {
            copy_dir_skip_xml(&path, &target)?;
        } else if path.is_file() {
            let is_xml = path
                .extension()
                .and_then(|e| e.to_str())
                .map_or(false, |e| e.eq_ignore_ascii_case("xml"));
            if !is_xml {
                fs::copy(&path, &target)
                    .map_err(|e| format!("Copy {} -> {}: {e}", path.display(), target.display()))?;
            }
        }
    }
    Ok(())
}

/// Recursively removes `*.aotdata.arm64` files inside `dir` (unused in JIT builds).
fn remove_aotdata_files(dir: &Path) -> Result<(), String> {
    for entry in fs::read_dir(dir).map_err(|e| format!("ReadDir {}: {e}", dir.display()))? {
        let entry = entry.map_err(|e| e.to_string())?;
        let path = entry.path();
        if path.is_dir() {
            remove_aotdata_files(&path)?;
        } else if path.is_file() {
            if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                if name.ends_with(".aotdata.arm64") {
                    let _ = fs::remove_file(&path);
                }
            }
        }
    }
    Ok(())
}

/// Bundles open-source SMAPI and MIT runtime helpers for `--launcher-only` builds,
/// reading from the extracted base app if present or falling back to `--smapi-from <ipa>`.
fn bundle_smapi_for_launcher(
    app_dir: &Path,
    fw_dir: &Path,
    smapi_from: Option<&Path>,
) -> Result<(), String> {
    let smapi_dir = fw_dir.join("BundledSMAPI");
    fs::create_dir_all(&smapi_dir).map_err(|e| e.to_string())?;

    let local_smapi_dll = app_dir
        .join("BundledCompatibility")
        .join("StardewModdingAPI.dll");

    if local_smapi_dll.is_file() {
        fs::copy(&local_smapi_dll, smapi_dir.join("StardewModdingAPI.dll"))
            .map_err(|e| format!("Copy StardewModdingAPI.dll: {e}"))?;
        let local_si = app_dir.join("BundledGame").join("smapi-internal");
        if local_si.is_dir() {
            copy_dir_skip_xml(&local_si, &smapi_dir.join("smapi-internal"))?;
        }
        for helper in MIT_RUNTIME_HELPERS {
            let dst = app_dir.join(helper);
            let src = app_dir.join("BundledGame").join(helper);
            if !dst.exists() && src.is_file() {
                fs::copy(&src, &dst).map_err(|e| format!("Copy {helper}: {e}"))?;
            }
        }
        return Ok(());
    }

    let Some(smapi_ipa) = smapi_from else {
        return Ok(());
    };
    if !smapi_ipa.is_file() {
        return Err(format!(
            "--smapi-from archive not found: {}",
            smapi_ipa.display()
        ));
    }

    let entries = read_zip_entries(smapi_ipa)
        .map_err(|e| format!("Read --smapi-from {}: {e}", smapi_ipa.display()))?;
    let smapi_dll_key = format!("{APP_PREFIX}/BundledCompatibility/StardewModdingAPI.dll");
    let si_prefix = format!("{APP_PREFIX}/BundledGame/smapi-internal/");

    for entry in entries {
        if entry.is_dir {
            continue;
        }
        let name = entry.name.replace('\\', "/");
        if name == smapi_dll_key {
            fs::write(smapi_dir.join("StardewModdingAPI.dll"), &entry.data)
                .map_err(|e| format!("Write StardewModdingAPI.dll: {e}"))?;
        } else if let Some(rel) = name.strip_prefix(&si_prefix) {
            if rel.to_ascii_lowercase().ends_with(".xml") {
                continue;
            }
            let safe_rel = sanitize_zip_entry_path(rel).map_err(|e| e.to_string())?;
            if safe_rel.as_os_str().is_empty() {
                continue;
            }
            let dst = smapi_dir.join("smapi-internal").join(safe_rel);
            if let Some(parent) = dst.parent() {
                fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
            fs::write(&dst, &entry.data).map_err(|e| format!("Write {}: {e}", dst.display()))?;
        } else {
            for helper in MIT_RUNTIME_HELPERS {
                let mkey = format!("{APP_PREFIX}/BundledGame/{helper}");
                if name == mkey {
                    let dst = app_dir.join(helper);
                    if !dst.exists() {
                        fs::write(&dst, &entry.data).map_err(|e| format!("Write {helper}: {e}"))?;
                    }
                }
            }
            for helper in COMPAT_HELPER_DLLS {
                let hkey = format!("{APP_PREFIX}/{helper}");
                if name == hkey {
                    let dst = app_dir.join(helper);
                    if !dst.exists() {
                        fs::write(&dst, &entry.data).map_err(|e| format!("Write {helper}: {e}"))?;
                    }
                }
            }
        }
    }
    Ok(())
}

fn cmd_package(args: &[String]) -> Result<(), String> {
    let mut base: Option<PathBuf> = None;
    let mut dylib: Option<PathBuf> = None;
    let mut out: Option<PathBuf> = None;
    let mut launcher_only = false;
    let mut smapi_from: Option<PathBuf> = None;
    let mut jit = false;
    let mut universal_js: Option<PathBuf> = None;
    let mut min_ios_override: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--base" => {
                i += 1;
                base = Some(PathBuf::from(args.get(i).ok_or("Missing --base")?));
            }
            "--dylib" => {
                i += 1;
                dylib = Some(PathBuf::from(args.get(i).ok_or("Missing --dylib")?));
            }
            "--out" => {
                i += 1;
                out = Some(PathBuf::from(args.get(i).ok_or("Missing --out")?));
            }
            "--launcher-only" => launcher_only = true,
            "--smapi-from" => {
                i += 1;
                smapi_from = Some(PathBuf::from(args.get(i).ok_or("Missing --smapi-from")?));
            }
            "--jit" => jit = true,
            "--universal-js" => {
                i += 1;
                universal_js = Some(PathBuf::from(args.get(i).ok_or("Missing --universal-js")?));
            }
            "--min-ios" => {
                i += 1;
                min_ios_override = Some(args.get(i).ok_or("Missing --min-ios")?.clone());
            }
            other => return Err(format!("Unknown flag: {other}")),
        }
        i += 1;
    }

    let base = base.ok_or("Missing --base <base.ipa>")?;
    let dylib = dylib.ok_or("Missing --dylib <SDVModGarden>")?;
    let out = out.ok_or("Missing --out <out.ipa>")?;
    let min_ios = min_ios_override.unwrap_or_else(|| {
        if jit {
            String::from("16.0")
        } else {
            String::from("14.0")
        }
    });

    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let staging = env::temp_dir().join(format!("garden_pkg_{ts}"));
    let _ = fs::remove_dir_all(&staging);

    let res = (|| -> Result<(), String> {
        extract_zip_to_dir(&base, &staging).map_err(|e| e.to_string())?;
        let app_dir = staging.join(APP_PREFIX);
        if !app_dir.is_dir() {
            return Err(format!("Base IPA missing {APP_PREFIX}"));
        }

        let fw_dir = app_dir
            .join("Frameworks")
            .join(format!("{FRAMEWORK_NAME}.framework"));
        fs::create_dir_all(&fw_dir).map_err(|e| e.to_string())?;

        if launcher_only {
            bundle_smapi_for_launcher(&app_dir, &fw_dir, smapi_from.as_deref())?;
            for strip in ["BundledGame", "BundledCompatibility"] {
                let p = app_dir.join(strip);
                if p.exists() {
                    let _ = fs::remove_dir_all(p);
                }
            }
        }

        if jit {
            remove_aotdata_files(&app_dir)?;
            if let Some(ujs) = &universal_js {
                if !ujs.is_file() {
                    return Err(format!("--universal-js file not found: {}", ujs.display()));
                }
                fs::copy(ujs, app_dir.join("universal.js"))
                    .map_err(|e| format!("Copy universal.js: {e}"))?;
            }
            let xcent = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
                         <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
                         <plist version=\"1.0\">\n<dict>\n\
                         \t<key>get-task-allow</key>\n\
                         \t<true/>\n\
                         </dict>\n</plist>\n";
            fs::write(app_dir.join("archived-expanded-entitlements.xcent"), xcent)
                .map_err(|e| format!("Write JIT entitlements: {e}"))?;
        } else {
            // Remove stale debug entitlements that conflict with Enterprise/TXM signers on iOS 26/27
            let stale_xcent = app_dir.join("archived-expanded-entitlements.xcent");
            if stale_xcent.is_file() {
                let _ = fs::remove_file(stale_xcent);
            }
        }

        // Install SDVModGarden.framework
        let fw_bin = fw_dir.join(FRAMEWORK_NAME);
        fs::copy(&dylib, &fw_bin).map_err(|e| format!("Copy framework dylib: {e}"))?;
        macho::prepare_binary_file(&fw_bin, None, 48 * 1024)?;

        // Write framework Info.plist
        let fw_bundle_id = if jit {
            "dev.stardewmobile.gardenkit.jit"
        } else {
            "dev.stardewmobile.gardenkit"
        };
        let plist = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
             <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
             <plist version=\"1.0\">\n<dict>\n\
             \t<key>CFBundleExecutable</key><string>{FRAMEWORK_NAME}</string>\n\
             \t<key>CFBundleName</key><string>{FRAMEWORK_NAME}</string>\n\
             \t<key>CFBundleIdentifier</key><string>{fw_bundle_id}</string>\n\
             \t<key>CFBundlePackageType</key><string>FMWK</string>\n\
             \t<key>CFBundleVersion</key><string>30016</string>\n\
             \t<key>CFBundleShortVersionString</key><string>3.0.16</string>\n\
             \t<key>MinimumOSVersion</key><string>{min_ios}</string>\n\
             \t<key>CFBundleSupportedPlatforms</key><array><string>iPhoneOS</string></array>\n\
             </dict>\n</plist>\n"
        );
        fs::write(fw_dir.join("Info.plist"), plist).map_err(|e| e.to_string())?;

        // Inject LC_LOAD_DYLIB into host executable Payload/SDViOS.app/SDViOS
        let host_bin = app_dir.join("SDViOS");
        if host_bin.is_file() {
            let dep = format!(
                "@executable_path/Frameworks/{FRAMEWORK_NAME}.framework/{FRAMEWORK_NAME}"
            );
            let host_sig_cap = if jit { 256 * 1024 } else { 128 * 1024 };
            macho::prepare_binary_file(&host_bin, Some(&dep), host_sig_cap)?;
        }

        // Post-package Mach-O validation before signing (require_sig_magic = false)
        let fw_bytes = fs::read(&fw_bin).map_err(|e| format!("Read {FRAMEWORK_NAME}: {e}"))?;
        macho::validate_macho(&fw_bytes, FRAMEWORK_NAME, true, false, false)?;
        if host_bin.is_file() {
            let host_bytes = fs::read(&host_bin).map_err(|e| format!("Read SDViOS: {e}"))?;
            macho::validate_macho(&host_bytes, "SDViOS", false, false, false)?;
        }

        let files_written =
            zip_directory(&staging, &out, None).map_err(|e| format!("Zip IPA: {e}"))?;
        println!(
            "Packaged {} ({files_written} files). Sign with zsign / Xcode before installing on iOS.",
            out.display()
        );
        Ok(())
    })();

    let _ = fs::remove_dir_all(&staging);
    res
}

#[cfg(test)]
mod tests {
    use super::*;
    use garden_core::zip_io::write_zip_entries;

    fn make_minimal_macho(filetype: u32) -> Vec<u8> {
        let mut buf = vec![0u8; 0x8000];
        buf[0..4].copy_from_slice(&macho::MH_MAGIC_64.to_le_bytes());
        buf[4..8].copy_from_slice(&0x0100_000cu32.to_le_bytes());
        buf[12..16].copy_from_slice(&filetype.to_le_bytes());
        buf[16..20].copy_from_slice(&2u32.to_le_bytes());
        buf[20..24].copy_from_slice(&(72u32 * 2).to_le_bytes());

        // __TEXT
        let p0 = 32;
        buf[p0..p0 + 4].copy_from_slice(&macho::LC_SEGMENT_64.to_le_bytes());
        buf[p0 + 4..p0 + 8].copy_from_slice(&72u32.to_le_bytes());
        buf[p0 + 8..p0 + 14].copy_from_slice(b"__TEXT");
        buf[p0 + 24..p0 + 32].copy_from_slice(&0x1_0000_0000u64.to_le_bytes());
        buf[p0 + 32..p0 + 40].copy_from_slice(&0x4000u64.to_le_bytes());
        buf[p0 + 48..p0 + 56].copy_from_slice(&0x4000u64.to_le_bytes());

        // __LINKEDIT
        let p1 = p0 + 72;
        buf[p1..p1 + 4].copy_from_slice(&macho::LC_SEGMENT_64.to_le_bytes());
        buf[p1 + 4..p1 + 8].copy_from_slice(&72u32.to_le_bytes());
        buf[p1 + 8..p1 + 18].copy_from_slice(b"__LINKEDIT");
        buf[p1 + 24..p1 + 32].copy_from_slice(&0x1_0000_4000u64.to_le_bytes());
        buf[p1 + 32..p1 + 40].copy_from_slice(&0x4000u64.to_le_bytes());
        buf[p1 + 40..p1 + 48].copy_from_slice(&0x4000u64.to_le_bytes());
        buf[p1 + 48..p1 + 56].copy_from_slice(&0x4000u64.to_le_bytes());
        buf
    }

    #[test]
    fn test_package_jit_launcher_only_with_smapi_from_and_universal_js() {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = env::temp_dir().join(format!("garden_pkg_test_{ts}"));
        fs::create_dir_all(&dir).unwrap();

        let base_ipa = dir.join("base.ipa");
        let smapi_ipa = dir.join("smapi.ipa");
        let dylib_path = dir.join("SDVModGarden");
        let ujs_path = dir.join("universal.js");
        let out_ipa = dir.join("out.ipa");

        write_zip_entries(
            &base_ipa,
            &[
                (
                    format!("{APP_PREFIX}/SDViOS"),
                    make_minimal_macho(macho::MH_EXECUTE),
                ),
                (format!("{APP_PREFIX}/Game.aotdata.arm64"), b"aot".to_vec()),
                (
                    format!("{APP_PREFIX}/BundledGame/Stardew Valley.dll"),
                    b"prop".to_vec(),
                ),
            ],
        )
        .unwrap();

        write_zip_entries(
            &smapi_ipa,
            &[
                (
                    format!("{APP_PREFIX}/BundledCompatibility/StardewModdingAPI.dll"),
                    b"smapi-dll".to_vec(),
                ),
                (
                    format!("{APP_PREFIX}/BundledGame/smapi-internal/metadata.json"),
                    b"{}".to_vec(),
                ),
                (
                    format!("{APP_PREFIX}/BundledGame/smapi-internal/doc.xml"),
                    b"<doc/>".to_vec(),
                ),
                (
                    format!("{APP_PREFIX}/BundledGame/TextCopy.dll"),
                    b"textcopy".to_vec(),
                ),
                (
                    format!("{APP_PREFIX}/GalaxyCSharp.dll"),
                    b"galaxy".to_vec(),
                ),
            ],
        )
        .unwrap();

        fs::write(&dylib_path, make_minimal_macho(macho::MH_DYLIB)).unwrap();
        fs::write(&ujs_path, b"// universal.js TXM hook\n").unwrap();

        let args: Vec<String> = vec![
            "--base".into(),
            base_ipa.to_string_lossy().into_owned(),
            "--dylib".into(),
            dylib_path.to_string_lossy().into_owned(),
            "--out".into(),
            out_ipa.to_string_lossy().into_owned(),
            "--launcher-only".into(),
            "--smapi-from".into(),
            smapi_ipa.to_string_lossy().into_owned(),
            "--jit".into(),
            "--universal-js".into(),
            ujs_path.to_string_lossy().into_owned(),
        ];

        cmd_package(&args).unwrap();

        let out_entries = read_zip_entries(&out_ipa).unwrap();
        let names: Vec<&str> = out_entries.iter().map(|e| e.name.as_str()).collect();
        assert!(names.contains(&"Payload/SDViOS.app/universal.js"));
        assert!(names.contains(&"Payload/SDViOS.app/archived-expanded-entitlements.xcent"));
        assert!(names.contains(
            &"Payload/SDViOS.app/Frameworks/SDVModGarden.framework/BundledSMAPI/StardewModdingAPI.dll"
        ));
        assert!(names.contains(
            &"Payload/SDViOS.app/Frameworks/SDVModGarden.framework/BundledSMAPI/smapi-internal/metadata.json"
        ));
        assert!(names.contains(&"Payload/SDViOS.app/TextCopy.dll"));
        assert!(names.contains(&"Payload/SDViOS.app/GalaxyCSharp.dll"));
        assert!(!names.iter().any(|n| n.ends_with(".aotdata.arm64")));
        assert!(!names.iter().any(|n| n.ends_with(".xml")));
        assert!(!names.iter().any(|n| n.contains("BundledGame")));
        assert!(!names.iter().any(|n| n.contains("BundledCompatibility")));

        let _ = fs::remove_dir_all(&dir);
    }
}
