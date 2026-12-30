//! 64-bit Mach-O parser, `LC_LOAD_DYLIB` injector, `LC_CODE_SIGNATURE` resizer,
//! and iOS 14–27+ dyld validator.
//! Direct Rust rewrite of `prepare_binary` & `validate_macho` in `scripts/package_embedded.py`.

use std::fs;
use std::path::Path;

pub const MH_MAGIC_64: u32 = 0xfeed_facf;
pub const FAT_MAGIC: u32 = 0xcafe_babe;
pub const FAT_CIGAM: u32 = 0xbeba_feca;
pub const FAT_MAGIC_64: u32 = 0xcafe_babf;
pub const FAT_CIGAM_64: u32 = 0xbfba_feca;

pub const MH_EXECUTE: u32 = 2;
pub const MH_DYLIB: u32 = 6;

pub const LC_LOAD_DYLIB: u32 = 0x0c;
pub const LC_ID_DYLIB: u32 = 0x0d;
pub const LC_LOAD_DYLINKER: u32 = 0x0e;
pub const LC_SEGMENT_64: u32 = 0x19;
pub const LC_CODE_SIGNATURE: u32 = 0x1d;
pub const LC_DYLD_CHAINED_FIXUPS: u32 = 0x8000_0034;

const SECTION_TYPE_MASK: u32 = 0xff;
const S_ZEROFILL: u32 = 0x1;
const S_GB_ZEROFILL: u32 = 0xc;
const S_THREAD_LOCAL_ZEROFILL: u32 = 0x12;

pub const CSMAGIC_EMBEDDED_SIGNATURE: [u8; 4] = [0xfa, 0xde, 0x0c, 0xc0];
pub const PAGE_SIZE_16K: u64 = 0x4000;

#[derive(Debug, Clone)]
pub struct SectionInfo {
    pub sectname: String,
    pub segname: String,
    pub addr: u64,
    pub size: u64,
    pub offset: u32,
    pub flags: u32,
}

#[derive(Debug, Clone)]
pub struct SegmentInfo {
    pub name: String,
    pub vmaddr: u64,
    pub vmsize: u64,
    pub fileoff: u64,
    pub filesize: u64,
    pub nsects: u32,
    pub sections: Vec<SectionInfo>,
}

#[derive(Debug, Clone)]
pub struct MachoReport {
    pub filetype: u32,
    pub ncmds: u32,
    pub sizeofcmds: u32,
    pub segments: Vec<SegmentInfo>,
    pub id_dylib: Option<String>,
    pub dylibs: Vec<String>,
    pub has_chained_fixups: bool,
    pub has_dylinker: bool,
    pub code_signature: Option<(u32, u32)>,
    pub file_len: usize,
}

fn read_u32(data: &[u8], off: usize) -> Result<u32, String> {
    let slice = data
        .get(off..off + 4)
        .ok_or_else(|| format!("Unexpected EOF reading u32 at 0x{off:x}"))?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_u64(data: &[u8], off: usize) -> Result<u64, String> {
    let slice = data
        .get(off..off + 8)
        .ok_or_else(|| format!("Unexpected EOF reading u64 at 0x{off:x}"))?;
    Ok(u64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

fn write_u32(data: &mut [u8], off: usize, val: u32) {
    data[off..off + 4].copy_from_slice(&val.to_le_bytes());
}

fn write_u64(data: &mut [u8], off: usize, val: u64) {
    data[off..off + 8].copy_from_slice(&val.to_le_bytes());
}

fn parse_fixed_cstr(raw: &[u8]) -> String {
    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    String::from_utf8_lossy(&raw[..end]).into_owned()
}

fn parse_dylib_name(data: &[u8], pos: usize, cmdsize: usize) -> Result<String, String> {
    if cmdsize < 24 {
        return Err(format!(
            "Invalid dylib load command size {cmdsize} at 0x{pos:x}"
        ));
    }
    let name_off = read_u32(data, pos + 8)? as usize;
    if name_off < 24 || name_off >= cmdsize {
        return Err(format!(
            "Invalid dylib name offset {name_off} (cmdsize {cmdsize}) at 0x{pos:x}"
        ));
    }
    Ok(parse_fixed_cstr(&data[pos + name_off..pos + cmdsize]))
}

fn check_thin_macho64(data: &[u8]) -> Result<(), String> {
    if data.len() < 32 {
        return Err("File too small to be a 64-bit Mach-O".into());
    }
    let magic = read_u32(data, 0)?;
    if matches!(magic, FAT_MAGIC | FAT_CIGAM | FAT_MAGIC_64 | FAT_CIGAM_64) {
        return Err(format!(
            "Fat/universal Mach-O binary detected (magic 0x{magic:08x}); extract a thin arm64 slice first (e.g. `lipo -thin arm64`)"
        ));
    }
    if magic != MH_MAGIC_64 {
        return Err(format!(
            "Expected thin 64-bit Mach-O (0xfeedfacf), got 0x{magic:08x}"
        ));
    }
    Ok(())
}

pub fn inspect_macho(data: &[u8]) -> Result<MachoReport, String> {
    check_thin_macho64(data)?;
    let filetype = read_u32(data, 12)?;
    let ncmds = read_u32(data, 16)?;
    let sizeofcmds = read_u32(data, 20)?;
    let cmds_end = 32usize
        .checked_add(sizeofcmds as usize)
        .ok_or("Mach-O sizeofcmds overflow")?;
    if cmds_end > data.len() {
        return Err(format!(
            "Mach-O load commands end (0x{cmds_end:x}) exceeds file length (0x{:x})",
            data.len()
        ));
    }

    let mut pos = 32usize;
    let mut segments = Vec::new();
    let mut id_dylib = None;
    let mut dylibs = Vec::new();
    let mut has_chained_fixups = false;
    let mut has_dylinker = false;
    let mut code_signature = None;

    for _ in 0..ncmds {
        if pos + 8 > cmds_end {
            return Err(format!(
                "Load command header at 0x{pos:x} exceeds sizeofcmds (0x{cmds_end:x})"
            ));
        }
        let cmd = read_u32(data, pos)?;
        let cmdsize = read_u32(data, pos + 4)? as usize;
        if cmdsize < 8 || pos.checked_add(cmdsize).map_or(true, |end| end > cmds_end) {
            return Err(format!("Invalid load command size {cmdsize} at 0x{pos:x}"));
        }
        match cmd {
            LC_SEGMENT_64 => {
                if cmdsize < 72 {
                    return Err(format!(
                        "LC_SEGMENT_64 at 0x{pos:x} too small ({cmdsize} < 72)"
                    ));
                }
                let name = parse_fixed_cstr(&data[pos + 8..pos + 24]);
                let vmaddr = read_u64(data, pos + 24)?;
                let vmsize = read_u64(data, pos + 32)?;
                let fileoff = read_u64(data, pos + 40)?;
                let filesize = read_u64(data, pos + 48)?;
                let nsects = read_u32(data, pos + 64)?;
                let sects_bytes = (nsects as usize)
                    .checked_mul(80)
                    .and_then(|n| n.checked_add(72))
                    .ok_or_else(|| format!("LC_SEGMENT_64 {name} section count overflow"))?;
                if sects_bytes > cmdsize {
                    return Err(format!(
                        "LC_SEGMENT_64 {name} cmdsize {cmdsize} too small for {nsects} sections (need {sects_bytes})"
                    ));
                }
                let mut sections = Vec::with_capacity(nsects as usize);
                for j in 0..nsects as usize {
                    let sp = pos + 72 + 80 * j;
                    let sectname = parse_fixed_cstr(&data[sp..sp + 16]);
                    let segname = parse_fixed_cstr(&data[sp + 16..sp + 32]);
                    let addr = read_u64(data, sp + 32)?;
                    let size = read_u64(data, sp + 40)?;
                    let offset = read_u32(data, sp + 48)?;
                    let flags = read_u32(data, sp + 64)?;
                    sections.push(SectionInfo {
                        sectname,
                        segname,
                        addr,
                        size,
                        offset,
                        flags,
                    });
                }
                segments.push(SegmentInfo {
                    name,
                    vmaddr,
                    vmsize,
                    fileoff,
                    filesize,
                    nsects,
                    sections,
                });
            }
            LC_ID_DYLIB => {
                id_dylib = Some(parse_dylib_name(data, pos, cmdsize)?);
            }
            LC_LOAD_DYLIB => {
                dylibs.push(parse_dylib_name(data, pos, cmdsize)?);
            }
            LC_LOAD_DYLINKER => has_dylinker = true,
            LC_DYLD_CHAINED_FIXUPS => has_chained_fixups = true,
            LC_CODE_SIGNATURE => {
                if cmdsize < 16 {
                    return Err(format!(
                        "LC_CODE_SIGNATURE at 0x{pos:x} too small ({cmdsize} < 16)"
                    ));
                }
                let off = read_u32(data, pos + 8)?;
                let sz = read_u32(data, pos + 12)?;
                code_signature = Some((off, sz));
            }
            _ => {}
        }
        pos += cmdsize;
    }

    Ok(MachoReport {
        filetype,
        ncmds,
        sizeofcmds,
        segments,
        id_dylib,
        dylibs,
        has_chained_fixups,
        has_dylinker,
        code_signature,
        file_len: data.len(),
    })
}

/// Injects an optional `LC_LOAD_DYLIB` and ensures `LC_CODE_SIGNATURE` + `__LINKEDIT`
/// have sufficient 16-byte/16KB aligned capacity for zsign / iOS 26–27 signing.
/// Safe to call repeatedly on an already-prepared binary (idempotent).
pub fn prepare_binary_bytes(
    data: &mut Vec<u8>,
    dependency: Option<&str>,
    sig_capacity: usize,
) -> Result<(), String> {
    check_thin_macho64(data)?;
    let mut count = read_u32(data, 16)?;
    let size = read_u32(data, 20)? as usize;
    let end = 32usize
        .checked_add(size)
        .ok_or("Mach-O sizeofcmds overflow")?;
    if end > data.len() {
        return Err(format!(
            "Mach-O load commands end (0x{end:x}) exceeds file length (0x{:x})",
            data.len()
        ));
    }

    let mut pos = 32usize;
    let mut section_offsets = Vec::new();
    let mut existing_dylibs = Vec::new();
    let mut linkedit_pos: Option<usize> = None;
    let mut sig_pos: Option<usize> = None;

    for _ in 0..count {
        if pos + 8 > end {
            return Err(format!("Load command header at 0x{pos:x} exceeds sizeofcmds"));
        }
        let cmd = read_u32(data, pos)?;
        let cmdsize = read_u32(data, pos + 4)? as usize;
        if cmdsize < 8 || pos.checked_add(cmdsize).map_or(true, |c_end| c_end > end) {
            return Err(format!("Invalid load command size {cmdsize} at 0x{pos:x}"));
        }
        if cmd == LC_SEGMENT_64 {
            if cmdsize < 72 {
                return Err(format!(
                    "LC_SEGMENT_64 at 0x{pos:x} too small ({cmdsize} < 72)"
                ));
            }
            let seg_name = parse_fixed_cstr(&data[pos + 8..pos + 24]);
            if seg_name == "__LINKEDIT" {
                linkedit_pos = Some(pos);
            }
            let nsects = read_u32(data, pos + 64)? as usize;
            let sects_bytes = nsects
                .checked_mul(80)
                .and_then(|n| n.checked_add(72))
                .ok_or("LC_SEGMENT_64 section count overflow")?;
            if sects_bytes > cmdsize {
                return Err(format!(
                    "LC_SEGMENT_64 {seg_name} cmdsize {cmdsize} too small for {nsects} sections"
                ));
            }
            for j in 0..nsects {
                let off = read_u32(data, pos + 72 + 80 * j + 48)? as usize;
                if off > 0 {
                    section_offsets.push(off);
                }
            }
        } else if cmd == LC_LOAD_DYLIB {
            existing_dylibs.push(parse_dylib_name(data, pos, cmdsize)?);
        } else if cmd == LC_CODE_SIGNATURE {
            if cmdsize < 16 {
                return Err(format!(
                    "LC_CODE_SIGNATURE at 0x{pos:x} too small ({cmdsize} < 16)"
                ));
            }
            sig_pos = Some(pos);
        }
        pos += cmdsize;
    }

    let mut commands = Vec::new();
    if let Some(dep) = dependency {
        let already_present = existing_dylibs.iter().any(|existing| existing == dep);
        if !already_present {
            let mut needle = dep.as_bytes().to_vec();
            needle.push(0);
            let length = (24 + needle.len() + 7) & !7;
            commands.extend_from_slice(&LC_LOAD_DYLIB.to_le_bytes());
            commands.extend_from_slice(&(length as u32).to_le_bytes());
            commands.extend_from_slice(&24u32.to_le_bytes()); // name offset
            commands.extend_from_slice(&0u32.to_le_bytes()); // timestamp
            commands.extend_from_slice(&0x0001_0000u32.to_le_bytes()); // current_version
            commands.extend_from_slice(&0x0001_0000u32.to_le_bytes()); // compat_version
            commands.extend_from_slice(&needle);
            commands.resize(commands.len() + (length - 24 - needle.len()), 0);
            count += 1;
        }
    }

    // Dynamic signature capacity computed from pre-signature code length so repeated
    // calls to `prepare_binary_bytes` are strictly idempotent.
    let code_len = if let Some(sp) = sig_pos {
        read_u32(data, sp + 8)? as usize
    } else {
        data.len()
    };
    let min_needed = (((code_len / 4096) + 128) * 80 + 65536 + 16383) & !16383;
    let target_cap = sig_capacity.max(min_needed);

    if let Some(sp) = sig_pos {
        let off = read_u32(data, sp + 8)? as usize;
        let old_cap = read_u32(data, sp + 12)? as usize;
        if off + old_cap == data.len() && old_cap < target_cap {
            let lp = linkedit_pos.ok_or("Missing __LINKEDIT segment")?;
            data.resize(data.len() + (target_cap - old_cap), 0);
            write_u32(data, sp + 12, target_cap as u32);
            let linkedit_fileoff = read_u64(data, lp + 40)?;
            let new_fs = (data.len() as u64) - linkedit_fileoff;
            write_u64(data, lp + 32, (new_fs + 16383) & !16383);
            write_u64(data, lp + 48, new_fs);
        }
    } else {
        let lp = linkedit_pos.ok_or("Missing __LINKEDIT segment")?;
        let offset = (data.len() + 15) & !15;
        data.resize(offset + target_cap, 0);
        commands.extend_from_slice(&LC_CODE_SIGNATURE.to_le_bytes());
        commands.extend_from_slice(&16u32.to_le_bytes());
        commands.extend_from_slice(&(offset as u32).to_le_bytes());
        commands.extend_from_slice(&(target_cap as u32).to_le_bytes());
        count += 1;
        let linkedit_fileoff = read_u64(data, lp + 40)?;
        let new_fs = (data.len() as u64) - linkedit_fileoff;
        write_u64(data, lp + 32, (new_fs + 16383) & !16383);
        write_u64(data, lp + 48, new_fs);
    }

    if !commands.is_empty() {
        let min_sect = section_offsets.into_iter().min().unwrap_or(data.len());
        if end + commands.len() > min_sect
            || data[end..end + commands.len()].iter().any(|&b| b != 0)
        {
            return Err("Insufficient reserved load-command header padding".into());
        }
        data[end..end + commands.len()].copy_from_slice(&commands);
        write_u32(data, 16, count);
        write_u32(data, 20, (size + commands.len()) as u32);
    }
    Ok(())
}

pub fn prepare_binary_file(
    path: &Path,
    dependency: Option<&str>,
    sig_capacity: usize,
) -> Result<(), String> {
    let mut data = fs::read(path).map_err(|e| format!("Read {}: {e}", path.display()))?;
    prepare_binary_bytes(&mut data, dependency, sig_capacity)?;
    fs::write(path, data).map_err(|e| format!("Write {}: {e}", path.display()))?;
    Ok(())
}

/// Validates a 64-bit Mach-O binary against iOS 14–27+ dyld & code-signing invariants.
pub fn validate_macho(
    data: &[u8],
    label: &str,
    is_dylib: bool,
    require_chained: bool,
    require_sig_magic: bool,
) -> Result<MachoReport, String> {
    let report = inspect_macho(data)?;
    let expected_ft = if is_dylib { MH_DYLIB } else { MH_EXECUTE };
    if report.filetype != expected_ft {
        return Err(format!(
            "{label}: unexpected filetype {} (expected {expected_ft})",
            report.filetype
        ));
    }
    if is_dylib && report.has_dylinker {
        return Err(format!(
            "{label}: illegal LC_LOAD_DYLINKER in MH_DYLIB (breaks iOS 26/27 dyld!)"
        ));
    }

    let file_len_u64 = data.len() as u64;
    let mut mapped_segs: Vec<&SegmentInfo> = Vec::new();
    for seg in &report.segments {
        if seg.vmsize % PAGE_SIZE_16K != 0 {
            return Err(format!(
                "{label}: segment {} vmsize 0x{:x} not 16KB aligned",
                seg.name, seg.vmsize
            ));
        }
        let seg_vm_end = seg
            .vmaddr
            .checked_add(seg.vmsize)
            .ok_or_else(|| format!("{label}: segment {} VM range overflow", seg.name))?;
        let seg_file_end = seg
            .fileoff
            .checked_add(seg.filesize)
            .ok_or_else(|| format!("{label}: segment {} file range overflow", seg.name))?;
        if seg_file_end > file_len_u64 {
            return Err(format!(
                "{label}: segment {} file range end 0x{seg_file_end:x} exceeds filelen 0x{file_len_u64:x}",
                seg.name
            ));
        }

        if seg.name != "__PAGEZERO" && seg.name != "__LINKEDIT" {
            if seg.filesize % PAGE_SIZE_16K != 0 {
                return Err(format!(
                    "{label}: segment {} filesize 0x{:x} not 16KB aligned",
                    seg.name, seg.filesize
                ));
            }
            if seg.filesize > seg.vmsize {
                return Err(format!(
                    "{label}: segment {} filesize > vmsize",
                    seg.name
                ));
            }
            mapped_segs.push(seg);
        } else if seg.name == "__LINKEDIT" {
            if seg_file_end != file_len_u64 {
                return Err(format!(
                    "{label}: __LINKEDIT end 0x{seg_file_end:x} != filelen 0x{file_len_u64:x}"
                ));
            }
            mapped_segs.push(seg);
        }

        // Validate every section's VM and file bounds against its parent segment and file length
        for sec in &seg.sections {
            if sec.size > 0 {
                let sec_vm_end = sec.addr.checked_add(sec.size).ok_or_else(|| {
                    format!(
                        "{label}: section {},{} VM range overflow",
                        sec.segname, sec.sectname
                    )
                })?;
                if sec.addr < seg.vmaddr || sec_vm_end > seg_vm_end {
                    return Err(format!(
                        "{label}: section {},{} VM range [0x{:x}, 0x{sec_vm_end:x}) outside segment {} [0x{:x}, 0x{seg_vm_end:x})",
                        sec.segname, sec.sectname, sec.addr, seg.name, seg.vmaddr
                    ));
                }
            }
            let sec_type = sec.flags & SECTION_TYPE_MASK;
            let is_zerofill =
                matches!(sec_type, S_ZEROFILL | S_GB_ZEROFILL | S_THREAD_LOCAL_ZEROFILL);
            if !is_zerofill && sec.offset > 0 {
                let sec_file_off = sec.offset as u64;
                let sec_file_end = sec_file_off.checked_add(sec.size).ok_or_else(|| {
                    format!(
                        "{label}: section {},{} file range overflow",
                        sec.segname, sec.sectname
                    )
                })?;
                if sec_file_end > file_len_u64 {
                    return Err(format!(
                        "{label}: section {},{} file end 0x{sec_file_end:x} exceeds filelen 0x{file_len_u64:x}",
                        sec.segname, sec.sectname
                    ));
                }
                if sec_file_off < seg.fileoff || sec_file_end > seg_file_end {
                    return Err(format!(
                        "{label}: section {},{} file range [0x{sec_file_off:x}, 0x{sec_file_end:x}) outside segment {} [0x{:x}, 0x{seg_file_end:x})",
                        sec.segname, sec.sectname, seg.name, seg.fileoff
                    ));
                }
            }
        }
    }

    for pair in mapped_segs.windows(2) {
        let a = pair[0];
        let b = pair[1];
        if a.vmaddr + a.vmsize != b.vmaddr {
            return Err(format!(
                "{label}: VM gap between {} (0x{:x}) and {} (0x{:x})",
                a.name,
                a.vmaddr + a.vmsize,
                b.name,
                b.vmaddr
            ));
        }
    }

    if require_chained && !report.has_chained_fixups {
        return Err(format!("{label}: missing LC_DYLD_CHAINED_FIXUPS"));
    }

    let (sig_off, sig_sz) = report
        .code_signature
        .ok_or_else(|| format!("{label}: missing LC_CODE_SIGNATURE"))?;
    if sig_off % 16 != 0 {
        return Err(format!(
            "{label}: LC_CODE_SIGNATURE offset 0x{sig_off:x} not 16-byte aligned"
        ));
    }
    if (sig_off as usize) + (sig_sz as usize) != data.len() {
        return Err(format!(
            "{label}: LC_CODE_SIGNATURE end 0x{:x} != filelen 0x{:x}",
            (sig_off as usize) + (sig_sz as usize),
            data.len()
        ));
    }
    if require_sig_magic {
        let magic = &data[sig_off as usize..(sig_off as usize) + 4];
        if magic != CSMAGIC_EMBEDDED_SIGNATURE {
            return Err(format!(
                "{label}: missing CSMAGIC_EMBEDDED_SIGNATURE at 0x{sig_off:x}"
            ));
        }
    }

    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Constructs a minimal valid 64-bit Mach-O binary with __TEXT and __LINKEDIT.
    fn make_synthetic_macho(filetype: u32) -> Vec<u8> {
        let mut buf = vec![0u8; 0x8000]; // 32KB (2 x 16KB pages)
        // Header
        write_u32(&mut buf, 0, MH_MAGIC_64);
        write_u32(&mut buf, 4, 0x0100_000c); // CPU_TYPE_ARM64
        write_u32(&mut buf, 8, 0);
        write_u32(&mut buf, 12, filetype);
        write_u32(&mut buf, 16, 2); // ncmds = 2
        write_u32(&mut buf, 20, 72 * 2); // sizeofcmds = 144

        // LC_SEGMENT_64 __TEXT (cmdsize = 72, no sections)
        let p0 = 32;
        write_u32(&mut buf, p0, LC_SEGMENT_64);
        write_u32(&mut buf, p0 + 4, 72);
        buf[p0 + 8..p0 + 14].copy_from_slice(b"__TEXT");
        write_u64(&mut buf, p0 + 24, 0x1_0000_0000); // vmaddr
        write_u64(&mut buf, p0 + 32, 0x4000); // vmsize
        write_u64(&mut buf, p0 + 40, 0); // fileoff
        write_u64(&mut buf, p0 + 48, 0x4000); // filesize

        // LC_SEGMENT_64 __LINKEDIT (cmdsize = 72)
        let p1 = p0 + 72;
        write_u32(&mut buf, p1, LC_SEGMENT_64);
        write_u32(&mut buf, p1 + 4, 72);
        buf[p1 + 8..p1 + 18].copy_from_slice(b"__LINKEDIT");
        write_u64(&mut buf, p1 + 24, 0x1_0000_4000); // vmaddr contiguous
        write_u64(&mut buf, p1 + 32, 0x4000); // vmsize
        write_u64(&mut buf, p1 + 40, 0x4000); // fileoff
        write_u64(&mut buf, p1 + 48, 0x4000); // filesize
        buf
    }

    /// Appends a raw load command to a synthetic Mach-O that has zero-padded header slack.
    fn append_load_command(buf: &mut [u8], cmd_bytes: &[u8]) {
        let ncmds = read_u32(buf, 16).unwrap();
        let sizeofcmds = read_u32(buf, 20).unwrap() as usize;
        let end = 32 + sizeofcmds;
        buf[end..end + cmd_bytes.len()].copy_from_slice(cmd_bytes);
        write_u32(buf, 16, ncmds + 1);
        write_u32(buf, 20, (sizeofcmds + cmd_bytes.len()) as u32);
    }

    #[test]
    fn test_prepare_injects_dylib_and_signature_and_validates() {
        let mut bin = make_synthetic_macho(MH_EXECUTE);
        let dylib = "@executable_path/Frameworks/SDVModGarden.framework/SDVModGarden";
        prepare_binary_bytes(&mut bin, Some(dylib), 64 * 1024).unwrap();

        let report = validate_macho(&bin, "SDViOS", false, false, false).unwrap();
        assert_eq!(report.dylibs, vec![dylib.to_string()]);
        assert!(report.code_signature.is_some());

        // Write fake CSMAGIC_EMBEDDED_SIGNATURE and validate with magic check enabled
        let (sig_off, _) = report.code_signature.unwrap();
        bin[sig_off as usize..sig_off as usize + 4].copy_from_slice(&CSMAGIC_EMBEDDED_SIGNATURE);
        validate_macho(&bin, "SDViOS", false, false, true).unwrap();
    }

    #[test]
    fn test_prepare_is_idempotent() {
        let mut bin = make_synthetic_macho(MH_EXECUTE);
        let dylib = "@rpath/SDVModGarden.framework/SDVModGarden";
        prepare_binary_bytes(&mut bin, Some(dylib), 64 * 1024).unwrap();
        let after_first = bin.clone();

        // Re-running prepare with same args must succeed and leave bytes identical
        prepare_binary_bytes(&mut bin, Some(dylib), 64 * 1024).unwrap();
        assert_eq!(bin, after_first, "Repeated prepare_binary_bytes must be byte-identical");

        let report = validate_macho(&bin, "SDViOS", false, false, false).unwrap();
        assert_eq!(report.dylibs, vec![dylib.to_string()]);

        // Re-running with a larger signature capacity must grow cleanly without duplicating commands
        prepare_binary_bytes(&mut bin, Some(dylib), 256 * 1024).unwrap();
        let report2 = validate_macho(&bin, "SDViOS", false, false, false).unwrap();
        assert_eq!(report2.dylibs, vec![dylib.to_string()]);
        assert_eq!(report2.code_signature.unwrap().1, 256 * 1024);

        // And a third run at 256KB must again be byte-identical
        let after_grow = bin.clone();
        prepare_binary_bytes(&mut bin, Some(dylib), 256 * 1024).unwrap();
        assert_eq!(bin, after_grow);
    }

    #[test]
    fn test_rejects_fat_universal_macho() {
        for magic in [FAT_MAGIC, FAT_CIGAM, FAT_MAGIC_64, FAT_CIGAM_64] {
            let mut fat = vec![0u8; 64];
            write_u32(&mut fat, 0, magic);
            let err = inspect_macho(&fat).unwrap_err();
            assert!(
                err.contains("Fat/universal Mach-O"),
                "Unexpected error for 0x{magic:08x}: {err}"
            );
            let err2 = prepare_binary_bytes(&mut fat, None, 64 * 1024).unwrap_err();
            assert!(
                err2.contains("Fat/universal Mach-O"),
                "Unexpected prepare error for 0x{magic:08x}: {err2}"
            );
        }
    }

    #[test]
    fn test_inspects_lc_id_dylib() {
        let mut bin = make_synthetic_macho(MH_DYLIB);
        let install_name = "@rpath/SDVModGarden.framework/SDVModGarden";
        let mut name_bytes = install_name.as_bytes().to_vec();
        name_bytes.push(0);
        let cmdsize = (24 + name_bytes.len() + 7) & !7;
        let mut cmd = Vec::with_capacity(cmdsize);
        cmd.extend_from_slice(&LC_ID_DYLIB.to_le_bytes());
        cmd.extend_from_slice(&(cmdsize as u32).to_le_bytes());
        cmd.extend_from_slice(&24u32.to_le_bytes());
        cmd.extend_from_slice(&0u32.to_le_bytes());
        cmd.extend_from_slice(&0x0003_0010u32.to_le_bytes());
        cmd.extend_from_slice(&0x0001_0000u32.to_le_bytes());
        cmd.extend_from_slice(&name_bytes);
        cmd.resize(cmdsize, 0);
        append_load_command(&mut bin, &cmd);

        let report = inspect_macho(&bin).unwrap();
        assert_eq!(report.id_dylib.as_deref(), Some(install_name));
    }

    #[test]
    fn test_rejects_illegal_dylinker_in_mh_dylib() {
        let mut bin = make_synthetic_macho(MH_DYLIB);
        // Append LC_LOAD_DYLINKER ("/usr/lib/dyld\0")
        let dylinker = b"/usr/lib/dyld\0";
        let cmdsize = (12 + dylinker.len() + 7) & !7;
        let mut cmd = Vec::with_capacity(cmdsize);
        cmd.extend_from_slice(&LC_LOAD_DYLINKER.to_le_bytes());
        cmd.extend_from_slice(&(cmdsize as u32).to_le_bytes());
        cmd.extend_from_slice(&12u32.to_le_bytes());
        cmd.extend_from_slice(dylinker);
        cmd.resize(cmdsize, 0);
        append_load_command(&mut bin, &cmd);

        prepare_binary_bytes(&mut bin, None, 48 * 1024).unwrap();
        let err = validate_macho(&bin, "SDVModGarden", true, false, false).unwrap_err();
        assert!(
            err.contains("illegal LC_LOAD_DYLINKER in MH_DYLIB"),
            "Unexpected error: {err}"
        );
    }

    #[test]
    fn test_rejects_unaligned_16kb_segment() {
        // Case 1: unaligned vmsize on __TEXT
        let mut bin = make_synthetic_macho(MH_EXECUTE);
        prepare_binary_bytes(&mut bin, None, 64 * 1024).unwrap();
        write_u64(&mut bin, 32 + 32, 0x3000); // __TEXT.vmsize = 12KB (not 16KB aligned)
        let err = validate_macho(&bin, "SDViOS", false, false, false).unwrap_err();
        assert!(
            err.contains("not 16KB aligned"),
            "Unexpected vmsize error: {err}"
        );

        // Case 2: unaligned filesize on __TEXT
        let mut bin2 = make_synthetic_macho(MH_EXECUTE);
        prepare_binary_bytes(&mut bin2, None, 64 * 1024).unwrap();
        write_u64(&mut bin2, 32 + 48, 0x2000); // __TEXT.filesize = 8KB (not 16KB aligned)
        let err2 = validate_macho(&bin2, "SDViOS", false, false, false).unwrap_err();
        assert!(
            err2.contains("filesize") && err2.contains("not 16KB aligned"),
            "Unexpected filesize error: {err2}"
        );
    }

    #[test]
    fn test_rejects_vm_gap_between_segments() {
        let mut bin = make_synthetic_macho(MH_EXECUTE);
        prepare_binary_bytes(&mut bin, None, 64 * 1024).unwrap();
        // Shift __LINKEDIT vmaddr by +0x4000 to introduce a 16KB VM gap after __TEXT
        let linkedit_pos = 32 + 72;
        write_u64(&mut bin, linkedit_pos + 24, 0x1_0000_8000);
        let err = validate_macho(&bin, "SDViOS", false, false, false).unwrap_err();
        assert!(err.contains("VM gap"), "Unexpected error: {err}");
    }

    #[test]
    fn test_rejects_out_of_bounds_section() {
        let mut buf = vec![0u8; 0x8000];
        write_u32(&mut buf, 0, MH_MAGIC_64);
        write_u32(&mut buf, 4, 0x0100_000c);
        write_u32(&mut buf, 12, MH_EXECUTE);
        write_u32(&mut buf, 16, 2);
        // __TEXT has 1 section (72 + 80 = 152 bytes), __LINKEDIT has 0 sections (72 bytes)
        write_u32(&mut buf, 20, 152 + 72);

        let p0 = 32;
        write_u32(&mut buf, p0, LC_SEGMENT_64);
        write_u32(&mut buf, p0 + 4, 152);
        buf[p0 + 8..p0 + 14].copy_from_slice(b"__TEXT");
        write_u64(&mut buf, p0 + 24, 0x1_0000_0000);
        write_u64(&mut buf, p0 + 32, 0x4000);
        write_u64(&mut buf, p0 + 40, 0);
        write_u64(&mut buf, p0 + 48, 0x4000);
        write_u32(&mut buf, p0 + 64, 1); // nsects = 1

        // Section __text with file offset + size extending beyond __TEXT's filesize (0x4000)
        let sp = p0 + 72;
        buf[sp..sp + 6].copy_from_slice(b"__text");
        buf[sp + 16..sp + 22].copy_from_slice(b"__TEXT");
        write_u64(&mut buf, sp + 32, 0x1_0000_3000); // addr
        write_u64(&mut buf, sp + 40, 0x2000); // size (extends to 0x1_0000_5000 > 0x1_0000_4000)
        write_u32(&mut buf, sp + 48, 0x3000); // offset
        write_u32(&mut buf, sp + 64, 0); // flags

        let p1 = p0 + 152;
        write_u32(&mut buf, p1, LC_SEGMENT_64);
        write_u32(&mut buf, p1 + 4, 72);
        buf[p1 + 8..p1 + 18].copy_from_slice(b"__LINKEDIT");
        write_u64(&mut buf, p1 + 24, 0x1_0000_4000);
        write_u64(&mut buf, p1 + 32, 0x4000);
        write_u64(&mut buf, p1 + 40, 0x4000);
        write_u64(&mut buf, p1 + 48, 0x4000);

        prepare_binary_bytes(&mut buf, None, 64 * 1024).unwrap();
        let err = validate_macho(&buf, "SDViOS", false, false, false).unwrap_err();
        assert!(
            err.contains("outside segment __TEXT"),
            "Unexpected error: {err}"
        );
    }
}
