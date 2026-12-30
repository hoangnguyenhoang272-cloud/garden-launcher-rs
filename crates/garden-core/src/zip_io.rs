//! ZIP archive reader & writer backed by system `libz` (available natively on iOS, macOS, and Linux).
//! Replaces vendored `miniz.c` with safe Zip-Slip path traversal protection, zip-bomb safety limits,
//! data-descriptor support (general purpose bit 3), and streaming Deflate/Store extraction.

use std::ffi::{c_char, c_int, c_uint, c_ulong, c_void};
use std::fs::{self, File};
use std::io::{BufWriter, Read, Write};
use std::path::{Component, Path, PathBuf};

use crate::error::{GardenError, Result};

const Z_OK: c_int = 0;
const Z_STREAM_END: c_int = 1;
const Z_FINISH: c_int = 4;
const Z_DEFLATED: c_int = 8;
const Z_DEFAULT_COMPRESSION: c_int = -1;
const Z_DEFAULT_STRATEGY: c_int = 0;
const ZLIB_VERSION: &[u8] = b"1.2.11\0";

/// Default maximum number of entries allowed in a single ZIP archive.
pub const DEFAULT_MAX_ENTRIES: usize = 32_768;
/// Default maximum uncompressed size for a single ZIP entry (256 MiB).
pub const DEFAULT_MAX_ENTRY_BYTES: u64 = 256 * 1024 * 1024;
/// Default maximum total uncompressed bytes across all entries in a ZIP archive (512 MiB).
pub const DEFAULT_MAX_TOTAL_BYTES: u64 = 512 * 1024 * 1024;

/// Safety limits enforced while reading or extracting ZIP archives to defend against zip bombs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZipLimits {
    pub max_entries: usize,
    pub max_entry_bytes: u64,
    pub max_total_bytes: u64,
}

impl Default for ZipLimits {
    fn default() -> Self {
        Self {
            max_entries: DEFAULT_MAX_ENTRIES,
            max_entry_bytes: DEFAULT_MAX_ENTRY_BYTES,
            max_total_bytes: DEFAULT_MAX_TOTAL_BYTES,
        }
    }
}

#[repr(C)]
struct ZStream {
    next_in: *const u8,
    avail_in: c_uint,
    total_in: c_ulong,
    next_out: *mut u8,
    avail_out: c_uint,
    total_out: c_ulong,
    msg: *const c_char,
    state: *mut c_void,
    zalloc: *const c_void,
    zfree: *const c_void,
    opaque: *mut c_void,
    data_type: c_int,
    adler: c_ulong,
    reserved: c_ulong,
}

#[link(name = "z")]
extern "C" {
    fn crc32(crc: c_ulong, buf: *const u8, len: c_uint) -> c_ulong;
    fn deflateInit2_(
        strm: *mut ZStream,
        level: c_int,
        method: c_int,
        window_bits: c_int,
        mem_level: c_int,
        strategy: c_int,
        version: *const c_char,
        stream_size: c_int,
    ) -> c_int;
    fn deflate(strm: *mut ZStream, flush: c_int) -> c_int;
    fn deflateEnd(strm: *mut ZStream) -> c_int;

    fn inflateInit2_(
        strm: *mut ZStream,
        window_bits: c_int,
        version: *const c_char,
        stream_size: c_int,
    ) -> c_int;
    fn inflate(strm: *mut ZStream, flush: c_int) -> c_int;
    fn inflateEnd(strm: *mut ZStream) -> c_int;
}

struct DeflateGuard {
    strm: ZStream,
    initialized: bool,
}

impl DeflateGuard {
    fn new() -> Self {
        Self {
            strm: unsafe { std::mem::zeroed() },
            initialized: false,
        }
    }
}

impl Drop for DeflateGuard {
    fn drop(&mut self) {
        if self.initialized {
            unsafe {
                deflateEnd(&mut self.strm);
            }
        }
    }
}

struct InflateGuard {
    strm: ZStream,
    initialized: bool,
}

impl InflateGuard {
    fn new() -> Self {
        Self {
            strm: unsafe { std::mem::zeroed() },
            initialized: false,
        }
    }
}

impl Drop for InflateGuard {
    fn drop(&mut self) {
        if self.initialized {
            unsafe {
                inflateEnd(&mut self.strm);
            }
        }
    }
}

fn crc32_update(mut crc: u32, mut data: &[u8]) -> u32 {
    const MAX_CHUNK: usize = c_uint::MAX as usize;
    while !data.is_empty() {
        let n = data.len().min(MAX_CHUNK);
        crc = unsafe { crc32(crc as c_ulong, data.as_ptr(), n as c_uint) as u32 };
        data = &data[n..];
    }
    crc
}

pub fn crc32_bytes(data: &[u8]) -> u32 {
    crc32_update(0, data)
}

pub fn raw_deflate(input: &[u8]) -> Result<Vec<u8>> {
    let mut guard = DeflateGuard::new();
    let ret = unsafe {
        deflateInit2_(
            &mut guard.strm,
            Z_DEFAULT_COMPRESSION,
            Z_DEFLATED,
            -15, // raw deflate for ZIP
            8,
            Z_DEFAULT_STRATEGY,
            ZLIB_VERSION.as_ptr() as *const c_char,
            std::mem::size_of::<ZStream>() as c_int,
        )
    };
    if ret != Z_OK {
        return Err(GardenError::Archive(format!("deflateInit2 failed: {ret}")));
    }
    guard.initialized = true;

    let mut out = Vec::with_capacity(input.len() / 2 + 64);
    let mut chunk = [0u8; 16384];
    let mut offset = 0usize;
    const MAX_IN: usize = c_uint::MAX as usize;

    loop {
        if guard.strm.avail_in == 0 && offset < input.len() {
            let take = (input.len() - offset).min(MAX_IN);
            guard.strm.next_in = input[offset..].as_ptr();
            guard.strm.avail_in = take as c_uint;
            offset += take;
        }
        let flush = if offset >= input.len() { Z_FINISH } else { 0 };
        guard.strm.next_out = chunk.as_mut_ptr();
        guard.strm.avail_out = chunk.len() as c_uint;
        let status = unsafe { deflate(&mut guard.strm, flush) };
        let have = chunk.len() - guard.strm.avail_out as usize;
        out.extend_from_slice(&chunk[..have]);
        if status == Z_STREAM_END {
            break;
        }
        if status != Z_OK {
            return Err(GardenError::Archive(format!("deflate failed: {status}")));
        }
    }
    Ok(out)
}

/// Streams a raw Deflate payload into `writer`, computing CRC32 incrementally and enforcing `max_bytes`.
/// Returns `(uncompressed_bytes_written, crc32, compressed_bytes_consumed)`.
fn raw_inflate_to_writer<W: Write>(
    input: &[u8],
    writer: &mut W,
    max_bytes: u64,
    entry_name: &str,
) -> Result<(u64, u32, usize)> {
    let mut guard = InflateGuard::new();
    let ret = unsafe {
        inflateInit2_(
            &mut guard.strm,
            -15, // raw inflate for ZIP
            ZLIB_VERSION.as_ptr() as *const c_char,
            std::mem::size_of::<ZStream>() as c_int,
        )
    };
    if ret != Z_OK {
        return Err(GardenError::Archive(format!(
            "inflateInit2 failed for '{entry_name}': zlib status {ret}"
        )));
    }
    guard.initialized = true;

    let mut chunk = [0u8; 32768];
    let mut in_offset = 0usize;
    let mut total_out = 0u64;
    let mut running_crc = 0u32;
    const MAX_IN: usize = c_uint::MAX as usize;

    loop {
        if guard.strm.avail_in == 0 && in_offset < input.len() {
            let take = (input.len() - in_offset).min(MAX_IN);
            guard.strm.next_in = input[in_offset..].as_ptr();
            guard.strm.avail_in = take as c_uint;
            in_offset += take;
        }

        guard.strm.next_out = chunk.as_mut_ptr();
        guard.strm.avail_out = chunk.len() as c_uint;
        let status = unsafe { inflate(&mut guard.strm, 0) };
        let have = chunk.len() - guard.strm.avail_out as usize;
        if have > 0 {
            total_out = total_out.saturating_add(have as u64);
            if total_out > max_bytes {
                return Err(GardenError::Archive(format!(
                    "ZIP bomb limit exceeded while inflating '{entry_name}': {total_out} > {max_bytes} bytes"
                )));
            }
            running_crc = crc32_update(running_crc, &chunk[..have]);
            writer.write_all(&chunk[..have])?;
        }
        if status == Z_STREAM_END {
            break;
        }
        if status != Z_OK {
            return Err(GardenError::Archive(format!(
                "inflate failed for '{entry_name}': zlib status {status}"
            )));
        }
        if have == 0 && guard.strm.avail_in == 0 && in_offset >= input.len() {
            return Err(GardenError::Archive(format!(
                "Truncated deflate stream for '{entry_name}'"
            )));
        }
    }

    let consumed = in_offset.saturating_sub(guard.strm.avail_in as usize);
    Ok((total_out, running_crc, consumed))
}

pub fn raw_inflate(input: &[u8], expected_size: usize) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(expected_size.min(64 * 1024 * 1024));
    raw_inflate_to_writer(input, &mut out, DEFAULT_MAX_ENTRY_BYTES, "<raw>")?;
    Ok(out)
}

#[derive(Debug, Clone)]
pub struct ZipEntry {
    pub name: String,
    pub data: Vec<u8>,
    pub is_dir: bool,
}

const SIG_LFH: u32 = 0x0403_4b50;
const SIG_CDH: u32 = 0x0201_4b50;
const SIG_EOCD: u32 = 0x0605_4b50;
const SIG_DATA_DESC: u32 = 0x0807_4b50;
const FLAG_DATA_DESCRIPTOR: u16 = 0x0008;

fn read_u16_le(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}

fn read_u32_le(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

/// Validates and normalizes an archive entry path to prevent Zip-Slip (`../` or absolute paths).
pub fn sanitize_zip_entry_path(raw: &str) -> Result<PathBuf> {
    let normalized = raw.replace('\\', "/");
    let mut out = PathBuf::new();
    for comp in Path::new(&normalized).components() {
        match comp {
            Component::Normal(seg) => out.push(seg),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(GardenError::Archive(format!(
                    "Unsafe path in ZIP archive: {raw}"
                )));
            }
        }
    }
    Ok(out)
}

#[derive(Debug)]
struct CdEntry {
    name: String,
    is_dir: bool,
    flags: u16,
    method: u16,
    expected_crc: u32,
    comp_size: usize,
    uncomp_size: u64,
    lfh_off: usize,
}

struct ResolvedPayload<'a> {
    data: &'a [u8],
    has_data_descriptor: bool,
    deferred_descriptor: bool,
}

fn parse_central_directory(buf: &[u8], limits: ZipLimits) -> Result<Vec<CdEntry>> {
    if buf.len() < 22 {
        return Err(GardenError::Archive(format!(
            "File too small to be a ZIP ({} bytes, minimum 22)",
            buf.len()
        )));
    }
    // Locate EOCD record from the end, preferring exact comment-length match.
    let min_eocd = buf.len().saturating_sub(65_557);
    let mut eocd_pos = None;
    let mut fallback_eocd = None;
    for i in (min_eocd..=buf.len() - 22).rev() {
        if read_u32_le(buf, i) == SIG_EOCD {
            let comment_len = read_u16_le(buf, i + 20) as usize;
            if i.checked_add(22)
                .and_then(|v| v.checked_add(comment_len))
                == Some(buf.len())
            {
                eocd_pos = Some(i);
                break;
            }
            if fallback_eocd.is_none() {
                fallback_eocd = Some(i);
            }
        }
    }
    let eocd = eocd_pos
        .or(fallback_eocd)
        .ok_or_else(|| GardenError::Archive("Missing ZIP End of Central Directory (EOCD)".into()))?;

    let total_entries = read_u16_le(buf, eocd + 10) as usize;
    if total_entries > limits.max_entries {
        return Err(GardenError::Archive(format!(
            "ZIP archive exceeds entry limit: {total_entries} entries (max {})",
            limits.max_entries
        )));
    }

    let cd_size = read_u32_le(buf, eocd + 12) as usize;
    let cd_off = read_u32_le(buf, eocd + 16) as usize;
    let cd_end = cd_off
        .checked_add(cd_size)
        .filter(|&end| end <= buf.len())
        .ok_or_else(|| {
            GardenError::Archive(format!(
                "Corrupt central directory bounds: offset={cd_off}, size={cd_size}, file_len={}",
                buf.len()
            ))
        })?;

    let mut entries = Vec::with_capacity(total_entries);
    let mut pos = cd_off;
    for idx in 0..total_entries {
        let header_end = pos
            .checked_add(46)
            .filter(|&end| end <= cd_end)
            .ok_or_else(|| {
                GardenError::Archive(format!(
                    "Truncated central directory header at entry {idx} (offset {pos})"
                ))
            })?;
        if read_u32_le(buf, pos) != SIG_CDH {
            return Err(GardenError::Archive(format!(
                "Invalid central directory signature at entry {idx} (offset {pos})"
            )));
        }

        let flags = read_u16_le(buf, pos + 8);
        let method = read_u16_le(buf, pos + 10);
        let expected_crc = read_u32_le(buf, pos + 16);
        let comp_size = read_u32_le(buf, pos + 20) as usize;
        let uncomp_size = read_u32_le(buf, pos + 24) as u64;
        let name_len = read_u16_le(buf, pos + 28) as usize;
        let extra_len = read_u16_le(buf, pos + 30) as usize;
        let comment_len = read_u16_le(buf, pos + 32) as usize;
        let lfh_off = read_u32_le(buf, pos + 42) as usize;

        let name_end = header_end
            .checked_add(name_len)
            .filter(|&end| end <= cd_end)
            .ok_or_else(|| {
                GardenError::Archive(format!("Truncated entry name at entry {idx}"))
            })?;
        let next_pos = name_end
            .checked_add(extra_len)
            .and_then(|v| v.checked_add(comment_len))
            .filter(|&end| end <= cd_end)
            .ok_or_else(|| {
                GardenError::Archive(format!(
                    "Truncated central directory extra/comment fields at entry {idx}"
                ))
            })?;

        let name = String::from_utf8_lossy(&buf[header_end..name_end]).to_string();
        pos = next_pos;

        let is_dir = name.ends_with('/') || name.ends_with('\\');
        entries.push(CdEntry {
            name,
            is_dir,
            flags,
            method,
            expected_crc,
            comp_size,
            uncomp_size,
            lfh_off,
        });
    }

    Ok(entries)
}

fn resolve_entry_payload<'a>(buf: &'a [u8], entry: &CdEntry) -> Result<ResolvedPayload<'a>> {
    let lfh_header_end = entry
        .lfh_off
        .checked_add(30)
        .filter(|&end| end <= buf.len())
        .ok_or_else(|| {
            GardenError::Archive(format!(
                "Local file header out of bounds for '{}' at offset {}",
                entry.name, entry.lfh_off
            ))
        })?;
    if read_u32_le(buf, entry.lfh_off) != SIG_LFH {
        return Err(GardenError::Archive(format!(
            "Invalid local file header signature for '{}' at offset {}",
            entry.name, entry.lfh_off
        )));
    }

    let lfh_flags = read_u16_le(buf, entry.lfh_off + 6);
    let lfh_method = read_u16_le(buf, entry.lfh_off + 8);
    if lfh_method != entry.method {
        return Err(GardenError::Archive(format!(
            "Compression method mismatch for '{}': central directory={}, local header={}",
            entry.name, entry.method, lfh_method
        )));
    }

    let has_data_descriptor =
        (entry.flags & FLAG_DATA_DESCRIPTOR != 0) || (lfh_flags & FLAG_DATA_DESCRIPTOR != 0);

    let lfh_name_len = read_u16_le(buf, entry.lfh_off + 26) as usize;
    let lfh_extra_len = read_u16_le(buf, entry.lfh_off + 28) as usize;
    let data_start = lfh_header_end
        .checked_add(lfh_name_len)
        .and_then(|v| v.checked_add(lfh_extra_len))
        .filter(|&end| end <= buf.len())
        .ok_or_else(|| {
            GardenError::Archive(format!(
                "Truncated local file header variable fields for '{}'",
                entry.name
            ))
        })?;

    // When bit 3 (0x0008) is set, the local header stores 0 for crc/comp_size/uncomp_size
    // while the central directory holds the true sizes. If a streaming producer also left
    // CDH sizes at 0 for a Deflate entry, fall back to reading until Z_STREAM_END and
    // inspecting the trailing data descriptor.
    if has_data_descriptor
        && entry.method == 8
        && entry.comp_size == 0
        && entry.uncomp_size == 0
        && entry.expected_crc == 0
    {
        return Ok(ResolvedPayload {
            data: &buf[data_start..],
            has_data_descriptor: true,
            deferred_descriptor: true,
        });
    }

    let data_end = data_start
        .checked_add(entry.comp_size)
        .filter(|&end| end <= buf.len())
        .ok_or_else(|| {
            GardenError::Archive(format!(
                "Truncated entry payload for '{}' (need {} bytes at offset {}, file len {})",
                entry.name,
                entry.comp_size,
                data_start,
                buf.len()
            ))
        })?;

    Ok(ResolvedPayload {
        data: &buf[data_start..data_end],
        has_data_descriptor,
        deferred_descriptor: false,
    })
}

/// Parses a trailing ZIP data descriptor (with optional `0x08074b50` signature) returning `(crc32, comp_size, uncomp_size)`.
fn parse_data_descriptor(tail: &[u8]) -> Option<(u32, usize, u64)> {
    if tail.len() >= 16 && read_u32_le(tail, 0) == SIG_DATA_DESC {
        Some((
            read_u32_le(tail, 4),
            read_u32_le(tail, 8) as usize,
            read_u32_le(tail, 12) as u64,
        ))
    } else if tail.len() >= 12 {
        Some((
            read_u32_le(tail, 0),
            read_u32_le(tail, 4) as usize,
            read_u32_le(tail, 8) as u64,
        ))
    } else {
        None
    }
}

fn check_declared_size_limits(
    entry: &CdEntry,
    total_extracted: u64,
    limits: ZipLimits,
) -> Result<u64> {
    if entry.uncomp_size > limits.max_entry_bytes {
        return Err(GardenError::Archive(format!(
            "ZIP entry '{}' declared uncompressed size {} exceeds per-entry limit {}",
            entry.name, entry.uncomp_size, limits.max_entry_bytes
        )));
    }
    let projected = total_extracted.saturating_add(entry.uncomp_size);
    if projected > limits.max_total_bytes {
        return Err(GardenError::Archive(format!(
            "ZIP archive declared total uncompressed size {} exceeds limit {} (at '{}')",
            projected, limits.max_total_bytes, entry.name
        )));
    }
    let remaining_total = limits.max_total_bytes.saturating_sub(total_extracted);
    Ok(remaining_total.min(limits.max_entry_bytes))
}

fn stream_entry_to_writer<W: Write>(
    buf: &[u8],
    entry: &CdEntry,
    writer: &mut W,
    max_bytes: u64,
) -> Result<u64> {
    let payload = resolve_entry_payload(buf, entry)?;
    match entry.method {
        0 => {
            let len = payload.data.len() as u64;
            if len > max_bytes {
                return Err(GardenError::Archive(format!(
                    "ZIP bomb limit exceeded for stored entry '{}': {len} > {max_bytes} bytes",
                    entry.name
                )));
            }
            let actual_crc = crc32_bytes(payload.data);
            if actual_crc != entry.expected_crc {
                return Err(GardenError::Archive(format!(
                    "CRC32 mismatch for '{}': expected {:#010x}, got {actual_crc:#010x}",
                    entry.name, entry.expected_crc
                )));
            }
            writer.write_all(payload.data)?;
            Ok(len)
        }
        8 => {
            let (written, actual_crc, consumed) =
                raw_inflate_to_writer(payload.data, writer, max_bytes, &entry.name)?;
            let expected_crc = if payload.deferred_descriptor {
                let (desc_crc, desc_comp, desc_uncomp) =
                    parse_data_descriptor(&payload.data[consumed..]).ok_or_else(|| {
                        GardenError::Archive(format!(
                            "Missing data descriptor after deflated stream for '{}'",
                            entry.name
                        ))
                    })?;
                if desc_comp != consumed || desc_uncomp != written {
                    return Err(GardenError::Archive(format!(
                        "Data descriptor size mismatch for '{}': expected ({desc_comp}, {desc_uncomp}), got ({consumed}, {written})",
                        entry.name
                    )));
                }
                desc_crc
            } else {
                // For normal bit-3 entries, CDH holds the true CRC and sizes; LFH holds 0.
                let _ = payload.has_data_descriptor;
                entry.expected_crc
            };
            if actual_crc != expected_crc {
                return Err(GardenError::Archive(format!(
                    "CRC32 mismatch for '{}': expected {expected_crc:#010x}, got {actual_crc:#010x}",
                    entry.name
                )));
            }
            Ok(written)
        }
        other => Err(GardenError::Archive(format!(
            "Unsupported ZIP compression method {other} for '{}'",
            entry.name
        ))),
    }
}

/// Reads all entries from a ZIP file in memory using default zip-bomb limits.
pub fn read_zip_entries(zip_path: &Path) -> Result<Vec<ZipEntry>> {
    let mut buf = Vec::new();
    File::open(zip_path)?.read_to_end(&mut buf)?;
    read_zip_bytes(&buf)
}

/// Reads all entries from a ZIP byte slice using default zip-bomb limits.
pub fn read_zip_bytes(buf: &[u8]) -> Result<Vec<ZipEntry>> {
    read_zip_bytes_with_limits(buf, ZipLimits::default())
}

/// Reads all entries from a ZIP byte slice enforcing custom `ZipLimits`.
pub fn read_zip_bytes_with_limits(buf: &[u8], limits: ZipLimits) -> Result<Vec<ZipEntry>> {
    let cd_entries = parse_central_directory(buf, limits)?;
    let mut entries = Vec::with_capacity(cd_entries.len());
    let mut total_extracted = 0u64;

    for entry in cd_entries {
        if entry.is_dir {
            entries.push(ZipEntry {
                name: entry.name,
                data: Vec::new(),
                is_dir: true,
            });
            continue;
        }

        let max_bytes = check_declared_size_limits(&entry, total_extracted, limits)?;
        let cap = (entry.uncomp_size as usize).min(64 * 1024 * 1024);
        let mut data = Vec::with_capacity(cap);
        let written = stream_entry_to_writer(buf, &entry, &mut data, max_bytes)?;
        total_extracted = total_extracted.saturating_add(written);

        entries.push(ZipEntry {
            name: entry.name,
            data,
            is_dir: false,
        });
    }

    Ok(entries)
}

/// Extracts a ZIP archive safely into `dest_dir`, streaming each entry directly to disk
/// without buffering all uncompressed entries in memory. Returns extracted file count.
pub fn extract_zip_to_dir(zip_path: &Path, dest_dir: &Path) -> Result<usize> {
    extract_zip_to_dir_with_limits(zip_path, dest_dir, ZipLimits::default())
}

/// Extracts a ZIP archive safely into `dest_dir` with custom `ZipLimits`, streaming each entry
/// directly from the archive buffer to disk.
pub fn extract_zip_to_dir_with_limits(
    zip_path: &Path,
    dest_dir: &Path,
    limits: ZipLimits,
) -> Result<usize> {
    let mut buf = Vec::new();
    File::open(zip_path)?.read_to_end(&mut buf)?;
    extract_zip_bytes_to_dir_with_limits(&buf, dest_dir, limits)
}

/// Extracts a ZIP archive from a byte slice directly into `dest_dir` with custom `ZipLimits`.
pub fn extract_zip_bytes_to_dir_with_limits(
    buf: &[u8],
    dest_dir: &Path,
    limits: ZipLimits,
) -> Result<usize> {
    let cd_entries = parse_central_directory(buf, limits)?;
    fs::create_dir_all(dest_dir)?;

    let mut count = 0usize;
    let mut total_extracted = 0u64;

    for entry in cd_entries {
        if entry.name.starts_with("__MACOSX/") || entry.name.ends_with(".DS_Store") {
            continue;
        }
        let rel = sanitize_zip_entry_path(&entry.name)?;
        if rel.as_os_str().is_empty() {
            continue;
        }
        let target = dest_dir.join(&rel);
        if entry.is_dir {
            fs::create_dir_all(&target)?;
            continue;
        }

        let max_bytes = check_declared_size_limits(&entry, total_extracted, limits)?;
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)?;
        }

        let write_result = (|| -> Result<u64> {
            let file = File::create(&target)?;
            let mut writer = BufWriter::with_capacity(32 * 1024, file);
            let written = stream_entry_to_writer(buf, &entry, &mut writer, max_bytes)?;
            writer.flush()?;
            Ok(written)
        })();

        match write_result {
            Ok(written) => {
                total_extracted = total_extracted.saturating_add(written);
                count += 1;
            }
            Err(err) => {
                let _ = fs::remove_file(&target);
                return Err(err);
            }
        }
    }

    Ok(count)
}

/// Writes a list of `(relative_name, bytes)` entries into a standard Deflate-compressed ZIP file.
pub fn write_zip_entries(zip_path: &Path, items: &[(String, Vec<u8>)]) -> Result<()> {
    if let Some(parent) = zip_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut out = Vec::new();
    let mut cd = Vec::new();

    for (name, data) in items {
        let name_bytes = name.as_bytes();
        let crc = crc32_bytes(data);
        let compressed = raw_deflate(data)?;
        let (method, payload): (u16, &[u8]) = if compressed.len() < data.len() {
            (8, &compressed)
        } else {
            (0, data)
        };
        let lfh_offset = out.len() as u32;

        // Local File Header
        out.extend_from_slice(&SIG_LFH.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes()); // version needed
        out.extend_from_slice(&0x0800u16.to_le_bytes()); // UTF-8 flag
        out.extend_from_slice(&method.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // mod time
        out.extend_from_slice(&0u16.to_le_bytes()); // mod date
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // extra len
        out.extend_from_slice(name_bytes);
        out.extend_from_slice(payload);

        // Central Directory Header
        cd.extend_from_slice(&SIG_CDH.to_le_bytes());
        cd.extend_from_slice(&20u16.to_le_bytes()); // version made by
        cd.extend_from_slice(&20u16.to_le_bytes()); // version needed
        cd.extend_from_slice(&0x0800u16.to_le_bytes()); // UTF-8 flag
        cd.extend_from_slice(&method.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&crc.to_le_bytes());
        cd.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        cd.extend_from_slice(&(data.len() as u32).to_le_bytes());
        cd.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes()); // extra
        cd.extend_from_slice(&0u16.to_le_bytes()); // comment
        cd.extend_from_slice(&0u16.to_le_bytes()); // disk start
        cd.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
        cd.extend_from_slice(&0u32.to_le_bytes()); // external attrs
        cd.extend_from_slice(&lfh_offset.to_le_bytes());
        cd.extend_from_slice(name_bytes);
    }

    let cd_offset = out.len() as u32;
    let cd_size = cd.len() as u32;
    out.extend_from_slice(&cd);

    // EOCD
    out.extend_from_slice(&SIG_EOCD.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&(items.len() as u16).to_le_bytes());
    out.extend_from_slice(&(items.len() as u16).to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());

    let mut f = File::create(zip_path)?;
    f.write_all(&out)?;
    Ok(())
}

/// Recursively archives a directory into a ZIP file under an optional root prefix.
pub fn zip_directory(src_dir: &Path, zip_path: &Path, prefix: Option<&str>) -> Result<usize> {
    let mut items = Vec::new();
    collect_dir_files(src_dir, src_dir, prefix, &mut items)?;
    let count = items.len();
    write_zip_entries(zip_path, &items)?;
    Ok(count)
}

fn collect_dir_files(
    root: &Path,
    cur: &Path,
    prefix: Option<&str>,
    out: &mut Vec<(String, Vec<u8>)>,
) -> Result<()> {
    for entry in fs::read_dir(cur)? {
        let entry = entry?;
        let path = entry.path();
        if path.is_dir() {
            collect_dir_files(root, &path, prefix, out)?;
        } else if path.is_file() {
            let rel = path
                .strip_prefix(root)
                .map_err(|e| GardenError::InvalidPath(e.to_string()))?;
            let rel_str = rel.to_string_lossy().replace('\\', "/");
            let name = match prefix {
                Some(p) if !p.is_empty() => format!("{}/{rel_str}", p.trim_end_matches('/')),
                _ => rel_str,
            };
            out.push((name, fs::read(&path)?));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn unique_temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "garden_zip_test_{label}_{}_{nanos}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// Builds a raw ZIP buffer with explicit control over method, flags, and data descriptors.
    fn build_custom_zip(entries: &[(&str, &[u8], u16, bool, bool)]) -> Vec<u8> {
        // tuple: (name, uncompressed_data, method, use_data_descriptor, zero_cdh_sizes)
        let mut out = Vec::new();
        let mut cd = Vec::new();

        for &(name, data, method, use_dd, zero_cdh_sizes) in entries {
            let name_bytes = name.as_bytes();
            let crc = crc32_bytes(data);
            let compressed = if method == 8 {
                raw_deflate(data).unwrap()
            } else {
                data.to_vec()
            };
            let flags: u16 = 0x0800 | if use_dd { FLAG_DATA_DESCRIPTOR } else { 0 };
            let lfh_offset = out.len() as u32;

            // Local File Header
            out.extend_from_slice(&SIG_LFH.to_le_bytes());
            out.extend_from_slice(&20u16.to_le_bytes());
            out.extend_from_slice(&flags.to_le_bytes());
            out.extend_from_slice(&method.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            if use_dd {
                out.extend_from_slice(&0u32.to_le_bytes()); // crc = 0 in LFH
                out.extend_from_slice(&0u32.to_le_bytes()); // comp_size = 0 in LFH
                out.extend_from_slice(&0u32.to_le_bytes()); // uncomp_size = 0 in LFH
            } else {
                out.extend_from_slice(&crc.to_le_bytes());
                out.extend_from_slice(&(compressed.len() as u32).to_le_bytes());
                out.extend_from_slice(&(data.len() as u32).to_le_bytes());
            }
            out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(name_bytes);
            out.extend_from_slice(&compressed);
            if use_dd {
                // Data descriptor with optional 0x08074b50 signature (macOS/Python style)
                out.extend_from_slice(&SIG_DATA_DESC.to_le_bytes());
                out.extend_from_slice(&crc.to_le_bytes());
                out.extend_from_slice(&(compressed.len() as u32).to_le_bytes());
                out.extend_from_slice(&(data.len() as u32).to_le_bytes());
            }

            // Central Directory Header
            cd.extend_from_slice(&SIG_CDH.to_le_bytes());
            cd.extend_from_slice(&20u16.to_le_bytes());
            cd.extend_from_slice(&20u16.to_le_bytes());
            cd.extend_from_slice(&flags.to_le_bytes());
            cd.extend_from_slice(&method.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            if zero_cdh_sizes {
                cd.extend_from_slice(&0u32.to_le_bytes());
                cd.extend_from_slice(&0u32.to_le_bytes());
                cd.extend_from_slice(&0u32.to_le_bytes());
            } else {
                cd.extend_from_slice(&crc.to_le_bytes());
                cd.extend_from_slice(&(compressed.len() as u32).to_le_bytes());
                cd.extend_from_slice(&(data.len() as u32).to_le_bytes());
            }
            cd.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u32.to_le_bytes());
            cd.extend_from_slice(&lfh_offset.to_le_bytes());
            cd.extend_from_slice(name_bytes);
        }

        let cd_offset = out.len() as u32;
        let cd_size = cd.len() as u32;
        out.extend_from_slice(&cd);

        out.extend_from_slice(&SIG_EOCD.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    #[test]
    fn test_store_and_deflate_roundtrip_and_streaming_extract() {
        let dir = unique_temp_dir("roundtrip");
        let zip_path = dir.join("test.zip");
        let extract_dir = dir.join("out");

        // Tiny incompressible payload (Store) + repetitive compressible payload (Deflate)
        let small = b"hi!".to_vec();
        let large = "Stardew Valley SMAPI Mod Payload\n".repeat(4096).into_bytes();

        write_zip_entries(
            &zip_path,
            &[
                ("tiny.txt".to_string(), small.clone()),
                ("nested/mod/manifest.json".to_string(), large.clone()),
            ],
        )
        .unwrap();

        let entries = read_zip_entries(&zip_path).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].data, small);
        assert_eq!(entries[1].data, large);

        let extracted = extract_zip_to_dir(&zip_path, &extract_dir).unwrap();
        assert_eq!(extracted, 2);
        assert_eq!(fs::read(extract_dir.join("tiny.txt")).unwrap(), small);
        assert_eq!(
            fs::read(extract_dir.join("nested/mod/manifest.json")).unwrap(),
            large
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_zip_slip_rejection() {
        assert!(sanitize_zip_entry_path("../evil.txt").is_err());
        assert!(sanitize_zip_entry_path("a/../../evil.txt").is_err());
        assert!(sanitize_zip_entry_path("/etc/passwd").is_err());
        assert!(sanitize_zip_entry_path("..\\windows\\system32").is_err());
        assert_eq!(
            sanitize_zip_entry_path("Mods/TestMod/manifest.json").unwrap(),
            PathBuf::from("Mods/TestMod/manifest.json")
        );

        let dir = unique_temp_dir("zipslip");
        let evil_zip = build_custom_zip(&[("../../escape.txt", b"pwned", 0, false, false)]);
        let res = extract_zip_bytes_to_dir_with_limits(&evil_zip, &dir, ZipLimits::default());
        assert!(res.is_err());
        assert!(!dir.join("escape.txt").exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_data_descriptor_entries() {
        let payload_deflate = "Data descriptor deflate payload from macOS/Python ZIP!\n"
            .repeat(128)
            .into_bytes();
        let payload_store = b"stored with data descriptor".to_vec();

        // Standard bit-3 (LFH sizes=0, CDH has true sizes) + deferred CDH fallback
        let zip_bytes = build_custom_zip(&[
            ("mac/deflated.txt", &payload_deflate, 8, true, false),
            ("mac/stored.txt", &payload_store, 0, true, false),
            ("mac/deferred.txt", &payload_deflate, 8, true, true),
        ]);

        let entries = read_zip_bytes(&zip_bytes).unwrap();
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0].data, payload_deflate);
        assert_eq!(entries[1].data, payload_store);
        assert_eq!(entries[2].data, payload_deflate);

        let dir = unique_temp_dir("datadesc");
        let count =
            extract_zip_bytes_to_dir_with_limits(&zip_bytes, &dir, ZipLimits::default()).unwrap();
        assert_eq!(count, 3);
        assert_eq!(fs::read(dir.join("mac/deflated.txt")).unwrap(), payload_deflate);
        assert_eq!(fs::read(dir.join("mac/stored.txt")).unwrap(), payload_store);
        assert_eq!(fs::read(dir.join("mac/deferred.txt")).unwrap(), payload_deflate);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_zip_bomb_limits_declared_and_streaming() {
        let big = vec![b'A'; 64 * 1024]; // compresses to ~100 bytes
        let zip_bytes = build_custom_zip(&[("bomb.bin", &big, 8, false, false)]);

        // 1. Rejected by declared total/entry byte limit
        let tight = ZipLimits {
            max_entries: 10,
            max_entry_bytes: 16 * 1024,
            max_total_bytes: 16 * 1024,
        };
        assert!(read_zip_bytes_with_limits(&zip_bytes, tight).is_err());

        // 2. Rejected by entry count limit
        let entry_cap = ZipLimits {
            max_entries: 0,
            max_entry_bytes: 1024 * 1024,
            max_total_bytes: 1024 * 1024,
        };
        assert!(read_zip_bytes_with_limits(&zip_bytes, entry_cap).is_err());

        // 3. Spoofed CDH claiming uncompressed size = 10 bytes while stream inflates to 64 KiB
        let mut spoofed = zip_bytes.clone();
        // Patch CDH uncomp_size (offset 24 from SIG_CDH) to 10 bytes
        let cd_pos = spoofed
            .windows(4)
            .position(|w| w == SIG_CDH.to_le_bytes())
            .unwrap();
        spoofed[cd_pos + 24..cd_pos + 28].copy_from_slice(&10u32.to_le_bytes());

        let dir = unique_temp_dir("bomb");
        let res = extract_zip_bytes_to_dir_with_limits(&spoofed, &dir, tight);
        assert!(res.is_err());
        // Partial file must be cleaned up on failure
        assert!(!dir.join("bomb.bin").exists());
        let _ = fs::remove_dir_all(&dir);
    }
}

