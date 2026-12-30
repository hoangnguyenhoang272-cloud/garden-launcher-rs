//! RAM footprint & Jetsam budget monitor.
//! Mirrors `ModGarden/RamMonitor.m`:
//! - On iOS/macOS: uses `mach_task_self()` + `task_info(TASK_VM_INFO)` and `os_proc_available_memory()`.
//! - On Linux: parses `/proc/self/status` (`VmRSS`) + `/proc/meminfo` (`MemAvailable`, `MemTotal`).

use std::sync::atomic::{AtomicU64, Ordering};

use crate::localization::tr;

static PEAK_BYTES: AtomicU64 = AtomicU64::new(0);

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct RamSnapshot {
    pub used_bytes: u64,
    pub avail_bytes: u64,
    pub budget_bytes: u64,
    pub peak_bytes: u64,
    pub device_bytes: u64,
    pub usage_pct: f64,
    /// 0 = Normal, 1 = Warning (>=85%), 2 = Critical (>=90%)
    pub alert_level: u8,
}

pub fn format_mem_compact(bytes: u64) -> String {
    let mb = bytes as f64 / (1024.0 * 1024.0);
    if mb >= 1024.0 {
        format!("{:.2}G", mb / 1024.0)
    } else {
        format!("{:.0}M", mb)
    }
}

pub fn format_mem_mb(bytes: u64) -> String {
    let mb = bytes as f64 / (1024.0 * 1024.0);
    format!("{:.0} MB", mb)
}

pub fn thermal_label(state: u8) -> &'static str {
    match state {
        1 => tr("Warm", "Ấm nhẹ"),
        2 => tr("Hot", "Nóng"),
        3 => tr("Critical!", "Rất nóng!"),
        _ => tr("Cool", "Mát"),
    }
}

pub fn reset_peak() {
    let used = current_footprint_bytes();
    PEAK_BYTES.store(used, Ordering::Relaxed);
}

pub fn sample_ram() -> RamSnapshot {
    let used = current_footprint_bytes();
    let avail = available_memory_bytes();
    let budget = used.saturating_add(avail);
    let device = device_total_memory_bytes();

    let mut peak = PEAK_BYTES.load(Ordering::Relaxed);
    while used > peak {
        match PEAK_BYTES.compare_exchange_weak(peak, used, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => {
                peak = used;
                break;
            }
            Err(cur) => peak = cur,
        }
    }

    let usage_pct = if budget > 0 {
        (used as f64) * 100.0 / (budget as f64)
    } else {
        0.0
    };
    let alert_level = if usage_pct >= 90.0 {
        2
    } else if usage_pct >= 85.0 {
        1
    } else {
        0
    };

    RamSnapshot {
        used_bytes: used,
        avail_bytes: avail,
        budget_bytes: budget,
        peak_bytes: peak.max(used),
        device_bytes: device,
        usage_pct,
        alert_level,
    }
}

#[cfg(any(target_os = "ios", target_os = "macos"))]
fn current_footprint_bytes() -> u64 {
    use std::ffi::c_int;
    const TASK_VM_INFO: u32 = 22;
    const KERN_SUCCESS: c_int = 0;

    #[repr(C)]
    struct TaskVmInfo {
        virtual_size: u64,
        region_count: i32,
        page_size: i32,
        resident_size: u64,
        resident_size_peak: u64,
        device: u64,
        device_peak: u64,
        internal: u64,
        internal_peak: u64,
        external: u64,
        external_peak: u64,
        reusable: u64,
        reusable_peak: u64,
        purgeable_volatile_pmap: u64,
        purgeable_volatile_resident: u64,
        purgeable_volatile_virtual: u64,
        compressed: u64,
        compressed_peak: u64,
        compressed_lifetime: u64,
        phys_footprint: u64,
        _pad: [u64; 24],
    }

    extern "C" {
        fn mach_task_self() -> u32;
        fn task_info(
            target_task: u32,
            flavor: u32,
            task_info_out: *mut u32,
            task_info_out_cnt: *mut u32,
        ) -> c_int;
    }

    let mut info: TaskVmInfo = unsafe { std::mem::zeroed() };
    let mut count = (std::mem::size_of::<TaskVmInfo>() / std::mem::size_of::<u32>()) as u32;
    let kr = unsafe {
        task_info(
            mach_task_self(),
            TASK_VM_INFO,
            (&mut info as *mut TaskVmInfo) as *mut u32,
            &mut count,
        )
    };
    if kr == KERN_SUCCESS {
        info.phys_footprint
    } else {
        0
    }
}

#[cfg(target_os = "ios")]
fn available_memory_bytes() -> u64 {
    extern "C" {
        fn os_proc_available_memory() -> usize;
    }
    unsafe { os_proc_available_memory() as u64 }
}

#[cfg(target_os = "macos")]
fn available_memory_bytes() -> u64 {
    device_total_memory_bytes().saturating_sub(current_footprint_bytes())
}

#[cfg(any(target_os = "ios", target_os = "macos"))]
fn device_total_memory_bytes() -> u64 {
    use std::ffi::{c_char, c_int, c_void};
    extern "C" {
        fn sysctlbyname(
            name: *const c_char,
            oldp: *mut c_void,
            oldlenp: *mut usize,
            newp: *mut c_void,
            newlen: usize,
        ) -> c_int;
    }
    let mut mem: u64 = 0;
    let mut size = std::mem::size_of::<u64>();
    let name = b"hw.memsize\0";
    let rc = unsafe {
        sysctlbyname(
            name.as_ptr() as *const c_char,
            (&mut mem as *mut u64) as *mut c_void,
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc == 0 { mem } else { 0 }
}

#[cfg(target_os = "linux")]
fn parse_proc_kb(path: &str, key: &str) -> u64 {
    if let Ok(content) = std::fs::read_to_string(path) {
        for line in content.lines() {
            if let Some(rest) = line.strip_prefix(key) {
                if let Some(num) = rest.split_whitespace().next() {
                    if let Ok(kb) = num.parse::<u64>() {
                        return kb * 1024;
                    }
                }
            }
        }
    }
    0
}

#[cfg(target_os = "linux")]
fn current_footprint_bytes() -> u64 {
    parse_proc_kb("/proc/self/status", "VmRSS:")
}

#[cfg(target_os = "linux")]
fn available_memory_bytes() -> u64 {
    parse_proc_kb("/proc/meminfo", "MemAvailable:")
}

#[cfg(target_os = "linux")]
fn device_total_memory_bytes() -> u64 {
    parse_proc_kb("/proc/meminfo", "MemTotal:")
}

#[cfg(not(any(target_os = "ios", target_os = "macos", target_os = "linux")))]
fn current_footprint_bytes() -> u64 { 0 }
#[cfg(not(any(target_os = "ios", target_os = "macos", target_os = "linux")))]
fn available_memory_bytes() -> u64 { 0 }
#[cfg(not(any(target_os = "ios", target_os = "macos", target_os = "linux")))]
fn device_total_memory_bytes() -> u64 { 0 }
