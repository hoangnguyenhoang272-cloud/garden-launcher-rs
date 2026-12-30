//! Garden Launcher iOS v3.0.16 — Universal Dual Harmony Engine (Rust Port).
//!
//! Faithfully mirrors `ModGarden/HarmonyEngine.m` with 100% ABI-compatible `extern "C"` exports:
//! - **Mode 1 (0% JIT)**: Mono 8.0.33 Interpreter Detour via `MINT_TIER_ENTER_METHOD`
//!   + Coop GC Unsafe P/Invoke transition (`mono_enter_gc_unsafe` / `mono_exit_gc_unsafe`)
//!   + Boot-time `INTERP_OPT_TIERING` disable (`0x1005fb248`: `0x3f -> 0x2f`)
//!   + Mach-O `SDViOS` image/slide & ARM64 prologue fingerprint verification
//!   + `optimized`-flag vtable guard + pre-tiered `imethod` redirect + multi-mod stacking
//!   + Selective `hot_reload` `no_inline` + `skip_visibility` + Family method/field widening
//!   (0% RX memory writes — works on stock iOS 14–27+ & LiveContainer without JIT).
//! - **Mode 2 (ARM64 JIT)**: Delegates to registered `SDViOS_JIT` 5-tier ARM64 native code patcher.

use std::collections::HashMap;
use std::ffi::{c_char, c_int, c_void};
use std::sync::Mutex;

// ---- Exact Disassembly-Proven .NET 8.0.33 (da7a9beab) orig SDViOS Constants ----
pub const SDV_ORIG_VA_GET_IMETHOD: u64 = 0x1002dbdac;
pub const SDV_ORIG_VA_TRANSFORM_METHOD: u64 = 0x1002f5970;
pub const SDV_ORIG_VA_REG_PATCH_SITE: u64 = 0x1003082ec;
pub const SDV_ORIG_VA_TIER_UP_ENTER: u64 = 0x1003083d0;
pub const SDV_ORIG_VA_ENTER_GC_UNSAFE: u64 = 0x1001c7540;
pub const SDV_ORIG_VA_EXIT_GC_UNSAFE: u64 = 0x1001c7880;
pub const SDV_ORIG_VA_ERROR_CLEANUP: u64 = 0x1001be1d0;
pub const SDV_ORIG_VA_ERROR_GET_MESSAGE: u64 = 0x1001be2c4;
pub const SDV_ORIG_VA_HR_FN_TABLE: u64 = 0x1005f88b0;
pub const SDV_ORIG_VA_HR_STUB_ENABLED: u64 = 0x1001aab10;
pub const SDV_ORIG_VA_HR_STUB_NOINLINE: u64 = 0x1001aab20;
pub const SDV_ORIG_VA_HR_DISABLED_CACHE: u64 = 0x10062dfd0;
/// `mono_interp_opt` in `__DATA` (initial `0x3f`; bit 4 = `INTERP_OPT_TIERING`).
pub const SDV_ORIG_VA_INTERP_OPT: u64 = 0x1005fb248;
pub const SDV_INTERP_OPT_INITIAL: u32 = 0x3f;
pub const SDV_INTERP_OPT_TIERING_BIT: u32 = 0x10;
pub const SDV_ORIG_VA_TIERING_ENABLED: u64 = 0x10062e000;
pub const SDV_ORIG_VA_TIERING_MUTEX: u64 = 0x10062e010;

// ---- Exact InterpMethod field offsets proven from ios_mono/libmonosgen-2.0.a & orig SDViOS ----
pub const SDV_IM_OFF_METHOD: usize = 0x00;
pub const SDV_IM_OFF_CODE: usize = 0x10;
pub const SDV_IM_OFF_STACK_SIZE: usize = 0x90;
pub const SDV_IM_OFF_ALLOCA_SIZE: usize = 0x94;
pub const SDV_IM_OFF_TRANSFORMED: usize = 0x9c;
pub const SDV_IM_OFF_PARAM_COUNT: usize = 0xa0;
pub const SDV_IM_OFF_HASTHIS: usize = 0xa4;
pub const SDV_IM_OFF_CODE_TYPE: usize = 0xac;
pub const SDV_IM_OFF_ENTRY_COUNT: usize = 0xb4;
pub const SDV_IM_OFF_OPTIMIZED: usize = 0xb8;
/// Bit 2 (`0x04`) = `imethod->optimized` (verified at `0x1002dbf98` & `0x100308304`).
pub const SDV_IM_OFF_FLAGS: usize = 0xc8;
pub const SDV_IM_FLAG_OPTIMIZED: u8 = 0x04;

// ---- Exact MonoMethod / MonoClassField / MonoType / MonoClass / MonoImage offsets ----
pub const SDV_MONO_METHOD_FLAGS_OFF: usize = 0x00;
pub const SDV_MONO_METHOD_KLASS_OFF: usize = 0x08;
/// Bit 4 (`0x10`) = `is_inflated`, Bit 5 (`0x20`) = `skip_visibility`.
pub const SDV_MONO_METHOD_BITFLD_OFF: usize = 0x21;
pub const SDV_MONO_METHOD_IS_INFLATED_BIT: u8 = 0x10;
pub const SDV_MONO_METHOD_SKIP_VISIBILITY_BIT: u8 = 0x20;
/// `((MonoMethodInflated *)m)->declaring`
pub const SDV_MONO_INFLATED_DECL_OFF: usize = 0x40;
/// `((MonoClassField *)f)->type` (verified at `0x1002131d8`)
pub const SDV_MONO_FIELD_TYPE_OFF: usize = 0x00;
/// `((MonoType *)t)->attrs` (low 3 bits = `FieldAccessMask`, verified at `0x100213224`)
pub const SDV_MONO_TYPE_ATTRS_OFF: usize = 0x08;
pub const SDV_MONO_CLASS_IMAGE_OFF: usize = 0x38;
pub const SDV_MONO_IMAGE_NAME_OFF: usize = 0x30;

// ---- InterpMethod code_type enum ----
pub const SDV_IM_CODE_INTERP: i32 = 0;
pub const SDV_IM_CODE_COMPILED: i32 = 1;
pub const SDV_IM_CODE_UNKNOWN: i32 = 2;

// ---- Exact MINT opcodes proven from mintops.c.o ----
/// `0x0273` (627) = `MINT_TIER_ENTER_METHOD` (oplen = 1)
pub const MINT_TIER_ENTER_METHOD: u16 = 0x0273;
/// `0x0297` (663) = `MINT_NOP` (oplen = 1)
pub const MINT_NOP: u16 = 0x0297;
/// `0x0004` (4) = `MINT_RET_VOID` (oplen = 1)
pub const MINT_RET_VOID: u16 = 0x0004;

/// Static MINT bytecode stub that triggers `mono_interp_tier_up_frame_enter` -> `repl_im`.
pub static SDV_INTERP_TIER_REDIRECT_CODE: [u16; 4] = [
    MINT_TIER_ENTER_METHOD,
    MINT_NOP,
    MINT_NOP,
    MINT_RET_VOID,
];

// ---- Detour table & Mach-O constants ----
pub const SDV_MAX_SUPERSEDED_REPLS: usize = 64;
pub const SDV_MAX_INTERP_DETOURS: usize = 4096;
pub const SDV_ENTRY_COUNT_PIN: i32 = 100_000;
pub const SDV_MH_MAGIC_64: u32 = 0xfeed_facf;
pub const SDV_LC_SEGMENT_64: u32 = 0x19;

// ---- Minimal-SDK-safe Darwin ARM64 Mach-O ABI structs ----
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct MachHeader64 {
    pub magic: u32,
    pub cputype: i32,
    pub cpusubtype: i32,
    pub filetype: u32,
    pub ncmds: u32,
    pub sizeofcmds: u32,
    pub flags: u32,
    pub reserved: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct LoadCommand {
    pub cmd: u32,
    pub cmdsize: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct SegmentCommand64 {
    pub cmd: u32,
    pub cmdsize: u32,
    pub segname: [u8; 16],
    pub vmaddr: u64,
    pub vmsize: u64,
    pub fileoff: u64,
    pub filesize: u64,
    pub maxprot: i32,
    pub initprot: i32,
    pub nsects: u32,
    pub flags: u32,
}

// ---- Shared JIT Backend Function Types (ABI-matched to garden_core.h) ----
pub type SdvJitDetourFn = unsafe extern "C" fn(*mut c_void, *mut c_void) -> c_int;
pub type SdvJitUndetourFn = unsafe extern "C" fn(*mut c_void) -> c_int;
pub type SdvJitIntFn = unsafe extern "C" fn() -> c_int;
pub type SdvJitStrFn = unsafe extern "C" fn() -> *const c_char;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum HarmonyMode {
    Disabled = 0,
    InterpreterDetour = 1,
    Arm64Jit = 2,
}

#[derive(Default)]
struct JitBackend {
    detour: Option<SdvJitDetourFn>,
    undetour: Option<SdvJitUndetourFn>,
    enabled: Option<SdvJitIntFn>,
    count: Option<SdvJitIntFn>,
    last_err: Option<SdvJitStrFn>,
}

/// Tracks a single interpreter detour slot, including pre-tiered `InterpMethod` state
/// and multi-mod stacked replacements (`superseded_repls`).
#[allow(dead_code)]
#[derive(Debug, Clone)]
struct InterpDetourSlot {
    orig_method: usize,
    orig_im: usize,
    pre_opt_im: usize,
    cur_repl_im: usize,
    /// `(superseded_im_ptr, saved_code_ptr)` pairs for stacked multi-mod detours.
    superseded_repls: Vec<(usize, usize)>,
    saved_code: usize,
    pre_opt_saved_code: usize,
    saved_stack_size: u32,
    saved_alloca_size: u32,
    saved_transformed: i32,
    saved_code_type: i32,
    saved_optimized_flag: u8,
    active: bool,
}

impl InterpDetourSlot {
    fn new(orig_method: usize, orig_im: usize) -> Self {
        Self {
            orig_method,
            orig_im,
            pre_opt_im: 0,
            cur_repl_im: 0,
            superseded_repls: Vec::new(),
            saved_code: 0,
            pre_opt_saved_code: 0,
            saved_stack_size: 0,
            saved_alloca_size: 0,
            saved_transformed: 0,
            saved_code_type: 0,
            saved_optimized_flag: 0,
            active: false,
        }
    }
}

struct HarmonyState {
    jit: JitBackend,
    safe_mode_disabled: bool,
    interp_ready: bool,
    detours: HashMap<usize, InterpDetourSlot>,
    allowed_methods: Vec<usize>,
    allowed_fields: Vec<usize>,
    /// Fixed heap-backed NUL-terminated buffer so pointers returned by `sdv_harmony_last_error()`
    /// never dangle even across subsequent `set_error()` calls.
    last_error: Box<[u8; 512]>,
    main_image_slide: Option<isize>,
    #[cfg(target_os = "ios")]
    mono: Option<ios_runtime::MonoRuntimeBindings>,
    #[cfg(target_os = "ios")]
    log_path: Option<std::path::PathBuf>,
}

impl HarmonyState {
    fn new() -> Self {
        Self {
            jit: JitBackend::default(),
            safe_mode_disabled: false,
            // On iOS, `init_harmony_engine_on_boot` verifies the SDViOS binary fingerprint
            // before setting `interp_ready = true`. On non-iOS hosts, interpreter mode is
            // ready by default so desktop/CI unit tests exercise the detour table directly.
            interp_ready: !cfg!(target_os = "ios"),
            detours: HashMap::new(),
            allowed_methods: Vec::new(),
            allowed_fields: Vec::new(),
            last_error: Box::new([0u8; 512]),
            main_image_slide: None,
            #[cfg(target_os = "ios")]
            mono: None,
            #[cfg(target_os = "ios")]
            log_path: None,
        }
    }

    fn set_error(&mut self, msg: &str) {
        self.last_error.fill(0);
        let bytes = msg.as_bytes();
        let max_len = self.last_error.len() - 1;
        let mut n = 0;
        for &b in bytes.iter().take(max_len) {
            self.last_error[n] = if b == 0 { b' ' } else { b };
            n += 1;
        }
        self.last_error[n] = 0;
    }

    fn last_error_ptr(&self) -> *const c_char {
        self.last_error.as_ptr() as *const c_char
    }

    fn jit_is_registered(&self) -> bool {
        self.jit.detour.is_some()
    }

    fn jit_is_active(&self) -> bool {
        if let Some(f) = self.jit.enabled {
            unsafe { f() != 0 }
        } else {
            false
        }
    }

    fn active_detour_count(&self) -> usize {
        self.detours.values().filter(|s| s.active).count()
    }
}

#[cfg(not(test))]
static HARMONY: Mutex<Option<HarmonyState>> = Mutex::new(None);

#[cfg(test)]
std::thread_local! {
    static TEST_HARMONY: Mutex<Option<HarmonyState>> = const { Mutex::new(None) };
}

fn with_state<F, R>(f: F) -> R
where
    F: FnOnce(&mut HarmonyState) -> R,
{
    #[cfg(not(test))]
    {
        let mut guard = HARMONY.lock().unwrap_or_else(|e| e.into_inner());
        let st = guard.get_or_insert_with(HarmonyState::new);
        f(st)
    }
    #[cfg(test)]
    {
        TEST_HARMONY.with(|cell| {
            let mut guard = cell.lock().unwrap_or_else(|e| e.into_inner());
            let st = guard.get_or_insert_with(HarmonyState::new);
            f(st)
        })
    }
}

// ============================================================================
// Pure Cross-Platform Harmony Helpers (used on iOS & unit-tested on Linux)
// ============================================================================

/// Computes a runtime address from a static `.NET 8.0.33` virtual address + ASLR slide.
#[inline]
pub fn slide_va(static_va: u64, slide: isize) -> usize {
    (static_va as i64).wrapping_add(slide as i64) as usize
}

/// Computes the patched `mono_interp_opt` value with `INTERP_OPT_TIERING` (bit 4) cleared.
///
/// Only clears bit 4 when `cur_opt == 0x3f` (the exact disassembly-proven `.NET 8.0.33`
/// initial value), preserving all 5 other interpreter optimizations (`0x2f`).
#[inline]
pub fn compute_disabled_tiering_opt(cur_opt: u32) -> u32 {
    if cur_opt == SDV_INTERP_OPT_INITIAL {
        cur_opt & !SDV_INTERP_OPT_TIERING_BIT
    } else {
        cur_opt
    }
}

/// Widens protected (`Family = 4` / `FamANDAssem = 2`) ECMA-335 member access flags
/// without ever promoting to `Public (6)`.
///
/// - `Family (4)` -> `FamORAssem (5)` (`protected internal`)
/// - `FamANDAssem (2)` -> `Assembly (3)` (`internal`)
///
/// Keeping `IsPublic == false` prevents exposing non-`[XmlIgnore]` protected members
/// to `XmlSerializer(BindingFlags.Public)` (which would break SpaceCore Load/Save).
#[inline]
pub fn widen_access_bits(cur_flags: u16) -> Option<u16> {
    let acc = cur_flags & 0x7;
    let target_acc = match acc {
        4 => 5,
        2 => 3,
        _ => return None,
    };
    Some((cur_flags & !0x7) | target_acc)
}

/// Verifies calling-convention / parameter-count compatibility between `orig` and `repl`
/// `InterpMethod`s (allowing static replacement methods to take `this` as an explicit first param).
#[inline]
pub fn signature_compatible(
    orig_params: u32,
    orig_has_this: u32,
    repl_params: u32,
    repl_has_this: u32,
) -> bool {
    if orig_has_this != 0 && repl_has_this == 0 {
        repl_params == orig_params.saturating_add(1)
    } else if orig_has_this == repl_has_this {
        repl_params == orig_params
    } else {
        false
    }
}

/// Selective `hot_reload` `no_inline` policy for the 0% JIT Mono Interpreter:
/// - Returns `false` (allow full-speed inlining) for `.NET` BCL and Harmony/Cecil/JSON tooling.
/// - Returns `true` (forbid inlining) for Stardew Valley, MonoGame, SMAPI, and all Mod DLLs.
pub fn should_forbid_inlining(assembly_name: &str) -> bool {
    if assembly_name.is_empty() {
        return false;
    }
    if assembly_name.starts_with("System.")
        || assembly_name.starts_with("Microsoft.")
        || matches!(
            assembly_name,
            "mscorlib"
                | "netstandard"
                | "0Harmony"
                | "MonoMod.Common"
                | "Mono.Cecil"
                | "Newtonsoft.Json"
        )
    {
        return false;
    }
    true
}

/// Parses `.garden/harmony_engine.cfg` content. Defaults to enabled (`true`) unless explicitly
/// set to `"0"`, `"false"`, or `"off"` (case-insensitive).
pub fn parse_harmony_config_enabled(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return true;
    }
    let lower = trimmed.to_ascii_lowercase();
    !(lower.starts_with('0') || lower == "false" || lower == "off")
}

/// Safely verifies that a loaded 64-bit Mach-O header's `LC_SEGMENT_64` load commands
/// cover `[va_start, va_start + va_len)` before dereferencing target virtual addresses.
///
/// # Safety
/// `mh` must point to a valid in-memory 64-bit Mach-O header followed by `mh.ncmds`
/// load commands within mapped memory.
pub unsafe fn macho_covers_range(mh: *const MachHeader64, va_start: u64, va_len: u64) -> bool {
    if mh.is_null() {
        return false;
    }
    let header = unsafe { std::ptr::read_unaligned(mh) };
    if header.magic != SDV_MH_MAGIC_64 {
        return false;
    }
    let va_end = match va_start.checked_add(va_len) {
        Some(end) => end,
        None => return false,
    };
    let mut ptr = (mh as *const u8).add(std::mem::size_of::<MachHeader64>());
    for _ in 0..header.ncmds {
        let lc = unsafe { std::ptr::read_unaligned(ptr as *const LoadCommand) };
        if lc.cmdsize == 0 {
            break;
        }
        if lc.cmd == SDV_LC_SEGMENT_64
            && (lc.cmdsize as usize) >= std::mem::size_of::<SegmentCommand64>()
        {
            let seg = unsafe { std::ptr::read_unaligned(ptr as *const SegmentCommand64) };
            if let Some(seg_end) = seg.vmaddr.checked_add(seg.vmsize) {
                if va_start >= seg.vmaddr && va_end <= seg_end {
                    return true;
                }
            }
        }
        ptr = ptr.add(lc.cmdsize as usize);
    }
    false
}

/// Resolves the ASLR slide of the host `SDViOS` Mach-O executable on iOS/macOS.
#[cfg(any(target_os = "ios", target_os = "macos"))]
pub fn resolve_main_image_slide() -> Option<isize> {
    extern "C" {
        fn _dyld_image_count() -> u32;
        fn _dyld_get_image_vmaddr_slide(image_index: u32) -> isize;
    }
    unsafe {
        if _dyld_image_count() > 0 {
            Some(_dyld_get_image_vmaddr_slide(0))
        } else {
            None
        }
    }
}

#[cfg(not(any(target_os = "ios", target_os = "macos")))]
pub fn resolve_main_image_slide() -> Option<isize> {
    None
}

pub fn set_safe_mode_disabled(disabled: bool) {
    #[cfg(target_os = "ios")]
    ios_runtime::set_config_enabled_atomic(!disabled);
    with_state(|st| st.safe_mode_disabled = disabled);
}

// ============================================================================
// iOS ARM64 Mono 8.0.33 Runtime Mechanics (0% JIT Interpreter Detour Engine)
// ============================================================================

#[cfg(target_os = "ios")]
mod ios_runtime {
    use super::*;
    use std::ffi::{CStr, CString};
    use std::fs::{self, OpenOptions};
    use std::io::Write;
    use std::path::Path;
    use std::ptr;
    use std::sync::atomic::{fence, AtomicBool, AtomicI32, AtomicU16, AtomicU32, AtomicU8, Ordering};

    // Darwin libSystem ABI
    const RTLD_DEFAULT: *mut c_void = -2isize as *mut c_void;

    extern "C" {
        fn _dyld_image_count() -> u32;
        fn _dyld_get_image_header(image_index: u32) -> *const c_void;
        fn _dyld_get_image_vmaddr_slide(image_index: u32) -> isize;
        fn _dyld_get_image_name(image_index: u32) -> *const c_char;
        fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void;
        fn pthread_mutex_lock(mutex: *mut c_void) -> c_int;
        fn pthread_mutex_unlock(mutex: *mut c_void) -> c_int;
    }

    pub type MonoInterpGetImethodFn = unsafe extern "C" fn(*mut c_void) -> *mut c_void;
    pub type MonoInterpTransformMethodFn =
        unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void);
    pub type MonoEnterGcUnsafeFn = unsafe extern "C" fn(*mut c_void) -> *mut c_void;
    pub type MonoExitGcUnsafeFn = unsafe extern "C" fn(*mut c_void, *mut c_void);
    pub type MonoErrorCleanupFn = unsafe extern "C" fn(*mut c_void);
    pub type MonoErrorGetMessageFn = unsafe extern "C" fn(*mut c_void) -> *const c_char;

    /// Resolved Mono 8.0.33 interpreter & Coop GC function pointers and runtime globals.
    #[derive(Clone, Copy)]
    pub struct MonoRuntimeBindings {
        pub slide: isize,
        pub get_imethod: MonoInterpGetImethodFn,
        pub transform_method: MonoInterpTransformMethodFn,
        pub enter_gc_unsafe: MonoEnterGcUnsafeFn,
        pub exit_gc_unsafe: MonoExitGcUnsafeFn,
        pub error_cleanup: MonoErrorCleanupFn,
        pub error_get_message: Option<MonoErrorGetMessageFn>,
        pub hr_disabled_flag: *mut AtomicI32,
        pub tiering_enabled: *mut AtomicU8,
        pub tiering_mutex: *mut c_void,
    }

    // Safety: Mono runtime function pointers and global symbol addresses live in the
    // process's static __TEXT/__DATA segments for the entire lifetime of the process.
    unsafe impl Send for MonoRuntimeBindings {}
    unsafe impl Sync for MonoRuntimeBindings {}

    /// Lock-free atomic mirrors for hot-reload callbacks invoked on the Mono interpreter path.
    static HARMONY_CONFIG_ENABLED: AtomicBool = AtomicBool::new(true);
    static HARMONY_INTERP_READY: AtomicBool = AtomicBool::new(false);

    /// Serializes detours while in `STATE_BLOCKING` (GC Safe) so waiting never blocks
    /// Mono SGen Coop GC, and `HARMONY` state lock is never held across Mono runtime calls.
    static DETOUR_SERIAL_LOCK: Mutex<()> = Mutex::new(());

    pub fn set_config_enabled_atomic(enabled: bool) {
        HARMONY_CONFIG_ENABLED.store(enabled, Ordering::Release);
    }

    pub fn set_interp_ready_atomic(ready: bool) {
        HARMONY_INTERP_READY.store(ready, Ordering::Release);
    }

    pub fn lock_detour_serial() -> std::sync::MutexGuard<'static, ()> {
        DETOUR_SERIAL_LOCK.lock().unwrap_or_else(|e| e.into_inner())
    }

    // ---- Unaligned InterpMethod field helpers ----

    #[inline]
    pub unsafe fn im_read_ptr(im: *mut c_void, off: usize) -> *mut c_void {
        unsafe { ptr::read_unaligned((im as *const u8).add(off) as *const *mut c_void) }
    }

    #[inline]
    pub unsafe fn im_write_ptr(im: *mut c_void, off: usize, v: *const c_void) {
        unsafe { ptr::write_unaligned((im as *mut u8).add(off) as *mut *const c_void, v) }
    }

    #[inline]
    pub unsafe fn im_read_u32(im: *mut c_void, off: usize) -> u32 {
        unsafe { ptr::read_unaligned((im as *const u8).add(off) as *const u32) }
    }

    #[inline]
    pub unsafe fn im_write_u32(im: *mut c_void, off: usize, v: u32) {
        unsafe { ptr::write_unaligned((im as *mut u8).add(off) as *mut u32, v) }
    }

    #[inline]
    pub unsafe fn im_read_i32(im: *mut c_void, off: usize) -> i32 {
        unsafe { ptr::read_unaligned((im as *const u8).add(off) as *const i32) }
    }

    #[inline]
    pub unsafe fn im_write_i32(im: *mut c_void, off: usize, v: i32) {
        unsafe { ptr::write_unaligned((im as *mut u8).add(off) as *mut i32, v) }
    }

    /// Reads the assembly name of a `MonoMethod` via `method->klass->image->name`.
    pub unsafe fn get_method_assembly_name<'a>(mono_method: *mut c_void) -> Option<&'a str> {
        if mono_method.is_null() {
            return None;
        }
        let klass = unsafe { im_read_ptr(mono_method, SDV_MONO_METHOD_KLASS_OFF) };
        if klass.is_null() {
            return None;
        }
        let image = unsafe { im_read_ptr(klass, SDV_MONO_CLASS_IMAGE_OFF) };
        if image.is_null() {
            return None;
        }
        let name_ptr = unsafe { im_read_ptr(image, SDV_MONO_IMAGE_NAME_OFF) as *const c_char };
        if name_ptr.is_null() {
            return None;
        }
        unsafe { CStr::from_ptr(name_ptr).to_str().ok() }
    }

    // ---- Selective hot_reload hooks installed in SDViOS __DATA ----

    pub unsafe extern "C" fn sdv_hr_update_enabled(flags: *mut c_int) -> c_int {
        if !flags.is_null() {
            unsafe { *flags = 0 };
        }
        if HARMONY_CONFIG_ENABLED.load(Ordering::Relaxed)
            && HARMONY_INTERP_READY.load(Ordering::Relaxed)
        {
            1
        } else {
            0
        }
    }

    pub unsafe extern "C" fn sdv_hr_no_inline(_caller: *mut c_void, callee: *mut c_void) -> c_int {
        if !HARMONY_CONFIG_ENABLED.load(Ordering::Relaxed) || callee.is_null() {
            return 0;
        }
        match unsafe { get_method_assembly_name(callee) } {
            Some(name) if should_forbid_inlining(name) => 1,
            _ => 0,
        }
    }

    // ---- Coop GC Unsafe RAII Transition Guard ----

    /// Transitions a P/Invoke thread from `STATE_BLOCKING` (GC Safe) to `STATE_RUNNING`
    /// (GC Unsafe) before calling `mono_interp_get_imethod` / `mono_interp_transform_method`,
    /// and unconditionally transitions back on drop.
    pub struct GcUnsafeGuard<'a> {
        exit_fn: MonoExitGcUnsafeFn,
        cookie: *mut c_void,
        stackdata: &'a mut [*mut c_void; 2],
    }

    impl<'a> GcUnsafeGuard<'a> {
        #[inline(never)]
        pub unsafe fn enter(
            bindings: &MonoRuntimeBindings,
            stackdata: &'a mut [*mut c_void; 2],
        ) -> Self {
            let base_ptr = stackdata.as_mut_ptr() as *mut c_void;
            stackdata[0] = base_ptr;
            stackdata[1] = b"sdv_harmony_detour\0".as_ptr() as *mut c_void;
            let cookie = unsafe { (bindings.enter_gc_unsafe)(base_ptr) };
            Self {
                exit_fn: bindings.exit_gc_unsafe,
                cookie,
                stackdata,
            }
        }
    }

    impl Drop for GcUnsafeGuard<'_> {
        fn drop(&mut self) {
            let base_ptr = self.stackdata.as_mut_ptr() as *mut c_void;
            unsafe { (self.exit_fn)(self.cookie, base_ptr) };
        }
    }

    // ---- Tiering Mutex RAII Guard ----

    pub struct TieringMutexGuard {
        mutex: *mut c_void,
        locked: bool,
    }

    impl TieringMutexGuard {
        pub unsafe fn acquire(bindings: &MonoRuntimeBindings) -> Self {
            if !bindings.tiering_mutex.is_null() && !bindings.tiering_enabled.is_null() {
                let enabled = unsafe { (*bindings.tiering_enabled).load(Ordering::Acquire) };
                if enabled == 1 && unsafe { pthread_mutex_lock(bindings.tiering_mutex) } == 0 {
                    return Self {
                        mutex: bindings.tiering_mutex,
                        locked: true,
                    };
                }
            }
            Self {
                mutex: ptr::null_mut(),
                locked: false,
            }
        }
    }

    impl Drop for TieringMutexGuard {
        fn drop(&mut self) {
            if self.locked && !self.mutex.is_null() {
                unsafe {
                    pthread_mutex_unlock(self.mutex);
                }
            }
        }
    }

    // ---- ARM64 Code Word Verification & Mach-O SDViOS Image Discovery ----

    unsafe fn verify_code_words(addr: usize, w0: u32, w1: u32, w2: u32, w3: u32) -> bool {
        let ins = addr as *const u32;
        unsafe {
            ptr::read_unaligned(ins) == w0
                && ptr::read_unaligned(ins.add(1)) == w1
                && ptr::read_unaligned(ins.add(2)) == w2
                && ptr::read_unaligned(ins.add(3)) == w3
        }
    }

    /// Scans loaded dyld images to find the orig `.NET 8.0.33` `SDViOS` binary, verifying
    /// segment coverage, 6 ARM64 function prologues, and the `hot_reload` function table.
    pub unsafe fn find_sdvios_image_slide() -> Option<(isize, bool)> {
        let img_count = unsafe { _dyld_image_count() };
        for pass in 0..2u32 {
            for i in 0..img_count {
                let name_ptr = unsafe { _dyld_get_image_name(i) };
                if name_ptr.is_null() {
                    continue;
                }
                if pass == 0 && i != 0 {
                    let name = unsafe { CStr::from_ptr(name_ptr).to_string_lossy() };
                    if !name.contains("/SDViOS") {
                        continue;
                    }
                }
                let mh = unsafe { _dyld_get_image_header(i) as *const MachHeader64 };
                if mh.is_null() {
                    continue;
                }
                let required_ranges: &[(u64, u64)] = &[
                    (SDV_ORIG_VA_GET_IMETHOD, 16),
                    (SDV_ORIG_VA_TRANSFORM_METHOD, 16),
                    (SDV_ORIG_VA_REG_PATCH_SITE, 16),
                    (SDV_ORIG_VA_TIER_UP_ENTER, 16),
                    (SDV_ORIG_VA_ENTER_GC_UNSAFE, 16),
                    (SDV_ORIG_VA_EXIT_GC_UNSAFE, 16),
                    (SDV_ORIG_VA_HR_FN_TABLE, 48),
                    (SDV_ORIG_VA_HR_DISABLED_CACHE, 4),
                    (SDV_ORIG_VA_TIERING_ENABLED, 8),
                    (SDV_ORIG_VA_TIERING_MUTEX, 64),
                ];
                if !required_ranges
                    .iter()
                    .all(|&(va, len)| unsafe { macho_covers_range(mh, va, len) })
                {
                    continue;
                }

                let slide = unsafe { _dyld_get_image_vmaddr_slide(i) };
                if !unsafe {
                    verify_code_words(
                        slide_va(SDV_ORIG_VA_GET_IMETHOD, slide),
                        0xa9bc_5ff8,
                        0xa901_57f6,
                        0xa902_4ff4,
                        0xa903_7bfd,
                    )
                } {
                    continue;
                }
                if !unsafe {
                    verify_code_words(
                        slide_va(SDV_ORIG_VA_TRANSFORM_METHOD, slide),
                        0xd105_03ff,
                        0xa90f_67fa,
                        0xa910_5ff8,
                        0xa911_57f6,
                    )
                } {
                    continue;
                }
                if !unsafe {
                    verify_code_words(
                        slide_va(SDV_ORIG_VA_REG_PATCH_SITE, slide),
                        0xa9bd_57f6,
                        0xa901_4ff4,
                        0xa902_7bfd,
                        0x9100_83fd,
                    )
                } {
                    continue;
                }
                if !unsafe {
                    verify_code_words(
                        slide_va(SDV_ORIG_VA_TIER_UP_ENTER, slide),
                        0xa9be_4ff4,
                        0xa901_7bfd,
                        0x9100_43fd,
                        0xaa01_03f4,
                    )
                } {
                    continue;
                }
                if !unsafe {
                    verify_code_words(
                        slide_va(SDV_ORIG_VA_ENTER_GC_UNSAFE, slide),
                        0xa9be_4ff4,
                        0xa901_7bfd,
                        0x9100_43fd,
                        0xaa00_03f3,
                    )
                } {
                    continue;
                }
                if !unsafe {
                    verify_code_words(
                        slide_va(SDV_ORIG_VA_EXIT_GC_UNSAFE, slide),
                        0xa9be_4ff4,
                        0xa901_7bfd,
                        0x9100_43fd,
                        0xb000_2368,
                    )
                } {
                    continue;
                }

                let hr_table = slide_va(SDV_ORIG_VA_HR_FN_TABLE, slide) as *const usize;
                if unsafe { ptr::read_unaligned(hr_table) } != 1 {
                    continue;
                }
                if unsafe { ptr::read_unaligned(hr_table.add(3)) }
                    != slide_va(SDV_ORIG_VA_HR_STUB_ENABLED, slide)
                {
                    continue;
                }
                if unsafe { ptr::read_unaligned(hr_table.add(4)) }
                    != slide_va(SDV_ORIG_VA_HR_STUB_NOINLINE, slide)
                {
                    continue;
                }

                let interp_opt_covered =
                    unsafe { macho_covers_range(mh, SDV_ORIG_VA_INTERP_OPT, 4) };
                return Some((slide, interp_opt_covered));
            }
        }
        None
    }

    /// Attempts `dlsym(RTLD_DEFAULT, ...)` fallback if `SDViOS_JIT` was loaded with global symbols.
    pub fn try_resolve_jit_dlsym(jit: &mut JitBackend) -> bool {
        if jit.detour.is_some() {
            return true;
        }
        unsafe {
            let sym_detour = CString::new("sdv_jit_harmony_detour").unwrap();
            let d = dlsym(RTLD_DEFAULT, sym_detour.as_ptr());
            if d.is_null() {
                return false;
            }
            jit.detour = Some(std::mem::transmute::<*mut c_void, SdvJitDetourFn>(d));

            let sym_undetour = CString::new("sdv_jit_harmony_undetour").unwrap();
            let u = dlsym(RTLD_DEFAULT, sym_undetour.as_ptr());
            if !u.is_null() {
                jit.undetour = Some(std::mem::transmute::<*mut c_void, SdvJitUndetourFn>(u));
            }

            let sym_enabled = CString::new("sdv_jit_harmony_is_enabled").unwrap();
            let e = dlsym(RTLD_DEFAULT, sym_enabled.as_ptr());
            if !e.is_null() {
                jit.enabled = Some(std::mem::transmute::<*mut c_void, SdvJitIntFn>(e));
            }

            let sym_count = CString::new("sdv_jit_harmony_get_detour_count").unwrap();
            let c = dlsym(RTLD_DEFAULT, sym_count.as_ptr());
            if !c.is_null() {
                jit.count = Some(std::mem::transmute::<*mut c_void, SdvJitIntFn>(c));
            }

            let sym_err = CString::new("sdv_jit_harmony_last_error").unwrap();
            let le = dlsym(RTLD_DEFAULT, sym_err.as_ptr());
            if !le.is_null() {
                jit.last_err = Some(std::mem::transmute::<*mut c_void, SdvJitStrFn>(le));
            }
            true
        }
    }

    pub fn append_log_line(log_path: Option<&Path>, line: &str) {
        if let Some(p) = log_path {
            if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(p) {
                let _ = writeln!(f, "{line}");
            }
        }
    }

    /// Boot-time initialization called before `main()` / `mono_jit_init()`:
    /// - Reads `.garden/harmony_engine.cfg`
    /// - Resolves `SDViOS_JIT` or fingerprints orig `SDViOS` Mach-O image & slide
    /// - Clears `INTERP_OPT_TIERING` (bit 4) in writable `__DATA` `mono_interp_opt` (`0x3f -> 0x2f`)
    /// - Arms selective `hot_reload` `no_inline` hooks in `SDV_ORIG_VA_HR_FN_TABLE`
    pub fn init_on_boot(docs_path: Option<&Path>) {
        let log_path = docs_path.map(|d| {
            let err_dir = d.join("ErrorLogs");
            let _ = fs::create_dir_all(&err_dir);
            let p = err_dir.join("harmony-status.log");
            let _ = fs::remove_file(&p);
            p
        });

        let cfg_on = docs_path
            .and_then(|d| fs::read_to_string(d.join(".garden").join("harmony_engine.cfg")).ok())
            .map(|raw| parse_harmony_config_enabled(&raw))
            .unwrap_or(true);

        set_config_enabled_atomic(cfg_on);

        with_state(|st| {
            st.log_path = log_path.clone();
            st.safe_mode_disabled = !cfg_on;

            // 1. Check if running inside SDViOS_JIT (ARM64 Native JIT build)
            if try_resolve_jit_dlsym(&mut st.jit) {
                std::env::set_var("GARDEN_HARMONY_ENABLED", if cfg_on { "1" } else { "0" });
                std::env::set_var("GARDEN_HARMONY_MODE", if cfg_on { "jit" } else { "off" });
                append_log_line(
                    st.log_path.as_deref(),
                    if cfg_on {
                        "[GardenHarmony v3.0.16] Detected SDViOS_JIT -> ARM64 Native 5-Tier JIT Harmony Engine ACTIVE (atomic B + Family bypass)."
                    } else {
                        "[GardenHarmony v3.0.16] Detected SDViOS_JIT -> Harmony Engine DISABLED (Safe Mode)."
                    },
                );
                return;
            }

            // 2. 0% JIT build: scan dyld images for orig SDViOS
            let Some((slide, interp_opt_covered)) = (unsafe { find_sdvios_image_slide() }) else {
                st.interp_ready = false;
                set_interp_ready_atomic(false);
                std::env::set_var("GARDEN_HARMONY_ENABLED", "0");
                std::env::set_var("GARDEN_HARMONY_MODE", "unsupported");
                append_log_line(
                    st.log_path.as_deref(),
                    "[GardenHarmony v3.0.16] Binary fingerprint did not match orig 0% JIT SDViOS (waiting for JIT registration or staying safe-disabled).",
                );
                return;
            };

            st.main_image_slide = Some(slide);

            let error_get_message = unsafe {
                let va = slide_va(SDV_ORIG_VA_ERROR_GET_MESSAGE, slide);
                if verify_code_words(va, 0xd101_43ff, 0xa902_57f6, 0xa903_4ff4, 0xa904_7bfd) {
                    Some(std::mem::transmute::<usize, MonoErrorGetMessageFn>(va))
                } else {
                    None
                }
            };

            let bindings = unsafe {
                MonoRuntimeBindings {
                    slide,
                    get_imethod: std::mem::transmute::<usize, MonoInterpGetImethodFn>(slide_va(
                        SDV_ORIG_VA_GET_IMETHOD,
                        slide,
                    )),
                    transform_method: std::mem::transmute::<usize, MonoInterpTransformMethodFn>(
                        slide_va(SDV_ORIG_VA_TRANSFORM_METHOD, slide),
                    ),
                    enter_gc_unsafe: std::mem::transmute::<usize, MonoEnterGcUnsafeFn>(slide_va(
                        SDV_ORIG_VA_ENTER_GC_UNSAFE,
                        slide,
                    )),
                    exit_gc_unsafe: std::mem::transmute::<usize, MonoExitGcUnsafeFn>(slide_va(
                        SDV_ORIG_VA_EXIT_GC_UNSAFE,
                        slide,
                    )),
                    error_cleanup: std::mem::transmute::<usize, MonoErrorCleanupFn>(slide_va(
                        SDV_ORIG_VA_ERROR_CLEANUP,
                        slide,
                    )),
                    error_get_message,
                    hr_disabled_flag: slide_va(SDV_ORIG_VA_HR_DISABLED_CACHE, slide)
                        as *mut AtomicI32,
                    tiering_enabled: slide_va(SDV_ORIG_VA_TIERING_ENABLED, slide) as *mut AtomicU8,
                    tiering_mutex: slide_va(SDV_ORIG_VA_TIERING_MUTEX, slide) as *mut c_void,
                }
            };
            st.mono = Some(bindings);

            if !cfg_on {
                st.interp_ready = false;
                set_interp_ready_atomic(false);
                std::env::set_var("GARDEN_HARMONY_ENABLED", "0");
                std::env::set_var("GARDEN_HARMONY_MODE", "off");
                append_log_line(
                    st.log_path.as_deref(),
                    "[GardenHarmony v3.0.16] 0% JIT Harmony Engine DISABLED by user (Safe Mode).",
                );
                return;
            }

            // CRITICAL v3.0.7 FIX: Clear INTERP_OPT_TIERING (bit 4 = 0x10) in writable __DATA
            // mono_interp_opt (0x1005fb248) BEFORE main()/mono_interp_init() runs.
            let mut interp_opt_after = 0u32;
            if interp_opt_covered {
                let opt_ptr = slide_va(SDV_ORIG_VA_INTERP_OPT, slide) as *const AtomicU32;
                let cur_opt = unsafe { (*opt_ptr).load(Ordering::Acquire) };
                let next_opt = compute_disabled_tiering_opt(cur_opt);
                if next_opt != cur_opt {
                    unsafe { (*opt_ptr).store(next_opt, Ordering::Release) };
                }
                interp_opt_after = next_opt;
            }

            // Arm selective no_inline in writable __DATA,__data BEFORE main()/mono_jit_init().
            unsafe {
                let hr_table = slide_va(SDV_ORIG_VA_HR_FN_TABLE, slide) as *mut usize;
                ptr::write_unaligned(hr_table.add(3), sdv_hr_update_enabled as usize);
                ptr::write_unaligned(hr_table.add(4), sdv_hr_no_inline as usize);
                if !bindings.hr_disabled_flag.is_null() {
                    (*bindings.hr_disabled_flag).store(0, Ordering::Release);
                }
            }

            st.interp_ready = true;
            set_interp_ready_atomic(true);
            std::env::set_var("GARDEN_HARMONY_ENABLED", "1");
            std::env::set_var("GARDEN_HARMONY_MODE", "interp");

            let tiering_label =
                if interp_opt_after != 0 && (interp_opt_after & SDV_INTERP_OPT_TIERING_BIT) == 0 {
                    "OFF"
                } else {
                    "ON"
                };
            append_log_line(
                st.log_path.as_deref(),
                &format!(
                    "[GardenHarmony v3.0.16] 0% JIT Mono Interpreter Detour Engine ACTIVE (slide=0x{:x}, interp_opt=0x{:x} tiering={}, Coop GC Unsafe + Family method/field parity, 0% RX writes).",
                    slide as usize, interp_opt_after, tiering_label
                ),
            );
        });
    }

    // ---- Member Visibility Widening (CAS-atomic, never promotes to Public) ----

    unsafe fn widen_u16_flags_cas(ptr: *const AtomicU16) {
        let atomic = unsafe { &*ptr };
        let mut cur = atomic.load(Ordering::Relaxed);
        while let Some(next) = widen_access_bits(cur) {
            match atomic.compare_exchange_weak(cur, next, Ordering::Release, Ordering::Relaxed) {
                Ok(_) => return,
                Err(actual) => cur = actual,
            }
        }
    }

    pub unsafe fn widen_mono_method_chain(mono_method: *mut c_void) {
        let mut cur = mono_method;
        for _ in 0..8 {
            if cur.is_null() {
                break;
            }
            let flags_ptr = (cur as *const u8).add(SDV_MONO_METHOD_FLAGS_OFF) as *const AtomicU16;
            unsafe { widen_u16_flags_cas(flags_ptr) };

            let bitfld = unsafe { *((cur as *const u8).add(SDV_MONO_METHOD_BITFLD_OFF)) };
            if (bitfld & SDV_MONO_METHOD_IS_INFLATED_BIT) == 0 {
                break;
            }
            let decl = unsafe { im_read_ptr(cur, SDV_MONO_INFLATED_DECL_OFF) };
            if decl.is_null() || decl == cur {
                break;
            }
            cur = decl;
        }
    }

    pub unsafe fn widen_mono_field(mono_field: *mut c_void) {
        if mono_field.is_null() {
            return;
        }
        let ftype = unsafe { im_read_ptr(mono_field, SDV_MONO_FIELD_TYPE_OFF) };
        if ftype.is_null() {
            return;
        }
        let attrs_ptr = (ftype as *const u8).add(SDV_MONO_TYPE_ATTRS_OFF) as *const AtomicU16;
        unsafe { widen_u16_flags_cas(attrs_ptr) };
    }

    // ---- MINT_TIER_ENTER_METHOD Redirection & Transform Helpers ----

    pub unsafe fn redirect_imethod_to_repl(
        im: *mut c_void,
        repl_im: *mut c_void,
        repl_stack: u32,
        repl_alloca: u32,
    ) {
        if im.is_null() || repl_im.is_null() || im == repl_im {
            return;
        }
        let flags_atomic = unsafe { &*((im as *const u8).add(SDV_IM_OFF_FLAGS) as *const AtomicU8) };
        flags_atomic.fetch_or(SDV_IM_FLAG_OPTIMIZED, Ordering::Release);
        fence(Ordering::SeqCst);

        if repl_stack > unsafe { im_read_u32(im, SDV_IM_OFF_STACK_SIZE) } {
            unsafe { im_write_u32(im, SDV_IM_OFF_STACK_SIZE, repl_stack) };
        }
        if repl_alloca > unsafe { im_read_u32(im, SDV_IM_OFF_ALLOCA_SIZE) } {
            unsafe { im_write_u32(im, SDV_IM_OFF_ALLOCA_SIZE, repl_alloca) };
        }
        unsafe {
            im_write_ptr(im, SDV_IM_OFF_OPTIMIZED, repl_im);
            im_write_i32(im, SDV_IM_OFF_ENTRY_COUNT, SDV_ENTRY_COUNT_PIN);
        }
        fence(Ordering::Release);
        unsafe {
            im_write_ptr(
                im,
                SDV_IM_OFF_CODE,
                SDV_INTERP_TIER_REDIRECT_CODE.as_ptr() as *const c_void,
            );
        }
        fence(Ordering::Release);
        unsafe {
            im_write_i32(im, SDV_IM_OFF_TRANSFORMED, 1);
        }
    }

    /// MUST only be called while the current thread is inside `GcUnsafeGuard` (`STATE_RUNNING`)!
    pub unsafe fn ensure_imethod_transformed(
        bindings: &MonoRuntimeBindings,
        im: *mut c_void,
        role: &str,
    ) -> Result<(), String> {
        if im.is_null() {
            return Err(format!("{role} imethod is NULL"));
        }
        if unsafe { im_read_i32(im, SDV_IM_OFF_TRANSFORMED) } != 0
            && !unsafe { im_read_ptr(im, SDV_IM_OFF_CODE) }.is_null()
        {
            return Ok(());
        }

        let mut err_buf = [0u8; 256];
        unsafe {
            (bindings.transform_method)(im, ptr::null_mut(), err_buf.as_mut_ptr() as *mut c_void);
        }
        let err_code = u16::from_ne_bytes([err_buf[0], err_buf[1]]);
        if err_code != 0 {
            let detail = bindings
                .error_get_message
                .and_then(|f| {
                    let p = unsafe { f(err_buf.as_mut_ptr() as *mut c_void) };
                    if p.is_null() {
                        None
                    } else {
                        unsafe { CStr::from_ptr(p).to_str().ok() }
                            .filter(|s| !s.is_empty())
                            .map(str::to_owned)
                    }
                })
                .unwrap_or_else(|| "unknown".to_string());
            unsafe {
                (bindings.error_cleanup)(err_buf.as_mut_ptr() as *mut c_void);
            }
            return Err(format!("{role} transform MonoError({err_code}): {detail}"));
        }

        if unsafe { im_read_i32(im, SDV_IM_OFF_TRANSFORMED) } == 0
            || unsafe { im_read_ptr(im, SDV_IM_OFF_CODE) }.is_null()
        {
            return Err(format!("{role} transform returned empty code"));
        }
        Ok(())
    }

    pub unsafe fn detour_interp_ios(orig_method: *mut c_void, repl_method: *mut c_void) -> c_int {
        let bindings = match with_state(|st| {
            if st.safe_mode_disabled {
                st.set_error("Harmony engine disabled by Safe Mode");
                return Err(-2);
            }
            if !st.interp_ready {
                st.set_error("Interpreter detour engine not initialized");
                return Err(-2);
            }
            st.mono.ok_or(-2)
        }) {
            Ok(b) => b,
            Err(code) => return code,
        };

        if !bindings.hr_disabled_flag.is_null() {
            let flag = unsafe { &*bindings.hr_disabled_flag };
            if flag.load(Ordering::Relaxed) != 0 {
                flag.store(0, Ordering::Release);
            }
        }

        // Set MonoMethod->skip_visibility (+0x21 bit 5 = 0x20) on repl_method BEFORE transform!
        unsafe {
            let bitfld =
                &*((repl_method as *const u8).add(SDV_MONO_METHOD_BITFLD_OFF) as *const AtomicU8);
            bitfld.fetch_or(SDV_MONO_METHOD_SKIP_VISIBILITY_BIT, Ordering::Release);
        }

        // Serialize detours while in STATE_BLOCKING (GC Safe)
        let _serial = lock_detour_serial();
        let already_active = with_state(|st| {
            st.set_error("");
            st.detours
                .values()
                .any(|s| s.orig_method == orig_method as usize && s.active)
        });

        // Enter STATE_RUNNING (GC Unsafe) for mono_interp_get_imethod & mono_interp_transform_method
        let mut stackdata = [ptr::null_mut::<c_void>(); 2];
        let gc_guard = unsafe { GcUnsafeGuard::enter(&bindings, &mut stackdata) };
        let orig_im = unsafe { (bindings.get_imethod)(orig_method) };
        let repl_im = unsafe { (bindings.get_imethod)(repl_method) };

        let mut pre_err: c_int = 0;
        let mut err_msg: Option<String> = None;

        if orig_im.is_null() || repl_im.is_null() || orig_im == repl_im {
            pre_err = -1;
        } else if unsafe { im_read_ptr(orig_im, SDV_IM_OFF_METHOD) } != orig_method
            || unsafe { im_read_ptr(repl_im, SDV_IM_OFF_METHOD) } != repl_method
        {
            err_msg = Some("InterpMethod ABI self-check failed".to_string());
            pre_err = -5;
        } else if unsafe { im_read_i32(orig_im, SDV_IM_OFF_CODE_TYPE) } == SDV_IM_CODE_COMPILED {
            pre_err = -3;
        } else {
            let orig_params = unsafe { im_read_u32(orig_im, SDV_IM_OFF_PARAM_COUNT) };
            let orig_this = unsafe { im_read_u32(orig_im, SDV_IM_OFF_HASTHIS) };
            let repl_params = unsafe { im_read_u32(repl_im, SDV_IM_OFF_PARAM_COUNT) };
            let repl_this = unsafe { im_read_u32(repl_im, SDV_IM_OFF_HASTHIS) };
            if !signature_compatible(orig_params, orig_this, repl_params, repl_this) {
                pre_err = -5;
            } else if let Err(msg) = unsafe { ensure_imethod_transformed(&bindings, repl_im, "repl") }
            {
                err_msg = Some(msg);
                pre_err = -4;
            } else if !already_active {
                if let Err(msg) = unsafe { ensure_imethod_transformed(&bindings, orig_im, "orig") }
                {
                    err_msg = Some(msg);
                    pre_err = -4;
                }
            }
        }

        // Exit STATE_RUNNING before acquiring tiering_mutex / HarmonyState lock
        drop(gc_guard);

        if pre_err != 0 {
            if let Some(msg) = err_msg {
                with_state(|st| {
                    st.set_error(&msg);
                    append_log_line(
                        st.log_path.as_deref(),
                        &format!("[GardenHarmony v3.0.16] ERROR: {msg}"),
                    );
                });
            }
            return pre_err;
        }

        let _tier_guard = unsafe { TieringMutexGuard::acquire(&bindings) };
        with_state(|st| {
            let orig_im_key = orig_im as usize;
            if !st.detours.contains_key(&orig_im_key) && st.detours.len() >= SDV_MAX_INTERP_DETOURS
            {
                st.set_error("Maximum interpreter detour slots reached");
                return -6;
            }

            let slot = st
                .detours
                .entry(orig_im_key)
                .or_insert_with(|| InterpDetourSlot::new(orig_method as usize, orig_im_key));

            // If repl_im was previously superseded on this slot, restore its original code pointer first.
            if let Some(pos) = slot
                .superseded_repls
                .iter()
                .position(|&(im, _)| im == repl_im as usize)
            {
                let (_, saved_code) = slot.superseded_repls.remove(pos);
                if saved_code != 0 {
                    unsafe { im_write_ptr(repl_im, SDV_IM_OFF_CODE, saved_code as *const c_void) };
                    fence(Ordering::SeqCst);
                }
            }

            // Mark repl_im optimized and clear any tiering link so it never recursively tiers up.
            unsafe {
                let repl_flags =
                    &*((repl_im as *const u8).add(SDV_IM_OFF_FLAGS) as *const AtomicU8);
                repl_flags.fetch_or(SDV_IM_FLAG_OPTIMIZED, Ordering::Release);
                im_write_ptr(repl_im, SDV_IM_OFF_OPTIMIZED, ptr::null());
                im_write_i32(repl_im, SDV_IM_OFF_ENTRY_COUNT, 0);
            }

            let repl_stack = unsafe { im_read_u32(repl_im, SDV_IM_OFF_STACK_SIZE) };
            let repl_alloca = unsafe { im_read_u32(repl_im, SDV_IM_OFF_ALLOCA_SIZE) };

            if !slot.active {
                slot.saved_code = unsafe { im_read_ptr(orig_im, SDV_IM_OFF_CODE) } as usize;
                slot.saved_stack_size = unsafe { im_read_u32(orig_im, SDV_IM_OFF_STACK_SIZE) };
                slot.saved_alloca_size = unsafe { im_read_u32(orig_im, SDV_IM_OFF_ALLOCA_SIZE) };
                slot.saved_transformed = unsafe { im_read_i32(orig_im, SDV_IM_OFF_TRANSFORMED) };
                slot.saved_code_type = unsafe { im_read_i32(orig_im, SDV_IM_OFF_CODE_TYPE) };
                slot.saved_optimized_flag = unsafe {
                    (*((orig_im as *const u8).add(SDV_IM_OFF_FLAGS) as *const AtomicU8))
                        .load(Ordering::Acquire)
                        & SDV_IM_FLAG_OPTIMIZED
                };
                slot.superseded_repls.clear();

                let existing_opt = unsafe { im_read_ptr(orig_im, SDV_IM_OFF_OPTIMIZED) };
                if !existing_opt.is_null() && existing_opt != orig_im && existing_opt != repl_im {
                    slot.pre_opt_im = existing_opt as usize;
                    slot.pre_opt_saved_code =
                        unsafe { im_read_ptr(existing_opt, SDV_IM_OFF_CODE) } as usize;
                } else {
                    slot.pre_opt_im = 0;
                    slot.pre_opt_saved_code = 0;
                }
            } else if slot.cur_repl_im != 0 && slot.cur_repl_im != repl_im as usize {
                let cur_repl_ptr = slot.cur_repl_im as *mut c_void;
                let prev_code = unsafe { im_read_ptr(cur_repl_ptr, SDV_IM_OFF_CODE) } as usize;
                let redirect_addr = SDV_INTERP_TIER_REDIRECT_CODE.as_ptr() as usize;
                let already_tracked = slot
                    .superseded_repls
                    .iter()
                    .any(|&(im, _)| im == slot.cur_repl_im);
                if !already_tracked
                    && slot.superseded_repls.len() < SDV_MAX_SUPERSEDED_REPLS
                    && prev_code != 0
                    && prev_code != redirect_addr
                {
                    slot.superseded_repls.push((slot.cur_repl_im, prev_code));
                }
                for &(sup_im, _) in &slot.superseded_repls {
                    if sup_im != 0 && sup_im != repl_im as usize {
                        unsafe {
                            redirect_imethod_to_repl(
                                sup_im as *mut c_void,
                                repl_im,
                                repl_stack,
                                repl_alloca,
                            );
                        }
                    }
                }
                unsafe {
                    redirect_imethod_to_repl(cur_repl_ptr, repl_im, repl_stack, repl_alloca);
                }
            }

            if slot.pre_opt_im != 0 && slot.pre_opt_im != repl_im as usize {
                unsafe {
                    redirect_imethod_to_repl(
                        slot.pre_opt_im as *mut c_void,
                        repl_im,
                        repl_stack,
                        repl_alloca,
                    );
                }
            }

            let orig_asm = unsafe { get_method_assembly_name(orig_method) };
            if orig_asm != Some("System.Private.CoreLib") {
                unsafe { im_write_i32(orig_im, SDV_IM_OFF_CODE_TYPE, SDV_IM_CODE_INTERP) };
            }
            unsafe {
                redirect_imethod_to_repl(orig_im, repl_im, repl_stack, repl_alloca);
            }

            slot.cur_repl_im = repl_im as usize;
            slot.active = true;
            0
        })
    }

    pub unsafe fn undetour_interp_ios(orig_method: *mut c_void) -> c_int {
        let bindings = match with_state(|st| {
            if !st.interp_ready {
                return Err(-2);
            }
            st.mono.ok_or(-2)
        }) {
            Ok(b) => b,
            Err(code) => return code,
        };

        let _serial = lock_detour_serial();
        let _tier_guard = unsafe { TieringMutexGuard::acquire(&bindings) };

        with_state(|st| {
            let mut restored = false;
            for slot in st.detours.values_mut() {
                if slot.active
                    && slot.orig_method == orig_method as usize
                    && slot.orig_im != 0
                    && slot.saved_code != 0
                {
                    let orig_im = slot.orig_im as *mut c_void;
                    for &(sup_im, sup_code) in &slot.superseded_repls {
                        if sup_im != 0 && sup_code != 0 {
                            let p = sup_im as *mut c_void;
                            unsafe {
                                im_write_ptr(p, SDV_IM_OFF_CODE, sup_code as *const c_void);
                                fence(Ordering::SeqCst);
                                im_write_ptr(p, SDV_IM_OFF_OPTIMIZED, ptr::null());
                                im_write_i32(p, SDV_IM_OFF_ENTRY_COUNT, 0);
                            }
                        }
                    }
                    slot.superseded_repls.clear();

                    if slot.pre_opt_im != 0 && slot.pre_opt_saved_code != 0 {
                        let pre = slot.pre_opt_im as *mut c_void;
                        unsafe {
                            im_write_ptr(
                                pre,
                                SDV_IM_OFF_CODE,
                                slot.pre_opt_saved_code as *const c_void,
                            );
                            fence(Ordering::SeqCst);
                            im_write_ptr(pre, SDV_IM_OFF_OPTIMIZED, ptr::null());
                            im_write_i32(pre, SDV_IM_OFF_ENTRY_COUNT, 0);
                        }
                    }

                    unsafe {
                        im_write_ptr(orig_im, SDV_IM_OFF_CODE, slot.saved_code as *const c_void);
                        fence(Ordering::SeqCst);
                        im_write_ptr(orig_im, SDV_IM_OFF_OPTIMIZED, slot.pre_opt_im as *const c_void);
                        im_write_i32(orig_im, SDV_IM_OFF_ENTRY_COUNT, 0);
                        fence(Ordering::SeqCst);

                        if slot.pre_opt_im == 0
                            && (slot.saved_optimized_flag & SDV_IM_FLAG_OPTIMIZED) == 0
                        {
                            let flags_atomic = &*((orig_im as *const u8).add(SDV_IM_OFF_FLAGS)
                                as *const AtomicU8);
                            flags_atomic.fetch_and(!SDV_IM_FLAG_OPTIMIZED, Ordering::Release);
                        }
                    }

                    slot.cur_repl_im = 0;
                    slot.pre_opt_im = 0;
                    slot.pre_opt_saved_code = 0;
                    slot.active = false;
                    restored = true;
                    break;
                }
            }
            if restored {
                st.set_error("");
                0
            } else {
                st.set_error("Detour not found for orig_method");
                -1
            }
        })
    }

    pub fn tick_maintenance_ios(st: &mut HarmonyState) {
        if !st.interp_ready {
            return;
        }
        for slot in st.detours.values() {
            if !slot.active {
                continue;
            }
            unsafe {
                if slot.orig_im != 0 {
                    im_write_i32(
                        slot.orig_im as *mut c_void,
                        SDV_IM_OFF_ENTRY_COUNT,
                        SDV_ENTRY_COUNT_PIN,
                    );
                }
                if slot.pre_opt_im != 0 {
                    im_write_i32(
                        slot.pre_opt_im as *mut c_void,
                        SDV_IM_OFF_ENTRY_COUNT,
                        SDV_ENTRY_COUNT_PIN,
                    );
                }
                for &(sup_im, _) in &slot.superseded_repls {
                    if sup_im != 0 {
                        im_write_i32(
                            sup_im as *mut c_void,
                            SDV_IM_OFF_ENTRY_COUNT,
                            SDV_ENTRY_COUNT_PIN,
                        );
                    }
                }
            }
        }
    }
}

/// Boot-time initialization entrypoint for iOS (called before `main()` / `mono_jit_init()`).
/// On non-iOS platforms, loads `.garden/harmony_engine.cfg` if present and updates safe mode.
pub fn init_harmony_engine_on_boot(docs_path: Option<&std::path::Path>) {
    #[cfg(target_os = "ios")]
    {
        ios_runtime::init_on_boot(docs_path);
    }
    #[cfg(not(target_os = "ios"))]
    {
        let cfg_on = docs_path
            .and_then(|d| std::fs::read_to_string(d.join(".garden").join("harmony_engine.cfg")).ok())
            .map(|raw| parse_harmony_config_enabled(&raw))
            .unwrap_or(true);
        with_state(|st| {
            st.safe_mode_disabled = !cfg_on;
            st.interp_ready = cfg_on;
        });
    }
}

// ============================================================================
// Exported C ABI (100% compatible with ios/include/garden_core.h & SDViOS_JIT)
// ============================================================================

#[no_mangle]
pub unsafe extern "C" fn sdv_harmony_init_on_boot(docs_path: *const c_char) {
    let path_buf = if docs_path.is_null() {
        None
    } else {
        std::ffi::CStr::from_ptr(docs_path)
            .to_str()
            .ok()
            .filter(|s| !s.is_empty())
            .map(std::path::PathBuf::from)
    };
    init_harmony_engine_on_boot(path_buf.as_deref());
}

#[no_mangle]
pub unsafe extern "C" fn sdv_harmony_register_jit_backend(
    detour_fn: Option<SdvJitDetourFn>,
    undetour_fn: Option<SdvJitUndetourFn>,
    enabled_fn: Option<SdvJitIntFn>,
    count_fn: Option<SdvJitIntFn>,
) {
    with_state(|st| {
        st.jit.detour = detour_fn;
        st.jit.undetour = undetour_fn;
        st.jit.enabled = enabled_fn;
        st.jit.count = count_fn;
    });
}

#[no_mangle]
pub unsafe extern "C" fn sdv_harmony_register_jit_last_error(last_err_fn: Option<SdvJitStrFn>) {
    with_state(|st| {
        st.jit.last_err = last_err_fn;
    });
}

#[no_mangle]
pub extern "C" fn sdv_harmony_is_enabled() -> c_int {
    with_state(|st| {
        if st.safe_mode_disabled {
            return 0;
        }
        #[cfg(target_os = "ios")]
        ios_runtime::try_resolve_jit_dlsym(&mut st.jit);
        if st.jit_is_registered() {
            return if st.jit_is_active() { 1 } else { 0 };
        }
        if st.interp_ready { 1 } else { 0 }
    })
}

#[no_mangle]
pub extern "C" fn sdv_harmony_get_mode() -> c_int {
    with_state(|st| {
        if st.safe_mode_disabled {
            return HarmonyMode::Disabled as c_int;
        }
        #[cfg(target_os = "ios")]
        ios_runtime::try_resolve_jit_dlsym(&mut st.jit);
        if st.jit_is_registered() {
            return if st.jit_is_active() {
                HarmonyMode::Arm64Jit as c_int
            } else {
                HarmonyMode::Disabled as c_int
            };
        }
        if st.interp_ready {
            HarmonyMode::InterpreterDetour as c_int
        } else {
            HarmonyMode::Disabled as c_int
        }
    })
}

#[no_mangle]
pub extern "C" fn sdv_harmony_get_detour_count() -> c_int {
    with_state(|st| {
        #[cfg(target_os = "ios")]
        ios_runtime::try_resolve_jit_dlsym(&mut st.jit);
        if st.jit_is_active() {
            if let Some(count_fn) = st.jit.count {
                return unsafe { count_fn() };
            }
        }
        st.active_detour_count() as c_int
    })
}

#[no_mangle]
pub extern "C" fn sdv_harmony_last_error() -> *const c_char {
    with_state(|st| {
        #[cfg(target_os = "ios")]
        ios_runtime::try_resolve_jit_dlsym(&mut st.jit);
        if st.jit_is_active() {
            if let Some(err_fn) = st.jit.last_err {
                let p = unsafe { err_fn() };
                if !p.is_null() {
                    return p;
                }
            }
        }
        st.last_error_ptr()
    })
}

#[no_mangle]
pub extern "C" fn sdv_harmony_allow_method(mono_method: *mut c_void) {
    if mono_method.is_null() {
        return;
    }
    let skip_for_jit = with_state(|st| {
        #[cfg(target_os = "ios")]
        ios_runtime::try_resolve_jit_dlsym(&mut st.jit);
        if st.jit_is_registered() {
            return true;
        }
        let addr = mono_method as usize;
        if !st.allowed_methods.contains(&addr) {
            st.allowed_methods.push(addr);
        }
        false
    });
    if skip_for_jit {
        return;
    }
    #[cfg(target_os = "ios")]
    unsafe {
        ios_runtime::widen_mono_method_chain(mono_method);
    }
}

#[no_mangle]
pub extern "C" fn sdv_harmony_allow_field(mono_field: *mut c_void) {
    if mono_field.is_null() {
        return;
    }
    let skip_for_jit = with_state(|st| {
        #[cfg(target_os = "ios")]
        ios_runtime::try_resolve_jit_dlsym(&mut st.jit);
        if st.jit_is_registered() {
            return true;
        }
        let addr = mono_field as usize;
        if !st.allowed_fields.contains(&addr) {
            st.allowed_fields.push(addr);
        }
        false
    });
    if skip_for_jit {
        return;
    }
    #[cfg(target_os = "ios")]
    unsafe {
        ios_runtime::widen_mono_field(mono_field);
    }
}

#[no_mangle]
pub extern "C" fn sdv_harmony_tick_maintenance() {
    with_state(|st| {
        #[cfg(target_os = "ios")]
        {
            if ios_runtime::try_resolve_jit_dlsym(&mut st.jit) {
                return;
            }
        }
        if st.jit_is_registered() {
            return;
        }
        if st.main_image_slide.is_none() {
            st.main_image_slide = resolve_main_image_slide();
        }
        #[cfg(target_os = "ios")]
        ios_runtime::tick_maintenance_ios(st);
    });
}

#[no_mangle]
pub unsafe extern "C" fn sdv_harmony_detour(
    orig_method: *mut c_void,
    repl_method: *mut c_void,
) -> c_int {
    if orig_method.is_null() || repl_method.is_null() || orig_method == repl_method {
        with_state(|st| st.set_error("orig_method or repl_method is NULL or identical"));
        return -1;
    }

    // Check Safe Mode & ARM64 JIT backend delegation first
    let jit_fn = with_state(|st| {
        if st.safe_mode_disabled {
            st.set_error("Harmony engine disabled by Safe Mode");
            return Err(-2);
        }
        #[cfg(target_os = "ios")]
        ios_runtime::try_resolve_jit_dlsym(&mut st.jit);
        if st.jit_is_active() {
            if let Some(detour_fn) = st.jit.detour {
                return Ok(Some(detour_fn));
            }
        }
        Ok(None)
    });

    match jit_fn {
        Err(code) => return code,
        Ok(Some(detour_fn)) => return unsafe { detour_fn(orig_method, repl_method) },
        Ok(None) => {}
    }

    // Mode 1: 0% JIT Mono Interpreter Detour
    #[cfg(target_os = "ios")]
    {
        unsafe { ios_runtime::detour_interp_ios(orig_method, repl_method) }
    }

    #[cfg(not(target_os = "ios"))]
    {
        with_state(|st| {
            if !st.interp_ready {
                st.set_error("Interpreter detour engine not initialized");
                return -2;
            }
            let orig = orig_method as usize;
            let repl = repl_method as usize;
            if !st.detours.contains_key(&orig) && st.detours.len() >= SDV_MAX_INTERP_DETOURS {
                st.set_error("Maximum interpreter detour slots reached");
                return -6;
            }
            let slot = st
                .detours
                .entry(orig)
                .or_insert_with(|| InterpDetourSlot::new(orig, orig));

            // Multi-mod stacking: track superseded replacement method pointers
            if slot.active && slot.cur_repl_im != 0 && slot.cur_repl_im != repl {
                let already_tracked = slot
                    .superseded_repls
                    .iter()
                    .any(|&(im, _)| im == slot.cur_repl_im);
                if !already_tracked && slot.superseded_repls.len() < SDV_MAX_SUPERSEDED_REPLS {
                    slot.superseded_repls.push((slot.cur_repl_im, 0));
                }
            }
            slot.cur_repl_im = repl;
            slot.active = true;
            st.set_error("");
            0
        })
    }
}

#[no_mangle]
pub unsafe extern "C" fn sdv_harmony_undetour(orig_method: *mut c_void) -> c_int {
    if orig_method.is_null() {
        with_state(|st| st.set_error("orig_method is NULL"));
        return -1;
    }

    let jit_fn = with_state(|st| {
        #[cfg(target_os = "ios")]
        ios_runtime::try_resolve_jit_dlsym(&mut st.jit);
        if st.jit_is_active() {
            return st.jit.undetour;
        }
        None
    });
    if let Some(undetour_fn) = jit_fn {
        return unsafe { undetour_fn(orig_method) };
    }

    #[cfg(target_os = "ios")]
    {
        unsafe { ios_runtime::undetour_interp_ios(orig_method) }
    }

    #[cfg(not(target_os = "ios"))]
    {
        with_state(|st| {
            let orig = orig_method as usize;
            if let Some(slot) = st.detours.get_mut(&orig) {
                if slot.active {
                    slot.active = false;
                    slot.cur_repl_im = 0;
                    slot.superseded_repls.clear();
                    st.set_error("");
                    return 0;
                }
            }
            st.set_error("Detour not found for orig_method");
            -3
        })
    }
}

// ============================================================================
// Unit Tests (run cleanly on Linux via `cargo test -p garden-core harmony`)
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CStr;
    use std::sync::atomic::{AtomicI32, Ordering};

    static MOCK_JIT_ENABLED: AtomicI32 = AtomicI32::new(1);
    static MOCK_JIT_DETOUR_CALLS: AtomicI32 = AtomicI32::new(0);
    static MOCK_JIT_UNDETOUR_CALLS: AtomicI32 = AtomicI32::new(0);
    static MOCK_JIT_ERR: &[u8] = b"mock jit backend error\0";

    unsafe extern "C" fn mock_jit_detour(_orig: *mut c_void, _repl: *mut c_void) -> c_int {
        MOCK_JIT_DETOUR_CALLS.fetch_add(1, Ordering::SeqCst);
        0
    }

    unsafe extern "C" fn mock_jit_undetour(_orig: *mut c_void) -> c_int {
        MOCK_JIT_UNDETOUR_CALLS.fetch_add(1, Ordering::SeqCst);
        0
    }

    unsafe extern "C" fn mock_jit_enabled() -> c_int {
        MOCK_JIT_ENABLED.load(Ordering::SeqCst)
    }

    unsafe extern "C" fn mock_jit_count() -> c_int {
        MOCK_JIT_DETOUR_CALLS.load(Ordering::SeqCst)
            - MOCK_JIT_UNDETOUR_CALLS.load(Ordering::SeqCst)
    }

    unsafe extern "C" fn mock_jit_last_error() -> *const c_char {
        MOCK_JIT_ERR.as_ptr() as *const c_char
    }

    #[test]
    fn test_slide_va_math() {
        assert_eq!(slide_va(SDV_ORIG_VA_INTERP_OPT, 0), 0x1005fb248);
        assert_eq!(slide_va(SDV_ORIG_VA_INTERP_OPT, 0x0040_0000), 0x1009fb248);
        assert_eq!(slide_va(0x1000_0000, -0x1000), 0x0fff_f000);
        // Wrapping arithmetic must not panic on extreme slides
        assert_eq!(slide_va(SDV_ORIG_VA_GET_IMETHOD, 0x1000), 0x1002dcdac);
    }

    #[test]
    fn test_interp_opt_tiering_disable_math() {
        // Exact .NET 8.0.33 initial value (0x3f) clears bit 4 -> 0x2f
        assert_eq!(compute_disabled_tiering_opt(0x3f), 0x2f);
        assert_eq!(
            compute_disabled_tiering_opt(0x3f) & SDV_INTERP_OPT_TIERING_BIT,
            0
        );
        // Non-matching value is left untouched for safety
        assert_eq!(compute_disabled_tiering_opt(0x2f), 0x2f);
        assert_eq!(compute_disabled_tiering_opt(0x00), 0x00);
        assert_eq!(compute_disabled_tiering_opt(0x7f), 0x7f);
    }

    #[test]
    fn test_widen_access_bits_never_promotes_to_public() {
        // Family (4) -> FamORAssem (5), preserving upper attribute bits
        assert_eq!(widen_access_bits(0x0084), Some(0x0085));
        // FamANDAssem (2) -> Assembly (3)
        assert_eq!(widen_access_bits(0x0012), Some(0x0013));
        // Private (1), Assembly (3), FamORAssem (5), Public (6) must not be modified
        assert_eq!(widen_access_bits(0x0001), None);
        assert_eq!(widen_access_bits(0x0003), None);
        assert_eq!(widen_access_bits(0x0005), None);
        assert_eq!(widen_access_bits(0x0006), None);
    }

    #[test]
    fn test_signature_compatibility_rules() {
        // Instance orig -> static repl needs repl_params == orig_params + 1
        assert!(signature_compatible(2, 1, 3, 0));
        assert!(!signature_compatible(2, 1, 2, 0));
        // Same has_this -> exact param count match
        assert!(signature_compatible(2, 1, 2, 1));
        assert!(signature_compatible(0, 0, 0, 0));
        assert!(!signature_compatible(2, 0, 3, 0));
        // Static orig -> instance repl is never valid
        assert!(!signature_compatible(2, 0, 1, 1));
    }

    #[test]
    fn test_hot_reload_no_inline_policy() {
        assert!(!should_forbid_inlining(""));
        assert!(!should_forbid_inlining("System.Private.CoreLib"));
        assert!(!should_forbid_inlining("Microsoft.Xna.Framework"));
        assert!(!should_forbid_inlining("mscorlib"));
        assert!(!should_forbid_inlining("netstandard"));
        assert!(!should_forbid_inlining("0Harmony"));
        assert!(!should_forbid_inlining("MonoMod.Common"));
        assert!(!should_forbid_inlining("Mono.Cecil"));
        assert!(!should_forbid_inlining("Newtonsoft.Json"));

        assert!(should_forbid_inlining("Stardew Valley"));
        assert!(should_forbid_inlining("StardewModdingAPI"));
        assert!(should_forbid_inlining("MonoGame.Framework"));
        assert!(should_forbid_inlining("SpaceCore"));
    }

    #[test]
    fn test_parse_harmony_config_flag() {
        assert!(parse_harmony_config_enabled(""));
        assert!(parse_harmony_config_enabled("1\n"));
        assert!(parse_harmony_config_enabled("true"));
        assert!(parse_harmony_config_enabled("on"));
        assert!(!parse_harmony_config_enabled("0"));
        assert!(!parse_harmony_config_enabled(" 0 \n"));
        assert!(!parse_harmony_config_enabled("FALSE"));
        assert!(!parse_harmony_config_enabled("off\n"));
    }

    #[test]
    fn test_macho_covers_range_in_memory() {
        #[repr(C)]
        struct FakeMachO {
            header: MachHeader64,
            seg_text: SegmentCommand64,
            seg_data: SegmentCommand64,
        }

        let fake = FakeMachO {
            header: MachHeader64 {
                magic: SDV_MH_MAGIC_64,
                cputype: 0x0100_000c,
                cpusubtype: 0,
                filetype: 2,
                ncmds: 2,
                sizeofcmds: (2 * std::mem::size_of::<SegmentCommand64>()) as u32,
                flags: 0,
                reserved: 0,
            },
            seg_text: SegmentCommand64 {
                cmd: SDV_LC_SEGMENT_64,
                cmdsize: std::mem::size_of::<SegmentCommand64>() as u32,
                segname: *b"__TEXT\0\0\0\0\0\0\0\0\0\0",
                vmaddr: 0x10000_0000,
                vmsize: 0x0050_0000,
                fileoff: 0,
                filesize: 0x0050_0000,
                maxprot: 5,
                initprot: 5,
                nsects: 0,
                flags: 0,
            },
            seg_data: SegmentCommand64 {
                cmd: SDV_LC_SEGMENT_64,
                cmdsize: std::mem::size_of::<SegmentCommand64>() as u32,
                segname: *b"__DATA\0\0\0\0\0\0\0\0\0\0",
                vmaddr: 0x10050_0000,
                vmsize: 0x0020_0000,
                fileoff: 0x0050_0000,
                filesize: 0x0020_0000,
                maxprot: 3,
                initprot: 3,
                nsects: 0,
                flags: 0,
            },
        };

        unsafe {
            assert!(macho_covers_range(&fake.header, SDV_ORIG_VA_GET_IMETHOD, 16));
            assert!(macho_covers_range(&fake.header, SDV_ORIG_VA_INTERP_OPT, 4));
            assert!(!macho_covers_range(&fake.header, 0x20000_0000, 16));
            assert!(!macho_covers_range(std::ptr::null(), SDV_ORIG_VA_INTERP_OPT, 4));
        }
    }

    #[test]
    fn test_safe_mode_toggle() {
        assert_eq!(sdv_harmony_is_enabled(), 1);
        assert_eq!(sdv_harmony_get_mode(), HarmonyMode::InterpreterDetour as c_int);

        set_safe_mode_disabled(true);
        assert_eq!(sdv_harmony_is_enabled(), 0);
        assert_eq!(sdv_harmony_get_mode(), HarmonyMode::Disabled as c_int);

        let mut a = 1u64;
        let mut b = 2u64;
        unsafe {
            let rc = sdv_harmony_detour(
                (&mut a as *mut u64).cast(),
                (&mut b as *mut u64).cast(),
            );
            assert_eq!(rc, -2);
            let err = CStr::from_ptr(sdv_harmony_last_error()).to_str().unwrap();
            assert!(err.contains("Safe Mode"));
        }

        set_safe_mode_disabled(false);
        assert_eq!(sdv_harmony_is_enabled(), 1);
        assert_eq!(sdv_harmony_get_mode(), HarmonyMode::InterpreterDetour as c_int);
    }

    #[test]
    fn test_allow_method_and_field_deduplication() {
        let mut m1 = 1u64;
        let mut m2 = 2u64;
        let mut f1 = 3u64;
        let m1_ptr = (&mut m1 as *mut u64).cast();
        let m2_ptr = (&mut m2 as *mut u64).cast();
        let f1_ptr = (&mut f1 as *mut u64).cast();

        // Null pointers are ignored safely
        sdv_harmony_allow_method(std::ptr::null_mut());
        sdv_harmony_allow_field(std::ptr::null_mut());

        // Repeated calls deduplicate
        sdv_harmony_allow_method(m1_ptr);
        sdv_harmony_allow_method(m1_ptr);
        sdv_harmony_allow_method(m2_ptr);
        sdv_harmony_allow_field(f1_ptr);
        sdv_harmony_allow_field(f1_ptr);

        with_state(|st| {
            assert_eq!(st.allowed_methods.len(), 2);
            assert_eq!(st.allowed_fields.len(), 1);
        });
    }

    #[test]
    fn test_detour_and_undetour_edge_cases() {
        let mut orig = 10u64;
        let mut repl1 = 20u64;
        let mut repl2 = 30u64;
        let orig_ptr = (&mut orig as *mut u64).cast();
        let repl1_ptr = (&mut repl1 as *mut u64).cast();
        let repl2_ptr = (&mut repl2 as *mut u64).cast();

        unsafe {
            // Null & self-detour rejected with -1
            assert_eq!(sdv_harmony_detour(std::ptr::null_mut(), repl1_ptr), -1);
            assert_eq!(sdv_harmony_detour(orig_ptr, std::ptr::null_mut()), -1);
            assert_eq!(sdv_harmony_detour(orig_ptr, orig_ptr), -1);
            assert_eq!(sdv_harmony_undetour(std::ptr::null_mut()), -1);

            // Undetouring an unknown method returns -3
            assert_eq!(sdv_harmony_undetour(orig_ptr), -3);

            // Detour + stacked re-detour keeps active count == 1 and tracks superseded repl
            assert_eq!(sdv_harmony_detour(orig_ptr, repl1_ptr), 0);
            assert_eq!(sdv_harmony_get_detour_count(), 1);
            assert_eq!(sdv_harmony_detour(orig_ptr, repl2_ptr), 0);
            assert_eq!(sdv_harmony_get_detour_count(), 1);
            with_state(|st| {
                let slot = st.detours.get(&(orig_ptr as usize)).unwrap();
                assert_eq!(slot.cur_repl_im, repl2_ptr as usize);
                assert_eq!(slot.superseded_repls.len(), 1);
                assert_eq!(slot.superseded_repls[0].0, repl1_ptr as usize);
            });

            // Undetour succeeds once, second undetour fails with -3
            assert_eq!(sdv_harmony_undetour(orig_ptr), 0);
            assert_eq!(sdv_harmony_get_detour_count(), 0);
            assert_eq!(sdv_harmony_undetour(orig_ptr), -3);
        }

        // Maintenance tick is safe to call
        sdv_harmony_tick_maintenance();
    }

    #[test]
    fn test_jit_backend_delegation() {
        MOCK_JIT_ENABLED.store(1, Ordering::SeqCst);
        let base_detours = MOCK_JIT_DETOUR_CALLS.load(Ordering::SeqCst);
        let base_undetours = MOCK_JIT_UNDETOUR_CALLS.load(Ordering::SeqCst);

        unsafe {
            sdv_harmony_register_jit_backend(
                Some(mock_jit_detour),
                Some(mock_jit_undetour),
                Some(mock_jit_enabled),
                Some(mock_jit_count),
            );
            sdv_harmony_register_jit_last_error(Some(mock_jit_last_error));

            assert_eq!(sdv_harmony_is_enabled(), 1);
            assert_eq!(sdv_harmony_get_mode(), HarmonyMode::Arm64Jit as c_int);

            let mut orig = 1u64;
            let mut repl = 2u64;
            let orig_ptr = (&mut orig as *mut u64).cast();
            let repl_ptr = (&mut repl as *mut u64).cast();

            assert_eq!(sdv_harmony_detour(orig_ptr, repl_ptr), 0);
            assert_eq!(MOCK_JIT_DETOUR_CALLS.load(Ordering::SeqCst), base_detours + 1);
            assert_eq!(sdv_harmony_get_detour_count(), 1);

            let err = CStr::from_ptr(sdv_harmony_last_error()).to_str().unwrap();
            assert_eq!(err, "mock jit backend error");

            assert_eq!(sdv_harmony_undetour(orig_ptr), 0);
            assert_eq!(
                MOCK_JIT_UNDETOUR_CALLS.load(Ordering::SeqCst),
                base_undetours + 1
            );
            assert_eq!(sdv_harmony_get_detour_count(), 0);

            // When JIT backend reports disabled, mode drops to Disabled (0)
            MOCK_JIT_ENABLED.store(0, Ordering::SeqCst);
            assert_eq!(sdv_harmony_is_enabled(), 0);
            assert_eq!(sdv_harmony_get_mode(), HarmonyMode::Disabled as c_int);

            // Unregistering JIT backend restores InterpreterDetour mode
            sdv_harmony_register_jit_backend(None, None, None, None);
            sdv_harmony_register_jit_last_error(None);
            assert_eq!(sdv_harmony_is_enabled(), 1);
            assert_eq!(sdv_harmony_get_mode(), HarmonyMode::InterpreterDetour as c_int);
        }
    }
}
