#ifndef GARDEN_CORE_H
#define GARDEN_CORE_H

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// ---- Memory Management ----
void garden_free_string(char *ptr);
char *garden_core_version(void);

// ---- Localization (VI / EN) ----
char *garden_lang_load(const char *docs_path);
int garden_lang_set(const char *lang_code, const char *docs_path);

// ---- RAM Monitor ----
typedef struct {
    uint64_t used_bytes;
    uint64_t avail_bytes;
    uint64_t budget_bytes;
    uint64_t peak_bytes;
    uint64_t device_bytes;
    double usage_pct;
    uint8_t alert_level; // 0 = Normal, 1 = Warning (>=85%), 2 = Critical (>=90%)
} GardenRamSnapshot;

GardenRamSnapshot garden_ram_sample(void);
void garden_ram_reset_peak(void);

// ---- UI & Performance Config ----
char *garden_uiconfig_load_json(const char *docs_path);
int garden_perf_save(const char *docs_path, uint8_t render_mode, bool trim_logs);

// ---- LAN Co-op UDP 24642 Probe ----
char *garden_network_probe_json(const char *app_name);

// ---- Mod Manager ----
char *garden_mods_scan_json(const char *docs_path);
char *garden_mods_install_zip_json(const char *docs_path, const char *zip_path, const char *support_dir);
char *garden_mods_set_enabled(const char *mod_path, bool enabled);
int garden_mods_fix_apfs(const char *docs_path);
char *garden_profiles_apply_json(const char *docs_path, const char *profile_name);

// ---- Save Manager ----
char *garden_saves_list_json(const char *docs_path);
char *garden_saves_import_zip_json(const char *docs_path, const char *zip_path);
char *garden_saves_export_zip_json(const char *docs_path, const char *folder_name, const char *out_zip);

// ---- History Rollback ----
char *garden_history_undo_json(const char *support_dir, const char *docs_path, bool force_best_effort);

// ---- Universal Dual Harmony Engine (Exact ABI of ModGarden/HarmonyEngine.m) ----
typedef int (*sdv_jit_detour_fn)(void *orig_method, void *repl_method);
typedef int (*sdv_jit_undetour_fn)(void *orig_method);
typedef int (*sdv_jit_int_fn)(void);
typedef const char *(*sdv_jit_str_fn)(void);

void sdv_harmony_init_on_boot(const char *docs_path);
void sdv_harmony_register_jit_backend(
    sdv_jit_detour_fn detour_fn,
    sdv_jit_undetour_fn undetour_fn,
    sdv_jit_int_fn enabled_fn,
    sdv_jit_int_fn count_fn
);
void sdv_harmony_register_jit_last_error(sdv_jit_str_fn last_err_fn);
int sdv_harmony_is_enabled(void);
int sdv_harmony_get_mode(void);
int sdv_harmony_get_detour_count(void);
const char *sdv_harmony_last_error(void);
void sdv_harmony_allow_method(void *mono_method);
void sdv_harmony_allow_field(void *mono_field);
void sdv_harmony_tick_maintenance(void);
int sdv_harmony_detour(void *orig_method, void *repl_method);
int sdv_harmony_undetour(void *orig_method);

#ifdef __cplusplus
}
#endif

#endif // GARDEN_CORE_H
