//! Launcher UI & Performance configuration persistence.
//! Mirrors `ModGarden/UiConfig.m` and `RamMonitor.m` (`sdv_menubar.cfg`, `touch_overlay_config.json`, `sdv_perf.cfg`).

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::error::Result;
use crate::json::{parse_json_bytes, JsonValue};

static LAST_REV: AtomicU64 = AtomicU64::new(0);

fn next_rev() -> u64 {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(1);
    let mut prev = LAST_REV.load(Ordering::Relaxed);
    loop {
        let next = if now <= prev { prev + 1 } else { now };
        match LAST_REV.compare_exchange_weak(prev, next, Ordering::SeqCst, Ordering::Relaxed) {
            Ok(_) => return next,
            Err(actual) => prev = actual,
        }
    }
}

fn clamp_f32(v: f32, lo: f32, hi: f32) -> f32 {
    if !v.is_finite() {
        lo
    } else {
        v.clamp(lo, hi)
    }
}

pub fn hidden_garden_dir(docs_path: &Path) -> PathBuf {
    docs_path.join(".garden")
}

#[derive(Debug, Clone, PartialEq)]
pub struct UiConfig {
    // Menu Bar
    pub menu_bar_scale: f32,
    pub menu_bar_top_y: f32,
    pub menu_bar_left_x: f32,
    pub menu_bar_gap: f32,
    pub menu_bar_opacity: f32,

    // Action Buttons (X / Y / A / B)
    pub abxy_scale: f32,
    pub abxy_spacing: f32,
    pub abxy_opacity: f32,

    // Shoulder Triggers (LT / RT)
    pub trig_scale: f32,
    pub trig_opacity: f32,

    // Joystick
    pub joy_scale: f32,
    pub joy_opacity: f32,

    // SDViOS Modals
    pub modal_scale: f32,
    pub drawer_scale: f32,

    // Standard TouchOverlaySettings (touch_overlay_config.json)
    pub opacity: f32,
    pub pad_scale: f32,
    pub left_handed: bool,
    pub show_keyboard_btn: bool,
    pub show_menu_btn: bool,
    pub show_hotkey_drawer_btn: bool,
    /// 0 = PointAndClick, 1 = Trackpad, 2 = Disabled
    pub mouse_mode: i32,
}

impl Default for UiConfig {
    fn default() -> Self {
        Self {
            menu_bar_scale: 1.00,
            menu_bar_top_y: 24.0,
            menu_bar_left_x: 56.0,
            menu_bar_gap: 8.0,
            menu_bar_opacity: 0.75,
            abxy_scale: 1.00,
            abxy_spacing: 1.00,
            abxy_opacity: 0.70,
            trig_scale: 1.00,
            trig_opacity: 0.70,
            joy_scale: 1.00,
            joy_opacity: 0.65,
            modal_scale: 1.55,
            drawer_scale: 1.35,
            opacity: 0.65,
            pad_scale: 1.00,
            left_handed: false,
            show_keyboard_btn: true,
            show_menu_btn: true,
            show_hotkey_drawer_btn: true,
            mouse_mode: 0,
        }
    }
}

impl UiConfig {
    pub fn load_from_documents(docs_path: &Path) -> Self {
        let mut cfg = Self::default();
        let gd = hidden_garden_dir(docs_path);

        // 1. Read .garden/sdv_menubar.cfg (14 comma-separated floats + rev)
        let mb_path = gd.join("sdv_menubar.cfg");
        if let Ok(raw) = fs::read_to_string(&mb_path) {
            let parts: Vec<&str> = raw.split(',').collect();
            let read_at = |idx: usize, def: f32, lo: f32, hi: f32| -> f32 {
                parts
                    .get(idx)
                    .and_then(|s| s.trim().parse::<f32>().ok())
                    .map(|v| clamp_f32(v, lo, hi))
                    .unwrap_or(def)
            };
            cfg.menu_bar_scale = read_at(0, 1.00, 0.55, 2.20);
            cfg.menu_bar_top_y = read_at(1, 24.0, 4.0, 160.0);
            cfg.menu_bar_left_x = read_at(2, 56.0, 8.0, 240.0);
            cfg.menu_bar_gap = read_at(3, 8.0, 2.0, 22.0);
            if parts.len() >= 14 {
                cfg.menu_bar_opacity = read_at(4, 0.75, 0.10, 1.00);
                cfg.abxy_scale = read_at(5, 1.00, 0.50, 2.20);
                cfg.abxy_spacing = read_at(6, 1.00, 0.60, 1.80);
                cfg.abxy_opacity = read_at(7, 0.70, 0.05, 1.00);
                cfg.trig_scale = read_at(8, 1.00, 0.50, 2.20);
                cfg.trig_opacity = read_at(9, 0.70, 0.05, 1.00);
                cfg.joy_scale = read_at(10, 1.00, 0.50, 2.20);
                cfg.joy_opacity = read_at(11, 0.65, 0.05, 1.00);
                cfg.modal_scale = read_at(12, 1.55, 1.00, 2.00);
                cfg.drawer_scale = read_at(13, 1.35, 0.80, 2.00);
            }
        }

        // 2. Read .garden/touch_overlay_config.json (BOM + JSON5 safe)
        let ov_path = gd.join("touch_overlay_config.json");
        if let Ok(bytes) = fs::read(&ov_path) {
            if let Ok(val) = parse_json_bytes(&bytes) {
                if let Some(n) = val.get_ci("Opacity").and_then(|v| v.as_f64()) {
                    cfg.opacity = clamp_f32(n as f32, 0.10, 1.00);
                }
                if let Some(n) = val.get_ci("Scale").and_then(|v| v.as_f64()) {
                    cfg.pad_scale = clamp_f32(n as f32, 0.50, 2.00);
                }
                if let Some(b) = val.get_ci("LeftHanded").and_then(|v| v.as_bool()) {
                    cfg.left_handed = b;
                }
                if let Some(b) = val.get_ci("ShowKeyboardButton").and_then(|v| v.as_bool()) {
                    cfg.show_keyboard_btn = b;
                }
                if let Some(b) = val.get_ci("ShowMenuButton").and_then(|v| v.as_bool()) {
                    cfg.show_menu_btn = b;
                }
                if let Some(b) = val.get_ci("ShowHotkeyDrawerButton").and_then(|v| v.as_bool()) {
                    cfg.show_hotkey_drawer_btn = b;
                }
                if let Some(n) = val.get_ci("MouseMode").and_then(|v| v.as_i64()) {
                    cfg.mouse_mode = (n as i32).clamp(0, 2);
                }
            }
        }

        cfg
    }

    pub fn save_live_cfg_only(&self, docs_path: &Path) -> Result<()> {
        let gd = hidden_garden_dir(docs_path);
        fs::create_dir_all(&gd)?;
        let rev = next_rev();
        let line = format!(
            "{:.3},{:.1},{:.1},{:.1},{:.3},{:.3},{:.3},{:.3},{:.3},{:.3},{:.3},{:.3},{:.3},{:.3},{}",
            self.menu_bar_scale,
            self.menu_bar_top_y,
            self.menu_bar_left_x,
            self.menu_bar_gap,
            self.menu_bar_opacity,
            self.abxy_scale,
            self.abxy_spacing,
            self.abxy_opacity,
            self.trig_scale,
            self.trig_opacity,
            self.joy_scale,
            self.joy_opacity,
            self.modal_scale,
            self.drawer_scale,
            rev
        );
        fs::write(gd.join("sdv_menubar.cfg"), line)?;
        Ok(())
    }

    pub fn save_to_documents(&self, docs_path: &Path) -> Result<()> {
        self.save_live_cfg_only(docs_path)?;
        let gd = hidden_garden_dir(docs_path);
        let ov_path = gd.join("touch_overlay_config.json");
        let mut map = fs::read(&ov_path)
            .ok()
            .and_then(|b| parse_json_bytes(&b).ok())
            .and_then(|v| match v {
                JsonValue::Object(m) => Some(m),
                _ => None,
            })
            .unwrap_or_else(BTreeMap::new);

        map.insert("Opacity".into(), JsonValue::Number(self.opacity as f64));
        map.insert("Scale".into(), JsonValue::Number(self.pad_scale as f64));
        map.insert("LeftHanded".into(), JsonValue::Bool(self.left_handed));
        map.insert(
            "ShowKeyboardButton".into(),
            JsonValue::Bool(self.show_keyboard_btn),
        );
        map.insert("ShowMenuButton".into(), JsonValue::Bool(self.show_menu_btn));
        map.insert(
            "ShowHotkeyDrawerButton".into(),
            JsonValue::Bool(self.show_hotkey_drawer_btn),
        );
        map.insert("MouseMode".into(), JsonValue::Number(self.mouse_mode as f64));

        fs::write(ov_path, JsonValue::Object(map).to_json_pretty())?;
        Ok(())
    }

    pub fn to_json_value(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("menuBarScale".into(), JsonValue::Number(self.menu_bar_scale as f64));
        m.insert("menuBarTopY".into(), JsonValue::Number(self.menu_bar_top_y as f64));
        m.insert("menuBarLeftX".into(), JsonValue::Number(self.menu_bar_left_x as f64));
        m.insert("menuBarGap".into(), JsonValue::Number(self.menu_bar_gap as f64));
        m.insert("menuBarOpacity".into(), JsonValue::Number(self.menu_bar_opacity as f64));
        m.insert("abxyScale".into(), JsonValue::Number(self.abxy_scale as f64));
        m.insert("abxySpacing".into(), JsonValue::Number(self.abxy_spacing as f64));
        m.insert("abxyOpacity".into(), JsonValue::Number(self.abxy_opacity as f64));
        m.insert("trigScale".into(), JsonValue::Number(self.trig_scale as f64));
        m.insert("trigOpacity".into(), JsonValue::Number(self.trig_opacity as f64));
        m.insert("joyScale".into(), JsonValue::Number(self.joy_scale as f64));
        m.insert("joyOpacity".into(), JsonValue::Number(self.joy_opacity as f64));
        m.insert("modalScale".into(), JsonValue::Number(self.modal_scale as f64));
        m.insert("drawerScale".into(), JsonValue::Number(self.drawer_scale as f64));
        m.insert("opacity".into(), JsonValue::Number(self.opacity as f64));
        m.insert("padScale".into(), JsonValue::Number(self.pad_scale as f64));
        m.insert("leftHanded".into(), JsonValue::Bool(self.left_handed));
        m.insert("showKeyboardBtn".into(), JsonValue::Bool(self.show_keyboard_btn));
        m.insert("showMenuBtn".into(), JsonValue::Bool(self.show_menu_btn));
        m.insert("showHotkeyDrawerBtn".into(), JsonValue::Bool(self.show_hotkey_drawer_btn));
        m.insert("mouseMode".into(), JsonValue::Number(self.mouse_mode as f64));
        JsonValue::Object(m)
    }
}

/// Performance config (`Documents/sdv_perf.cfg` -> `"renderMode,trimLogs"`).
/// `render_mode`: 0 = Smooth 1.5x, 1 = Balanced 2.0x (default), 2 = Native 3.0x.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PerfConfig {
    pub render_mode: u8,
    pub trim_logs: bool,
}

impl Default for PerfConfig {
    fn default() -> Self {
        Self {
            render_mode: 1,
            trim_logs: true,
        }
    }
}

impl PerfConfig {
    pub fn load(docs_path: &Path) -> Self {
        let p = docs_path.join("sdv_perf.cfg");
        if let Ok(raw) = fs::read_to_string(p) {
            let mut it = raw.split(',');
            let mode = it
                .next()
                .and_then(|s| s.trim().parse::<u8>().ok())
                .map(|m| m.min(2))
                .unwrap_or(1);
            let trim = it
                .next()
                .and_then(|s| s.trim().parse::<u8>().ok())
                .map(|v| v != 0)
                .unwrap_or(true);
            return Self {
                render_mode: mode,
                trim_logs: trim,
            };
        }
        Self::default()
    }

    pub fn save(&self, docs_path: &Path) -> Result<()> {
        fs::create_dir_all(docs_path)?;
        let content = format!(
            "{},{}",
            self.render_mode.min(2),
            if self.trim_logs { 1 } else { 0 }
        );
        fs::write(docs_path.join("sdv_perf.cfg"), content)?;
        Ok(())
    }
}
