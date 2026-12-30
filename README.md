# Garden Launcher iOS — Rust Core & Mach-O Packager Rewrite

Bản viết lại lõi **Garden Launcher iOS (`v3.0.16`)** và công cụ đóng gói Mach-O bằng **Rust** (0 dependency ngoài crates.io, chỉ dùng `std` + `libz` gốc của hệ điều hành để tối ưu dung lượng `.ipa` và build offline cực nhanh).

## Kiến trúc Workspace

```text
garden-launcher-rs/
├── crates/
│   ├── garden-core/          # Thư viện lõi biên dịch thành libgarden_core.a (aarch64-apple-ios)
│   │   └── src/
│   │       ├── localization.rs # Song ngữ VI/EN atomic không cần restart (.garden/sdv_lang.cfg)
│   │       ├── config.rs       # UiConfig (sdv_menubar.cfg + touch_overlay_config.json) & PerfConfig
│   │       ├── mods.rs         # SMAPI Mod Manager: ZIP install, manifest.json (JSON5/BOM), profiles, APFS case-fix, diagnostics
│   │       ├── saves.rs        # Save Manager: đọc head/tail XML nhanh, xóa UTF-8 BOM, chuẩn hóa APFS, import/export ZIP
│   │       ├── history.rs      # Journal cài đặt + xác thực SHA-256 + Undo/Rollback
│   │       ├── network.rs      # Quét giao diện IPv4 LAN/VPN & probe UDP 24642 Co-op
│   │       ├── ram.rs          # Đo RAM thực (Mach task_vm_info + os_proc_available_memory trên iOS)
│   │       ├── harmony.rs      # Dual Harmony Engine (0% JIT Interpreter Detour + ARM64 JIT C ABI)
│   │       └── ffi.rs          # C FFI xuất JSON/struct cho UIKit/SwiftUI
│   └── garden-packager/      # CLI thay thế scripts/package_embedded.py
│       └── src/
│           ├── macho.rs        # Parser/Patcher Mach-O 64-bit (LC_LOAD_DYLIB, LC_CODE_SIGNATURE, validator iOS 14-27+)
│           └── main.rs         # Lệnh: inspect, prepare, validate, package
├── ios/
│   ├── include/garden_core.h   # Header C cho Objective-C / Swift
│   ├── bridge/GardenRustBridge.m # Lớp cầu nối mỏng gọi từ UIKit
│   └── scripts/build_ios_rust.sh # Script build libgarden_core.a trên macOS
└── .github/workflows/build-ios.yml
```

## Chạy test & build trên Linux / macOS

```bash
cargo test --workspace
cargo build --release --workspace
```

## Sử dụng `garden-packager` CLI

```bash
# Kiểm tra cấu trúc Mach-O
./target/release/garden-packager inspect SDViOS

# Chèn LC_LOAD_DYLIB và mở rộng LC_CODE_SIGNATURE
./target/release/garden-packager prepare SDViOS \
  --inject-dylib @executable_path/Frameworks/SDVModGarden.framework/SDVModGarden \
  --sig-capacity 131072

# Kiểm tra chuẩn dyld iOS 14–27+
./target/release/garden-packager validate SDVModGarden --dylib

# Đóng gói IPA với SDVModGarden.framework
./target/release/garden-packager package \
  --base Base-SDViOS.ipa \
  --dylib SDVModGarden \
  --out Garden-Launcher-Rust.ipa \
  --launcher-only
```

## Build `libgarden_core.a` cho iOS (trên macOS / GitHub Actions)

```bash
./ios/scripts/build_ios_rust.sh
```
