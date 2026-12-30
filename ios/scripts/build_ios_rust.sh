#!/usr/bin/env bash
set -euo pipefail

# Build libgarden_core.a for arm64 iOS (requires macOS + Xcode + rustup target aarch64-apple-ios)
ROOT_DIR="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT_DIR"

rustup target add aarch64-apple-ios
cargo build --release -p garden-core --target aarch64-apple-ios

OUT_DIR="$ROOT_DIR/ios/dist"
mkdir -p "$OUT_DIR/include"
cp "$ROOT_DIR/target/aarch64-apple-ios/release/libgarden_core.a" "$OUT_DIR/libgarden_core.a"
cp "$ROOT_DIR/ios/include/garden_core.h" "$OUT_DIR/include/garden_core.h"

echo "Built iOS static library: $OUT_DIR/libgarden_core.a"
echo "Link into SDVModGarden.framework with:"
echo "  clang -arch arm64 -isysroot \$(xcrun --sdk iphoneos --show-sdk-path) -dynamiclib \\"
echo "    -Wl,-force_load,$OUT_DIR/libgarden_core.a -lz -framework Foundation -framework UIKit \\"
echo "    ios/bridge/GardenRustBridge.m -o SDVModGarden"
