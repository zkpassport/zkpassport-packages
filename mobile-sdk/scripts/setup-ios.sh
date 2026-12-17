#!/bin/sh
# Builds the Rust crate zkpassport-mobile into the Swift package: the library, and the Swift code generated from it.
# Also builds the chip reader's OpenSSL, once.
# Usage: mobile-sdk/scripts/setup-ios.sh
set -e
SDK_DIR="$(cd "$(dirname "$0")/.." && pwd)"
BINARIES="$SDK_DIR/ios/Binaries"
GENERATED_SWIFT="$SDK_DIR/ios/Sources/ZKPassportMobile"
DEVICE_LIBRARY="target/aarch64-apple-ios/release-mobile/libzkpassport_mobile.a"
SIMULATOR_LIBRARY="target/aarch64-apple-ios-sim/release-mobile/libzkpassport_mobile.a"

# Panic messages name the source files of the crates Cargo downloaded: keep this Mac's folders out of the library
TRIM_PATHS="--remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=cargo"

bash "$SDK_DIR/scripts/build-openssl-ios.sh"

cd "$SDK_DIR/../rust"
rustup target add aarch64-apple-ios aarch64-apple-ios-sim 2>/dev/null || true
RUSTFLAGS="$TRIM_PATHS" cargo build --locked -p zkpassport-mobile --profile release-mobile --target aarch64-apple-ios
RUSTFLAGS="$TRIM_PATHS" cargo build --locked -p zkpassport-mobile --profile release-mobile --target aarch64-apple-ios-sim

BINDINGS="$(mktemp -d)"
cargo run --locked -p zkpassport-mobile --features bindgen --bin uniffi-bindgen -- \
  generate --library "$DEVICE_LIBRARY" --language swift --out-dir "$BINDINGS"

# Swift finds the C header through a module map next to it, in a folder named after the module
HEADERS="$BINDINGS/headers"
mkdir -p "$HEADERS/zkpassport_mobileFFI"
mv "$BINDINGS/zkpassport_mobileFFI.h" "$HEADERS/zkpassport_mobileFFI/"
mv "$BINDINGS/zkpassport_mobileFFI.modulemap" "$HEADERS/zkpassport_mobileFFI/module.modulemap"

rm -rf "$BINARIES/ZKPassportMobileFFI.xcframework" "$GENERATED_SWIFT"
mkdir -p "$BINARIES" "$GENERATED_SWIFT"
xcodebuild -create-xcframework \
  -library "$DEVICE_LIBRARY" -headers "$HEADERS" \
  -library "$SIMULATOR_LIBRARY" -headers "$HEADERS" \
  -output "$BINARIES/ZKPassportMobileFFI.xcframework"
mv "$BINDINGS/zkpassport_mobile.swift" "$GENERATED_SWIFT/"
rm -rf "$BINDINGS"

echo "Rust library ready: $BINARIES/ZKPassportMobileFFI.xcframework"
echo "Generated Swift ready: $GENERATED_SWIFT/zkpassport_mobile.swift"
