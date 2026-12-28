#!/bin/sh
# Builds the Rust crate zkpassport-mobile and the face library into the Android library: the native libraries for
# 64-bit ARM, and the Kotlin code generated from zkpassport-mobile.
# Usage: mobile-sdk/scripts/setup-android.sh
# Needs the Android NDK: ANDROID_NDK_HOME, or the newest NDK under $ANDROID_HOME/ndk.
set -e
SDK_DIR="$(cd "$(dirname "$0")/.." && pwd)"
NATIVE_LIBRARIES="$SDK_DIR/android/zkpassport/src/main/jniLibs/arm64-v8a"
GENERATED_KOTLIN="$SDK_DIR/android/zkpassport/src/main/generated"
NDK="${ANDROID_NDK_HOME:-$(ls -d "${ANDROID_HOME:?Set ANDROID_HOME or ANDROID_NDK_HOME}"/ndk/* | sort -V | tail -1)}"
COMPILER="$(ls -d "$NDK"/toolchains/llvm/prebuilt/*/bin | head -1)/aarch64-linux-android26-clang"
BUILT="target/aarch64-linux-android/release-mobile"

ANDROID_NDK_HOME="$NDK" bash "$SDK_DIR/scripts/build-facematch-android.sh"

cd "$SDK_DIR/../rust"
rustup target add aarch64-linux-android 2>/dev/null || true
# Google Play requires 16 KB pages for native libraries. Panic messages name the source files of the crates Cargo
# downloaded: keep this machine's folders out of the library.
env "CC_aarch64_linux_android=$COMPILER" \
    "AR_aarch64_linux_android=$(dirname "$COMPILER")/llvm-ar" \
    "CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER=$COMPILER" \
    "CARGO_TARGET_AARCH64_LINUX_ANDROID_RUSTFLAGS=-C link-arg=-Wl,-z,max-page-size=16384 --remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=cargo" \
  cargo build --locked -p zkpassport-mobile --profile release-mobile --target aarch64-linux-android

rm -rf "$NATIVE_LIBRARIES" "$GENERATED_KOTLIN"
mkdir -p "$NATIVE_LIBRARIES" "$GENERATED_KOTLIN"
cp "$BUILT/libzkpassport_mobile.so" "$NATIVE_LIBRARIES/"
cp "$SDK_DIR/facematch/target/aarch64-linux-android/release/libfacematch.so" "$NATIVE_LIBRARIES/"
# The .so is stripped, so the Kotlin comes from the static library of the same build
cargo run --locked -p zkpassport-mobile --features bindgen --bin uniffi-bindgen -- \
  generate --library "$BUILT/libzkpassport_mobile.a" --language kotlin --no-format --out-dir "$GENERATED_KOTLIN"

echo "Rust library ready: $NATIVE_LIBRARIES/libzkpassport_mobile.so"
echo "Generated Kotlin ready: $GENERATED_KOTLIN"
