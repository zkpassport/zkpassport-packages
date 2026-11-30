#!/bin/sh
# Builds libzkpassport_ffi.so for Android phones (arm64-v8a) and the emulator (x86_64), for Android 8.0 (API 26) up.
# Needs the Android NDK: ANDROID_NDK_HOME, or the newest NDK under $ANDROID_HOME/ndk.
# Output: rust/target/<triple>/release-size/libzkpassport_ffi.so
set -e
cd "$(dirname "$0")/.."
NDK="${ANDROID_NDK_HOME:-$(ls -d "${ANDROID_HOME:?Set ANDROID_HOME or ANDROID_NDK_HOME}"/ndk/* | sort -V | tail -1)}"
TOOLCHAIN="$(ls -d "$NDK"/toolchains/llvm/prebuilt/*/bin | head -1)"
API=26

rustup target add aarch64-linux-android x86_64-linux-android 2>/dev/null || true
for TRIPLE in aarch64-linux-android x86_64-linux-android; do
  CC_NAME="$(echo "$TRIPLE" | tr '-' '_')"
  CARGO_NAME="$(echo "$TRIPLE" | tr 'a-z-' 'A-Z_')"
  # Google Play requires 16 KB pages for native libraries from 2027-02-01
  env "CC_$CC_NAME=$TOOLCHAIN/$TRIPLE$API-clang" \
      "AR_$CC_NAME=$TOOLCHAIN/llvm-ar" \
      "CARGO_TARGET_${CARGO_NAME}_LINKER=$TOOLCHAIN/$TRIPLE$API-clang" \
      "CARGO_TARGET_${CARGO_NAME}_RUSTFLAGS=-C link-arg=-Wl,-z,max-page-size=16384" \
    cargo build -p zkpassport-ffi --profile release-size --target "$TRIPLE"
  echo "$TRIPLE: $(pwd)/target/$TRIPLE/release-size/libzkpassport_ffi.so"
done
