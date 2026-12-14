#!/bin/bash
# Builds the face library (the facematch crate) for 64-bit ARM Android, linked against the prebuilt ONNX Runtime.
# Usage: mobile-sdk/scripts/build-facematch-android.sh
# Needs ANDROID_NDK_HOME.

set -e

if [ -z "$ANDROID_NDK_HOME" ]; then
  echo "ANDROID_NDK_HOME is not set. Please set it to your Android NDK path."
  exit 1
fi

case "$(uname -s)" in
  Darwin*) NDK_HOST="darwin-x86_64" ;;
  Linux*) NDK_HOST="linux-x86_64" ;;
  *) echo "Unsupported OS: $(uname -s)"; exit 1 ;;
esac
TOOLCHAIN="$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/$NDK_HOST/bin"
CRATE_DIR="$(cd "$(dirname "$0")/../facematch" && pwd)"

# Must match onnxruntime-android in android/zkpassport/build.gradle.kts
ORT_VERSION="1.22.0"
ORT_DIR="$CRATE_DIR/target/onnxruntime-android-$ORT_VERSION"
if [ ! -f "$ORT_DIR/jni/arm64-v8a/libonnxruntime.so" ]; then
  echo "Downloading pre-built ONNX Runtime for Android..."
  rm -rf "$ORT_DIR" && mkdir -p "$ORT_DIR"
  curl -fsSL -o "$ORT_DIR.aar" \
    "https://repo1.maven.org/maven2/com/microsoft/onnxruntime/onnxruntime-android/$ORT_VERSION/onnxruntime-android-$ORT_VERSION.aar"
  unzip -q "$ORT_DIR.aar" -d "$ORT_DIR"
fi

rustup target add aarch64-linux-android 2>/dev/null || true
cd "$CRATE_DIR"
# Devices with 16 KB memory pages need 16 KB alignment. NDK r27 aligns to 4 KB by default. Panic messages name the
# source files of the crates Cargo downloaded: keep this machine's folders out of the library.
env "CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER=$TOOLCHAIN/aarch64-linux-android21-clang" \
    "CARGO_TARGET_AARCH64_LINUX_ANDROID_RUSTFLAGS=-C link-arg=-L$ORT_DIR/jni/arm64-v8a -C link-arg=-lonnxruntime -C link-arg=-Wl,-z,max-page-size=16384 --remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=cargo" \
    "AR_aarch64_linux_android=$TOOLCHAIN/llvm-ar" \
    ORT_USE_CUDA=OFF \
    ORT_STRATEGY=system \
    "ORT_LIB_LOCATION=$ORT_DIR/jni/arm64-v8a" \
    "ORT_INCLUDE_DIR=$ORT_DIR/headers" \
  cargo rustc --locked --release --target aarch64-linux-android --crate-type cdylib

"$TOOLCHAIN/llvm-strip" target/aarch64-linux-android/release/libfacematch.so
echo "Face library ready: $CRATE_DIR/target/aarch64-linux-android/release/libfacematch.so"
