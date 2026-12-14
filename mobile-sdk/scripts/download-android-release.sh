#!/bin/sh
# Puts the native libraries and their Kotlin from the GitHub release of mobile-sdk/VERSION into the Android library,
# in place of setup-android.sh. For JitPack, which does not build Rust.
# Usage: mobile-sdk/scripts/download-android-release.sh
set -e
SDK_DIR="$(cd "$(dirname "$0")/.." && pwd)"
TAG="mobile-sdk-v$(cat "$SDK_DIR/VERSION")"
ARCHIVE="${TMPDIR:-/tmp}/zkpassport-android.zip"
MAIN="$SDK_DIR/android/zkpassport/src/main"

curl -fsSL -o "$ARCHIVE" "https://github.com/zkpassport/zkpassport-packages/releases/download/$TAG/zkpassport-android.zip"
rm -rf "$MAIN/jniLibs" "$MAIN/generated"
unzip -q "$ARCHIVE" -d "$MAIN"
echo "Native libraries of $TAG ready"
