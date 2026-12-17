#!/bin/bash
# Builds release mobile-sdk-v<version> (version in mobile-sdk/VERSION) from the current commit into
# mobile-sdk/build/release: the files of the GitHub release, and the Swift package for zkpassport/zkpassport-swift,
# whose binary targets point at that release.
# Usage: mobile-sdk/scripts/build-release.sh
set -euo pipefail
SDK_DIR="$(cd "$(dirname "$0")/.." && pwd)"
VERSION="$(cat "$SDK_DIR/VERSION")"
TAG="mobile-sdk-v$VERSION"
RELEASE_URL="https://github.com/zkpassport/zkpassport-packages/releases/download/$TAG"
OUT="$SDK_DIR/build/release"
SWIFT_PACKAGE="$OUT/zkpassport-swift"

cd "$SDK_DIR/.."
if [ -n "$(git status --porcelain -- rust mobile-sdk)" ]; then
  echo "rust/ or mobile-sdk/ has uncommitted changes: a release is built from a commit"
  exit 1
fi

sh "$SDK_DIR/scripts/setup-ios.sh"
sh "$SDK_DIR/scripts/setup-android.sh"

rm -rf "$OUT" && mkdir -p "$SWIFT_PACKAGE"
(cd "$SDK_DIR/android/zkpassport/src/main" && zip -qr "$OUT/zkpassport-android.zip" jniLibs generated)

git archive HEAD mobile-sdk/ios/Package.swift mobile-sdk/ios/Sources mobile-sdk/ios/Tests |
  tar -x -C "$SWIFT_PACKAGE" --strip-components 2
cp -R "$SDK_DIR/ios/Sources/ZKPassportMobile" "$SWIFT_PACKAGE/Sources/"
cp "$SDK_DIR/LICENSE" "$SWIFT_PACKAGE/"
for FRAMEWORK in ZKPassportMobileFFI ZKPassportOpenSSL; do
  (cd "$SDK_DIR/ios/Binaries" && ditto -c -k --norsrc --keepParent "$FRAMEWORK.xcframework" "$OUT/$FRAMEWORK.xcframework.zip")
  CHECKSUM="$(swift package compute-checksum "$OUT/$FRAMEWORK.xcframework.zip")"
  sed -i '' "s#path: \"Binaries/$FRAMEWORK.xcframework\"#url: \"$RELEASE_URL/$FRAMEWORK.xcframework.zip\", checksum: \"$CHECKSUM\"#" \
    "$SWIFT_PACKAGE/Package.swift"
done
if grep -q 'path: "Binaries/' "$SWIFT_PACKAGE/Package.swift"; then
  echo "Package.swift still points at a local binary"
  exit 1
fi

# The React Native package with the release's version, from which its podspec and Gradle file take the iOS and
# Android SDK of the same version
REACT_NATIVE="$OUT/react-native"
mkdir -p "$REACT_NATIVE"
git archive HEAD mobile-sdk/react-native | tar -x -C "$REACT_NATIVE" --strip-components 2
cp "$SDK_DIR/LICENSE" "$REACT_NATIVE/"
(cd "$REACT_NATIVE" && npm pkg set version="$VERSION" && "$SDK_DIR/../node_modules/.bin/tsc" -p . &&
  npm pack --silent --pack-destination "$OUT" > /dev/null)
rm -rf "$REACT_NATIVE"

cat > "$SWIFT_PACKAGE/README.md" <<README
# ZKPassport for iOS

This repo is a synced copy of [zkpassport-packages/mobile-sdk/ios](https://github.com/zkpassport/zkpassport-packages/tree/$TAG/mobile-sdk/ios) for releases. Make changes there, not here.

How to install and use it: [mobile SDK readme](https://github.com/zkpassport/zkpassport-packages/blob/$TAG/mobile-sdk/README.md).
README

echo "Built $TAG from $(git rev-parse HEAD) into $OUT"
