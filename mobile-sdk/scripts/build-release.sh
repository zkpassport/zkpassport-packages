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
(cd "$REACT_NATIVE" && npm pkg set version="$VERSION" && "$SDK_DIR/../node_modules/.bin/tsc" -p . &&
  npm pack --silent --pack-destination "$OUT" > /dev/null)
rm -rf "$REACT_NATIVE"

cat > "$SWIFT_PACKAGE/README.md" <<README
# ZKPassport for iOS

The Swift package of the [ZKPassport mobile SDK](https://github.com/zkpassport/zkpassport-packages/tree/$TAG/mobile-sdk).
It lets an iOS app prove facts about a user's ID, such as "18 or older", on the SDK's own screens. The app's server
checks the proofs with \`verify()\` from \`@zkpassport/sdk\`.

## Install

In Xcode: File > Add Package Dependencies, \`https://github.com/zkpassport/zkpassport-swift\`, exact version
\`$VERSION\`, product \`ZKPassport\`.

## Use it

\`\`\`swift
import ZKPassport

let zkPassport = ZKPassport(domain: "example.com")
let request = try zkPassport.createRequest(
    query: Query(age: AgeBounds(min: 18)),
    service: Service(scope: "signup", uniqueIdentifierType: .nonSalted)
)
let result = try await request.start(from: viewController) // throws CancellationError when the user closes it
// result.json: send it to your server
\`\`\`

What the app needs (NFC entitlement and texts), the server side and the limits are in the
[SDK's readme](https://github.com/zkpassport/zkpassport-packages/tree/$TAG/mobile-sdk). This package is released from
there: make changes there, not here.
README

echo "Built $TAG from $(git rev-parse HEAD) into $OUT"
