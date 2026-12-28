#!/usr/bin/env bash
# Build a static-libcrypto OpenSSL xcframework for the chip reader. The device slice
# is a static libcrypto.a, so the linker pulls only the crypto the passport path uses
# and dead-strips the rest (~1.5MB smaller than the dynamic OpenSSL framework, and no
# TLS). Headers + the simulator slice come from krzyzanowskim's release for ABI match.
# The framework is renamed ZKPassportOpenSSL, so an app can also use another OpenSSL.
set -euo pipefail

OSSL_VER=3.3.3     # must match KRZ_VER's OpenSSL version (headers are shared)
KRZ_VER=3.3.3001   # krzyzanowskim OpenSSL release: headers, module map, sim slices
NAME=ZKPassportOpenSSL
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="$ROOT/ios/Binaries/$NAME.xcframework"
DEVBIN="$OUT/ios-arm64/$NAME.framework/$NAME"
WORK="${TMPDIR:-/tmp}/openssl-ios-build"

if [ -f "$DEVBIN" ] && file "$DEVBIN" | grep -q "ar archive"; then
  echo "$NAME.xcframework already built (static)"; exit 0
fi

mkdir -p "$WORK" && cd "$WORK"

# krzyzanowskim xcframework -> headers, module map, simulator/other slices
if [ ! -f OpenSSL.xcframework/ios-arm64/OpenSSL.framework/OpenSSL ]; then
  rm -rf OpenSSL.xcframework
  curl -fsSL -o krz.zip "https://github.com/krzyzanowskim/OpenSSL/releases/download/$KRZ_VER/OpenSSL.xcframework.zip"
  unzip -q -o krz.zip
fi

# static libcrypto.a for arm64 device from pinned OpenSSL source
if [ ! -f "openssl-$OSSL_VER/libcrypto.a" ]; then
  [ -f "openssl-$OSSL_VER.tar.gz" ] || curl -fsSL -o "openssl-$OSSL_VER.tar.gz" \
    "https://github.com/openssl/openssl/releases/download/openssl-$OSSL_VER/openssl-$OSSL_VER.tar.gz"
  rm -rf "openssl-$OSSL_VER" && tar xf "openssl-$OSSL_VER.tar.gz"
  ( cd "openssl-$OSSL_VER"
    # Drop algorithms no passport/MRTD uses (the default provider registers + links
    # them otherwise). Keep RSA, prime-EC+brainpool, ECDSA, DSA, DH, SHA*, MD4/5,
    # RC2/4, AES, 3DES, CMS, PKCS7/12, X509.
    ./Configure ios64-xcrun no-shared no-tests no-apps no-docs no-quic \
      no-sm2 no-sm3 no-sm4 no-md2 no-mdc2 no-rc5 no-idea no-cast no-bf no-seed \
      no-camellia no-aria no-whirlpool no-gost no-ec2m \
      -Os -ffunction-sections -fdata-sections -mios-version-min=15.2
    make -j"$(sysctl -n hw.ncpu)" build_libs )
fi

# copy a krzyzanowskim iOS framework under our name: binary, bundle keys, module and header includes
rename_framework() {
  local from="OpenSSL.xcframework/$1/OpenSSL.framework" to="renamed/$1/$NAME.framework"
  rm -rf "$to"; mkdir -p "$(dirname "$to")"; cp -R "$from" "$to"; chmod -R u+w "$to"
  rm -rf "$to/_CodeSignature"
  mv "$to/OpenSSL" "$to/$NAME"
  plutil -replace CFBundleExecutable -string "$NAME" "$to/Info.plist"
  plutil -replace CFBundleName -string "$NAME" "$to/Info.plist"
  plutil -replace CFBundleIdentifier -string "id.zkpassport.$NAME" "$to/Info.plist"
  sed -i '' "s/^framework module OpenSSL /framework module $NAME /" "$to/Modules/module.modulemap"
  find "$to/Headers" -name '*.h' -exec sed -i '' "s#<OpenSSL/#<$NAME/#g" {} +
}

# assemble: the device slice is the static libcrypto, the simulator slice krzyzanowskim's dynamic framework
rename_framework ios-arm64
cp -f "openssl-$OSSL_VER/libcrypto.a" "renamed/ios-arm64/$NAME.framework/$NAME"
rename_framework ios-arm64_x86_64-simulator
SIMBIN="renamed/ios-arm64_x86_64-simulator/$NAME.framework/$NAME"
install_name_tool -id "@rpath/$NAME.framework/$NAME" "$SIMBIN" 2>/dev/null
codesign --force --sign - "$SIMBIN"
rm -rf "$OUT"
xcodebuild -create-xcframework -output "$OUT" \
  -framework "renamed/ios-arm64/$NAME.framework" \
  -framework "renamed/ios-arm64_x86_64-simulator/$NAME.framework"
echo "built $OUT ($(file "$DEVBIN" | sed 's/.*: //'))"
