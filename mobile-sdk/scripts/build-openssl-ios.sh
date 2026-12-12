#!/usr/bin/env bash
# Build a static-libcrypto OpenSSL.xcframework for PassportReader. The device slice
# is a static libcrypto.a, so the linker pulls only the crypto the passport path uses
# and dead-strips the rest (~1.5MB smaller than the dynamic OpenSSL framework, and no
# TLS). Headers + sim/other slices come from krzyzanowskim's release for ABI match.
set -euo pipefail

OSSL_VER=3.3.3     # must match KRZ_VER's OpenSSL version (headers are shared)
KRZ_VER=3.3.3001   # krzyzanowskim OpenSSL release: headers, module map, sim slices
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="$ROOT/ios/PassportReader/OpenSSL.xcframework"
DEVBIN="$OUT/ios-arm64/OpenSSL.framework/OpenSSL"
WORK="${TMPDIR:-/tmp}/openssl-ios-build"

if [ -f "$DEVBIN" ] && file "$DEVBIN" | grep -q "ar archive"; then
  echo "OpenSSL.xcframework already built (static)"; exit 0
fi

mkdir -p "$WORK" && cd "$WORK"

# krzyzanowskim xcframework -> headers, module map, simulator/other slices
if [ ! -d OpenSSL.xcframework ]; then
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

# assemble: krzyzanowskim xcframework with the device slice swapped to static libcrypto
rm -rf "$OUT"; cp -R OpenSSL.xcframework "$OUT"; chmod -R u+w "$OUT"
cp -f "openssl-$OSSL_VER/libcrypto.a" "$DEVBIN"
find "$OUT" -name _CodeSignature -type d -exec rm -rf {} + 2>/dev/null || true
echo "built $OUT ($(file "$DEVBIN" | sed 's/.*: //'))"
