#!/bin/sh
# Adds pqembed's hybrid ML-KEM key exchange to an Mbed TLS source tree.
#
#   scripts/patch-mbedtls.sh path/to/mbedtls
#
# Applies mbedtls/<version>/pqembed.patch (TLS 1.3 support for X25519MLKEM768,
# SecP256r1MLKEM768 and SecP384r1MLKEM1024) and copies pqembed's ML-KEM code to
# 3rdparty/pqembed. Then enable MBEDTLS_SSL_TLS1_3_HYBRID_MLKEM in your config.
# Running it twice is harmless: an already patched tree is left alone.
set -eu

here=$(cd "$(dirname "$0")/.." && pwd)
tree=${1:?usage: patch-mbedtls.sh path/to/mbedtls}
tree=$(cd "$tree" && pwd)

info=$tree/include/mbedtls/build_info.h
[ -f "$info" ] || { echo "patch-mbedtls: $tree is not an Mbed TLS source tree" >&2; exit 1; }
version=$(sed -n 's/^#define MBEDTLS_VERSION_STRING *"\([0-9.]*\)".*/\1/p' "$info")
series=$(echo "$version" | cut -d. -f1,2)
patch=$here/mbedtls/$series/pqembed.patch
[ -f "$patch" ] || { echo "patch-mbedtls: Mbed TLS $version is not supported (no $patch)" >&2; exit 1; }

if [ -f "$tree/library/ssl_tls13_hybrid.c" ]; then
    echo "patch-mbedtls: $tree already has the hybrid key exchange; updating 3rdparty/pqembed only"
else
    (cd "$tree" && patch -p1 --forward --quiet < "$patch")
    echo "patch-mbedtls: applied $series/pqembed.patch to Mbed TLS $version"
fi

dest=$tree/3rdparty/pqembed
mkdir -p "$dest"
cp -R "$here/include" "$here/src" "$here/third_party" "$dest/"
cp "$here/mbedtls/3rdparty/CMakeLists.txt" "$here/mbedtls/3rdparty/Makefile.inc" "$dest/"
cp "$here/LICENSE-APACHE" "$here/LICENSE-MIT" "$dest/"
echo "patch-mbedtls: copied pqembed to $dest"
