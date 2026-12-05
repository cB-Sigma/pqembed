#!/bin/sh
# Makes an ESP-IDF "mbedtls" component with pqembed's hybrid ML-KEM key
# exchange, to drop into a project's components/ directory. ESP-IDF uses a
# project component in place of its own component of the same name.
#
#   scripts/make-idf-component.sh [IDF_PATH] path/to/project/components
#
# IDF_PATH defaults to $IDF_PATH. The component is a copy of that ESP-IDF's
# own mbedtls component (so it matches its ESP-IDF version exactly) with
# Mbed TLS patched, plus one menuconfig option:
#
#   Component config > mbedTLS > TLS 1.3 related configurations >
#     Hybrid post-quantum key exchange (X25519MLKEM768)
#
# It needs TLS 1.3 (CONFIG_MBEDTLS_SSL_PROTO_TLS1_3), which ESP-IDF leaves
# off by default. Works with ESP-IDF 5.x (Mbed TLS 3.6).
set -eu

here=$(cd "$(dirname "$0")/.." && pwd)
if [ $# -ge 2 ]; then
    idf=$1
    out=$2
else
    idf=${IDF_PATH:?set IDF_PATH or pass it as the first argument}
    out=${1:?usage: make-idf-component.sh [IDF_PATH] path/to/project/components}
fi
idf=$(cd "$idf" && pwd)
src=$idf/components/mbedtls
[ -f "$src/mbedtls/include/mbedtls/build_info.h" ] || {
    echo "make-idf-component: $src/mbedtls is missing; run 'git submodule update --init' in ESP-IDF" >&2
    exit 1
}

mkdir -p "$out"
dest=$(cd "$out" && pwd)/mbedtls
if [ -e "$dest" ]; then
    echo "make-idf-component: $dest already exists; remove it first" >&2
    exit 1
fi
cp -R "$src" "$dest"
rm -rf "$dest/mbedtls/.git"

"$here/scripts/patch-mbedtls.sh" "$dest/mbedtls"

python3 - "$dest" <<'EOF'
import sys

dest = sys.argv[1]

kconfig = dest + "/Kconfig"
text = open(kconfig).read()
anchor = "            config MBEDTLS_SSL_TLS1_3_KEXM_PSK_EPHEMERAL\n"
i = text.find(anchor)
if i < 0:
    sys.exit("make-idf-component: unexpected Kconfig layout (no MBEDTLS_SSL_TLS1_3_KEXM_PSK_EPHEMERAL)")
j = text.find("\n\n", i) + 1
option = """
            config MBEDTLS_SSL_TLS1_3_HYBRID_MLKEM
                bool "Hybrid post-quantum key exchange (X25519MLKEM768)"
                default y
                depends on MBEDTLS_SSL_TLS1_3_KEXM_EPHEMERAL || MBEDTLS_SSL_TLS1_3_KEXM_PSK_EPHEMERAL
                depends on MBEDTLS_ECDH_C
                help
                    Adds the hybrid ML-KEM key exchange groups X25519MLKEM768,
                    SecP256r1MLKEM768 and SecP384r1MLKEM1024
                    (draft-ietf-tls-ecdhe-mlkem), and offers X25519MLKEM768 first
                    by default. Servers without it answer with a HelloRetryRequest
                    and the handshake falls back to X25519. Provided by pqembed.
"""
text = text[:j] + option + text[j:]
open(kconfig, "w").write(text)

conf = dest + "/port/include/mbedtls/esp_config.h"
text = open(conf).read()
anchor = "#if defined(YOTTA_CFG_MBEDTLS_USER_CONFIG_FILE)"
if text.count(anchor) != 1:
    sys.exit("make-idf-component: unexpected esp_config.h layout")
block = """/* pqembed: hybrid ML-KEM key exchange for TLS 1.3 */
#ifdef CONFIG_MBEDTLS_SSL_TLS1_3_HYBRID_MLKEM
#define MBEDTLS_SSL_TLS1_3_HYBRID_MLKEM
#else
#undef MBEDTLS_SSL_TLS1_3_HYBRID_MLKEM
#endif

"""
open(conf, "w").write(text.replace(anchor, block + anchor))
EOF

cat > "$dest/PQEMBED.md" <<EOF
This is ESP-IDF's mbedtls component, from $idf,
with pqembed's hybrid ML-KEM key exchange added by
scripts/make-idf-component.sh (https://github.com/cB-Sigma/pqembed).
To update ESP-IDF, delete this directory and run the script again.
EOF
echo "make-idf-component: wrote $dest"
echo "make-idf-component: enable CONFIG_MBEDTLS_SSL_PROTO_TLS1_3 in menuconfig (or sdkconfig.defaults)"
