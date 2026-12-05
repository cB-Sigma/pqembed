#!/bin/bash
# Boots examples/esp-idf/hybrid_client in Espressif's QEMU (ESP32) and lets it
# make TLS 1.3 handshakes with an OpenSSL 3.5 server on the host: X25519,
# X25519MLKEM768, P-256 and SecP256r1MLKEM768, each offered alone, then
# esp-tls with default settings against a server that takes only
# X25519MLKEM768. Certificates are verified (server.crt, test CA in the example).
#
#   test/esp-idf/run-qemu.sh FLASH_BIN QEMU_SYSTEM_XTENSA OPENSSL
#
# FLASH_BIN is a full 4 MB image (esptool merge_bin --fill-flash-size 4MB).
# Passes if the firmware prints "PQEMBED_RESULT PASS".
set -u

flash=${1:?usage: run-qemu.sh FLASH_BIN QEMU OPENSSL}
qemu=${2:?usage: run-qemu.sh FLASH_BIN QEMU OPENSSL}
openssl=${3:?usage: run-qemu.sh FLASH_BIN QEMU OPENSSL}
work=$(mktemp -d)
trap 'kill $(jobs -p) 2>/dev/null; rm -rf "$work"' EXIT

here=$(cd "$(dirname "$0")" && pwd)
# Port 4433 takes four groups; port 4434 only X25519MLKEM768 (for the esp-tls test).
"$openssl" s_server -accept 4433 -tls1_3 -groups X25519:X25519MLKEM768:P-256:SecP256r1MLKEM768 \
    -cert "$here/server.crt" -key "$here/server.key" -www > "$work/server.log" 2>&1 &
"$openssl" s_server -accept 4434 -tls1_3 -groups X25519MLKEM768 \
    -cert "$here/server.crt" -key "$here/server.key" -www > "$work/server-hybrid.log" 2>&1 &
sleep 1

cp "$flash" "$work/flash.bin"   # QEMU writes to the image
timeout 300 "$qemu" -nographic -machine esp32 -m 4M \
    -drive file="$work/flash.bin",if=mtd,format=raw \
    -nic user,model=open_eth -serial file:"$work/serial.log" -monitor none > "$work/qemu.log" 2>&1 &
qpid=$!
until grep -q "PQEMBED_RESULT" "$work/serial.log" 2>/dev/null || ! kill -0 $qpid 2>/dev/null; do
    sleep 1
done
kill $qpid 2>/dev/null

if [ ! -s "$work/serial.log" ]; then
    echo "QEMU produced no output:" >&2
    cat "$work/qemu.log" >&2
    exit 1
fi
grep -E "pqembed:|^group|^X25519|^P-256|^SecP|^esp-tls|PQEMBED_RESULT|Guru|abort" "$work/serial.log"
grep -q "PQEMBED_RESULT PASS" "$work/serial.log"
