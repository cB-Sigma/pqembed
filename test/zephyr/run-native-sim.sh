#!/bin/bash
# Runs examples/zephyr/hybrid_client, built for native_sim/native/64, against
# two OpenSSL 3.5 servers on this machine (the same ones as the ESP32 test):
# port 4433 with X25519, X25519MLKEM768, P-256 and SecP256r1MLKEM768, port
# 4434 with X25519MLKEM768 only.
#
#   test/zephyr/run-native-sim.sh build/zephyr/zephyr.exe OPENSSL
#
# Passes if the program prints "PQEMBED_RESULT PASS".
set -u

exe=${1:?usage: run-native-sim.sh ZEPHYR_EXE OPENSSL}
openssl=${2:?usage: run-native-sim.sh ZEPHYR_EXE OPENSSL}
certs=$(cd "$(dirname "$0")/../esp-idf" && pwd)
work=$(mktemp -d)
trap 'kill $(jobs -p) 2>/dev/null; rm -rf "$work"' EXIT

"$openssl" s_server -accept 4433 -tls1_3 -groups X25519:X25519MLKEM768:P-256:SecP256r1MLKEM768 \
    -cert "$certs/server.crt" -key "$certs/server.key" -www > "$work/server.log" 2>&1 &
"$openssl" s_server -accept 4434 -tls1_3 -groups X25519MLKEM768 \
    -cert "$certs/server.crt" -key "$certs/server.key" -www > "$work/server-hybrid.log" 2>&1 &
sleep 1

timeout 120 "$exe" -stop_at=60 > "$work/out.log" 2>&1
grep -vE '^\s*$' "$work/out.log"
grep -q "PQEMBED_RESULT PASS" "$work/out.log"
