#!/bin/bash
# Interop matrix: a patched Mbed TLS against itself, Go's crypto/tls and
# OpenSSL 3.5, as client and as server, for every hybrid group each peer has.
#
#   test/interop/run.sh MBEDTLS_SRC MBEDTLS_BUILD [OPENSSL]
#
# MBEDTLS_BUILD holds programs/ssl/ssl_client2 and ssl_server2 built with
# MBEDTLS_SSL_TLS1_3_HYBRID_MLKEM. OPENSSL is an openssl 3.5+ binary
# (default: openssl on PATH; skipped if older). Go 1.24+ must be on PATH.
# A test passes only if the handshake succeeds, application data flows and
# the expected group was negotiated.
set -u

here=$(cd "$(dirname "$0")" && pwd)
src=$(cd "${1:?usage: run.sh MBEDTLS_SRC MBEDTLS_BUILD [OPENSSL]}" && pwd)
build=$(cd "${2:?usage: run.sh MBEDTLS_SRC MBEDTLS_BUILD [OPENSSL]}" && pwd)
openssl=${3:-openssl}
cli=$build/programs/ssl/ssl_client2
srv=$build/programs/ssl/ssl_server2
data=$src/framework/data_files
[ -f "$data/server5.crt" ] || data=$src/tests/data_files
work=$(mktemp -d)
trap 'kill $(jobs -p) 2>/dev/null; rm -rf "$work"' EXIT

(cd "$here/../" && go build -o "$work/gopeer" ./interop/gopeer) || exit 1

pass=0 fail=0 skip=0
ok() { echo "PASS  $*"; pass=$((pass + 1)); }
ko() { echo "FAIL  $*"; fail=$((fail + 1)); }
port() { echo $((20000 + RANDOM % 20000)); }

# start_server LOG CMD... : runs a server in the background, waits for it.
start_server() {
    local log=$1; shift
    "$@" > "$log" 2>&1 &
    spid=$!
    sleep 1
}
stop_server() { kill "$spid" 2>/dev/null; wait "$spid" 2>/dev/null; }

# group names: mbedtls  go  openssl
groups="x25519mlkem768:X25519MLKEM768:X25519MLKEM768
secp256r1mlkem768:SecP256r1MLKEM768:SecP256r1MLKEM768
secp384r1mlkem1024:-:SecP384r1MLKEM1024"

have_openssl=0
if v=$("$openssl" version 2>/dev/null) && "$openssl" list -kem-algorithms 2>/dev/null | grep -q X25519MLKEM768; then
    have_openssl=1
    echo "# $v"
else
    echo "# no OpenSSL with ML-KEM; skipping OpenSSL tests"
fi

for line in $groups; do
    IFS=: read -r m g o <<< "$line"

    # mbedtls <-> mbedtls
    p=$(port)
    start_server "$work/s.log" timeout 30 "$srv" server_port=$p force_version=tls13 groups=$m debug_level=2 \
        crt_file="$data/server5.crt" key_file="$data/server5.key"
    if timeout 20 "$cli" server_port=$p force_version=tls13 groups=$m ca_file="$data/test-ca2.crt" > "$work/c.log" 2>&1 &&
        grep -q "hybrid group: $m" "$work/s.log"; then ok "mbedtls -> mbedtls  $m"; else ko "mbedtls -> mbedtls  $m"; fi
    stop_server

    if [ "$g" != - ]; then
        p=$(port)
        start_server "$work/s.log" timeout 30 "$work/gopeer" server -group "$g" -addr 127.0.0.1:$p
        timeout 20 "$cli" server_port=$p force_version=tls13 groups=$m auth_mode=none > "$work/c.log" 2>&1
        stop_server
        if grep -q "OK server group=$g hrr=false" "$work/s.log"; then ok "mbedtls -> go       $m"; else ko "mbedtls -> go       $m"; fi

        p=$(port)
        start_server "$work/s.log" timeout 30 "$srv" server_port=$p force_version=tls13 groups=$m
        if timeout 20 "$work/gopeer" client -group "$g" -addr 127.0.0.1:$p 2>&1 | grep -q "OK client group=$g hrr=false"; then
            ok "go -> mbedtls       $m"; else ko "go -> mbedtls       $m"; fi
        stop_server
    else
        skip=$((skip + 2))
    fi

    if [ $have_openssl = 1 ]; then
        p=$(port)
        start_server "$work/s.log" timeout 30 "$openssl" s_server -accept $p -tls1_3 -groups "$o" \
            -cert "$data/server5.crt" -key "$data/server5.key" -www
        if timeout 20 "$cli" server_port=$p force_version=tls13 groups=$m ca_file="$data/test-ca2.crt" > "$work/c.log" 2>&1 &&
            grep -q "200 ok" "$work/c.log"; then ok "mbedtls -> openssl  $m"; else ko "mbedtls -> openssl  $m"; fi
        stop_server

        p=$(port)
        start_server "$work/s.log" timeout 30 "$srv" server_port=$p force_version=tls13 groups=$m
        out=$(echo "GET / HTTP/1.0" | timeout 20 "$openssl" s_client -connect 127.0.0.1:$p -tls1_3 -groups "$o" \
            -CAfile "$data/test-ca2.crt" -verify_return_error -ign_eof 2>&1)
        if echo "$out" | grep -q "Negotiated TLS1.3 group: $o" && echo "$out" | grep -q "200 OK"; then
            ok "openssl -> mbedtls  $m"; else ko "openssl -> mbedtls  $m"; fi
        stop_server
    else
        skip=$((skip + 2))
    fi
done

# HelloRetryRequest both ways, and defaults, against Go.
p=$(port)
start_server "$work/s.log" timeout 30 "$work/gopeer" server -group X25519 -addr 127.0.0.1:$p
timeout 20 "$cli" server_port=$p force_version=tls13 groups=x25519mlkem768,x25519 auth_mode=none > "$work/c.log" 2>&1
stop_server
if grep -q "OK server group=X25519 hrr=true" "$work/s.log"; then ok "HRR hybrid -> x25519 (go server)"; else ko "HRR hybrid -> x25519 (go server)"; fi

p=$(port)
start_server "$work/s.log" timeout 30 "$work/gopeer" server -group X25519MLKEM768 -addr 127.0.0.1:$p
timeout 20 "$cli" server_port=$p force_version=tls13 groups=x25519,x25519mlkem768 auth_mode=none > "$work/c.log" 2>&1
stop_server
if grep -q "OK server group=X25519MLKEM768 hrr=true" "$work/s.log"; then ok "HRR x25519 -> hybrid (go server)"; else ko "HRR x25519 -> hybrid (go server)"; fi

p=$(port)
start_server "$work/s.log" timeout 30 "$work/gopeer" server -group default -addr 127.0.0.1:$p
timeout 20 "$cli" server_port=$p force_version=tls13 auth_mode=none > "$work/c.log" 2>&1
stop_server
if grep -q "OK server group=X25519MLKEM768 hrr=false" "$work/s.log"; then ok "defaults: mbedtls client -> go"; else ko "defaults: mbedtls client -> go"; fi

p=$(port)
start_server "$work/s.log" timeout 30 "$srv" server_port=$p force_version=tls13
if timeout 20 "$work/gopeer" client -group default -addr 127.0.0.1:$p 2>&1 | grep -q "OK client group=X25519MLKEM768 hrr=false"; then
    ok "defaults: go client -> mbedtls"; else ko "defaults: go client -> mbedtls"; fi
stop_server

echo "# $pass passed, $fail failed, $skip skipped"
[ $fail = 0 ]
