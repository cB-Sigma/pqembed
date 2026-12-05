# Zephyr example: post-quantum TLS client

A Zephyr TLS 1.3 client that makes one handshake for each of X25519,
X25519MLKEM768, P-256 and SecP256r1MLKEM768, offering only that group, and
prints the peak heap Mbed TLS used. Then it opens a Zephyr TLS socket
(`IPPROTO_TLS_1_3`) with no group settings to a server that accepts only
X25519MLKEM768, which shows that existing socket code gets the post-quantum
key exchange without changes.

CI builds it with Zephyr 4.3 for `native_sim/native/64` and runs it against
OpenSSL 3.5 (`test/zephyr/run-native-sim.sh`).

## Build

In a Zephyr 4.3 workspace:

```sh
path/to/pqembed/scripts/patch-mbedtls.sh modules/crypto/mbedtls
west build -b native_sim/native/64 path/to/pqembed/examples/zephyr/hybrid_client \
    -- -DZEPHYR_EXTRA_MODULES=path/to/pqembed
```

On `native_sim` the program uses the host's sockets and connects to
127.0.0.1. `test/zephyr/run-native-sim.sh build/zephyr/zephyr.exe openssl`
starts the two servers it expects (ports 4433 and 4434, certificate
`test/esp-idf/server.crt`) and runs it. On a board, set `SERVER_ADDR` in
`src/main.c` and configure the board's network interface.

## Output

```
X25519: TLSv1.3, TLS1-3-AES-256-GCM-SHA384, server said "HTTP/1.0 200 ok"
X25519MLKEM768: TLSv1.3, TLS1-3-AES-256-GCM-SHA384, server said "HTTP/1.0 200 ok"
P-256: TLSv1.3, TLS1-3-AES-256-GCM-SHA384, server said "HTTP/1.0 200 ok"
SecP256r1MLKEM768: TLSv1.3, TLS1-3-AES-256-GCM-SHA384, server said "HTTP/1.0 200 ok"
TLS socket defaults: server said "HTTP/1.0 200 ok"
group                result  peak heap
X25519               ok        44020 B
X25519MLKEM768       ok        54071 B
P-256                ok        44020 B
SecP256r1MLKEM768    ok        54071 B
TLS socket defaults  ok
PQEMBED_RESULT PASS
```

Heap figures from a 64-bit host build are larger than on a microcontroller;
see the main README for ESP32 numbers. The server certificate is verified
against `src/test_ca.pem`, Mbed TLS's public test CA.
