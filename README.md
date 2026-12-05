# pqembed

Post-quantum TLS key exchange for Mbed TLS, the TLS stack in most
microcontroller firmware (ESP-IDF, Zephyr, Arduino, many RTOS SDKs).

pqembed adds the hybrid ML-KEM groups from
[draft-ietf-tls-ecdhe-mlkem](https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/)
to Mbed TLS's TLS 1.3 client and server:

| Group | Code point | Classical half | Post-quantum half |
|---|---|---|---|
| X25519MLKEM768 | 0x11EC | X25519 | ML-KEM-768 |
| SecP256r1MLKEM768 | 0x11EB | P-256 | ML-KEM-768 |
| SecP384r1MLKEM1024 | 0x11ED | P-384 | ML-KEM-1024 |

X25519MLKEM768 is the group that Chrome, Firefox, Safari, Cloudflare, Go and
OpenSSL 3.5 already use by default. A device with pqembed gets a
post-quantum handshake with all of them, and keeps working with servers that
don't support it.

Why it matters for devices: traffic recorded today can be decrypted once a
large quantum computer exists ("harvest now, decrypt later"). Phones and
browsers already defend against this. Devices that ship now will still be in
the field when that happens.

## Status

| Target | State |
|---|---|
| Mbed TLS 3.6 LTS (patch) | Works. Tested as below. |
| ESP-IDF 5.x (ESP32 family) | Works. Tested on an emulated ESP32 (QEMU). |
| Zephyr 4.3 (module) | Works. Tested on native_sim. 3.7 LTS ships the same Mbed TLS but is not tested yet. |
| Mbed TLS 4.x | Next |
| ML-DSA certificates | After v1 |

## How it works

- **ML-KEM** comes from [mlkem-native](https://github.com/pq-code-package/mlkem-native)
  (v2.1.0, vendored unmodified in `third_party/`), the implementation AWS-LC
  uses, with machine-checked proofs of memory safety. pqembed builds ML-KEM-768 and ML-KEM-1024
  as one file with a `pqembed_mlkem` prefix, so it can't clash with another
  copy in the same firmware.
- **Randomness** comes from Mbed TLS (`psa_generate_random`), so on a device it
  is the same hardware RNG the rest of TLS uses.
- **Memory**: ML-KEM's large temporaries go through `mbedtls_calloc`, not the
  stack, because embedded task stacks are small. The decapsulation key lives on
  the heap only between ClientHello and ServerHello, and is zeroized when freed.
- **The classical half** reuses Mbed TLS's own ECDH code, so hardware ECC
  acceleration still applies. The ML-KEM secret is joined in the key schedule.
- **The patch** is a normal Mbed TLS feature: the option
  `MBEDTLS_SSL_TLS1_3_HYBRID_MLKEM`, new code in `library/ssl_tls13_hybrid.c`,
  and small hooks in the TLS 1.3 client, server and key schedule. With the
  option off, the library behaves exactly as before. The patch files keep Mbed
  TLS's licence so the work can go upstream.

With the option on, Mbed TLS offers X25519MLKEM768 first by default. A server
that doesn't support it answers with a HelloRetryRequest and the handshake
falls back to X25519, at the cost of one round trip.

## Cost on an ESP32

Measured on ESP-IDF 5.5.6 with the example in `examples/esp-idf/hybrid_client`,
same firmware with the option on and off:

| | X25519 | X25519MLKEM768 | Difference |
|---|---|---|---|
| Peak heap per connection | 31.8 KB | 41.7 KB | +9.7 KB, during the handshake only |
| Task stack for the handshake | 4.8 KB | 5.4 KB | +0.6 KB |
| Flash, `-Os` | | | +15.8 KB |
| Flash, `-Og` (ESP-IDF default) | | | +18.2 KB |

Handshakes with certificate verification. Peak heap includes Mbed TLS's
16 KB record buffers. ML-KEM's own memory is freed as soon as the handshake has
its shared secret.

## Use with ESP-IDF 5.x

```sh
cd your-project
path/to/pqembed/scripts/make-idf-component.sh "$IDF_PATH" components
```

This copies ESP-IDF's own `mbedtls` component into your project's
`components/`, patches it, and adds a menuconfig option. ESP-IDF uses a project
component in place of its own with the same name, so nothing in ESP-IDF
changes. Then enable TLS 1.3, which ESP-IDF leaves off by default:

```
CONFIG_MBEDTLS_SSL_PROTO_TLS1_3=y
CONFIG_MBEDTLS_SSL_TLS1_3_HYBRID_MLKEM=y
```

(menuconfig: Component config > mbedTLS > TLS 1.3 related configurations.)
esp-tls, and so esp_http_client and MQTT, then offer X25519MLKEM768 first with
no code changes: CI checks this by connecting with an unconfigured esp-tls to a
server that accepts nothing else. See `examples/esp-idf/hybrid_client` for a complete project.

## Use with Zephyr

For Zephyr releases that use Mbed TLS 3.6 (4.3, and 3.7 LTS). Add pqembed to
your west manifest (or pass it with `-DZEPHYR_EXTRA_MODULES=path/to/pqembed`),
patch the workspace's Mbed TLS once:

```sh
path/to/pqembed/scripts/patch-mbedtls.sh modules/crypto/mbedtls
```

and enable it in `prj.conf`, next to TLS 1.3:

```
CONFIG_MBEDTLS_SSL_PROTO_TLS1_3=y
CONFIG_MBEDTLS_SSL_TLS1_3_KEY_EXCHANGE_MODE_EPHEMERAL_ENABLED=y
CONFIG_PQEMBED_TLS_HYBRID_MLKEM=y
```

Zephyr's TLS sockets (`IPPROTO_TLS_1_3`) then offer X25519MLKEM768 first with
no code changes; CI checks this against a server that accepts nothing else.
If the module is enabled but Mbed TLS is not patched, the build stops and says
which command to run. See `examples/zephyr/hybrid_client`.

## Use with Mbed TLS 3.6

```sh
git clone --depth 1 --branch v3.6.8 --recurse-submodules https://github.com/Mbed-TLS/mbedtls.git
git clone https://github.com/cB-Sigma/pqembed.git
pqembed/scripts/patch-mbedtls.sh mbedtls
python3 mbedtls/scripts/config.py -f mbedtls/include/mbedtls/mbedtls_config.h set MBEDTLS_SSL_TLS1_3_HYBRID_MLKEM
```

Then build Mbed TLS as usual (CMake or make). The option needs
`MBEDTLS_SSL_PROTO_TLS1_3`, an ephemeral TLS 1.3 key exchange mode and
`PSA_WANT_ALG_ECDH`.

To choose groups yourself, list them with `mbedtls_ssl_conf_groups()`:

```c
static const uint16_t groups[] = {
    MBEDTLS_SSL_IANA_TLS_GROUP_X25519MLKEM768,
    MBEDTLS_SSL_IANA_TLS_GROUP_X25519,
    MBEDTLS_SSL_IANA_TLS_GROUP_SECP256R1,
    MBEDTLS_SSL_IANA_TLS_GROUP_NONE
};
mbedtls_ssl_conf_groups(&conf, groups);
```

`scripts/patch-mbedtls.sh` is safe to run twice. It refuses Mbed TLS versions
it has no patch for.

## Testing

Every push runs, in CI:

- **ML-KEM**: 200 random keys per parameter set checked byte for byte against
  Go's `crypto/mlkem`: key generation, encapsulation both ways, implicit
  rejection, and refusal of invalid encapsulation keys. Built with gcc and
  clang at `-Werror`.
- **Mbed TLS's own test suites**, all of them, with the option on and off,
  built with CMake and make at `-Werror`.
- **Mbed TLS's `ssl-opt.sh`**, with 16 new tests: every group, HelloRetryRequest
  in both directions, and OpenSSL 3.5 as client and server.
- **ESP32**: the example firmware is built with ESP-IDF 5.5 and run in
  Espressif's QEMU, where it completes verified handshakes with OpenSSL 3.5
  for X25519, X25519MLKEM768, P-256 and SecP256r1MLKEM768, and connects with
  default esp-tls settings to a server that accepts only X25519MLKEM768.
- **Zephyr**: the example is built with Zephyr 4.3 for native_sim and makes
  the same handshakes, plus a default Zephyr TLS socket against a server that
  accepts only X25519MLKEM768.
- **Interop** (`test/interop/run.sh`): patched Mbed TLS as client and as server
  against Go's `crypto/tls` and OpenSSL 3.5, for every group each supports,
  plus HelloRetryRequest and default settings. A test passes only if the
  expected group was negotiated and application data went through.

## Layout

```
include/pqembed/mlkem.h      ML-KEM API (fixed sizes, caller-supplied randomness)
src/                         the mlkem-native build and its configuration
third_party/mlkem-native/    mlkem-native v2.1.0, unmodified
mbedtls/3.6/pqembed.patch    the Mbed TLS 3.6 patch
mbedtls/3rdparty/            how Mbed TLS builds pqembed (CMake and make)
scripts/patch-mbedtls.sh     applies the patch and copies pqembed into the tree
scripts/make-idf-component.sh  makes the ESP-IDF mbedtls component
examples/esp-idf/            ESP32 example
examples/zephyr/             Zephyr example
zephyr/                      Zephyr module (module.yml, CMake, Kconfig)
test/                        cross-checks, interop and QEMU tests
```

## Licence

pqembed is dual-licensed under [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT),
at your option. The Mbed TLS patch is under Mbed TLS's own licence
(Apache-2.0 OR GPL-2.0-or-later). mlkem-native is Apache-2.0 OR ISC OR MIT.
