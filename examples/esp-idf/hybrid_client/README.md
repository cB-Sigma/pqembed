# ESP-IDF example: post-quantum TLS client

An ESP32 TLS 1.3 client that makes one handshake for each of X25519,
X25519MLKEM768, P-256 and SecP256r1MLKEM768, offering only that group, then
prints how much heap and stack each one needed. Last, it connects with esp-tls
left at its defaults to a server that accepts only X25519MLKEM768, which shows
that existing esp-tls code (esp_http_client, MQTT, ...) gets the post-quantum
key exchange without changes.

CI runs this firmware in Espressif's QEMU against OpenSSL 3.5 on every push
(`test/esp-idf/run-qemu.sh`).

## Build

ESP-IDF 5.x (Mbed TLS 3.6). From this directory:

```sh
../../../scripts/make-idf-component.sh "$IDF_PATH" components
idf.py set-target esp32
idf.py build
```

The first command puts a patched copy of ESP-IDF's `mbedtls` component in
`components/`, which ESP-IDF then uses in place of its own. Run it again
(after deleting `components/mbedtls`) when you change ESP-IDF version.

`sdkconfig.defaults` turns on TLS 1.3 and the hybrid key exchange, and uses
QEMU's emulated Ethernet. For a real board, switch to Wi-Fi in
`idf.py menuconfig` > Example Connection Configuration, and set the server's
address in > pqembed hybrid client.

## Run in QEMU

The firmware expects two TLS 1.3 servers on the host using
`test/esp-idf/server.crt`: port 4433 accepting X25519, X25519MLKEM768, P-256
and SecP256r1MLKEM768, and port 4434 accepting only X25519MLKEM768.
`test/esp-idf/run-qemu.sh` starts both (OpenSSL 3.5) and boots the firmware:

```sh
cd build && python -m esptool --chip esp32 merge_bin --fill-flash-size 4MB -o flash.bin @flash_args
../../../../test/esp-idf/run-qemu.sh flash.bin "$(command -v qemu-system-xtensa)" path/to/openssl-3.5
```

Under QEMU the firmware reaches the host at 10.0.2.2.

## Output

```
group              result  peak heap  stack used    handshake
X25519             ok        31777 B      4928 B      1149 ms
X25519MLKEM768     ok        41717 B      5544 B      1027 ms
P-256              ok        31171 B      4928 B      1183 ms
SecP256r1MLKEM768  ok        41717 B      5544 B      1162 ms
esp-tls defaults   ok        41933 B      4832 B      1038 ms
PQEMBED_RESULT PASS
```

"peak heap" is everything Mbed TLS allocated for the connection, including
its 16 KB record buffers. Handshake times under QEMU are not real ESP32
timings.

The server certificate is verified against `main/test_ca.pem`, Mbed TLS's
public test CA. Real firmware uses its own CA or `esp_crt_bundle`.
