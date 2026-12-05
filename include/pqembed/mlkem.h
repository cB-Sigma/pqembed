/*
 * pqembed: ML-KEM (FIPS 203) for embedded TLS.
 *
 * A small, fixed API over mlkem-native. Randomness is always passed in by
 * the caller (the TLS stack's RNG), so this file needs no randombytes().
 *
 * Copyright The pqembed authors
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 */
#ifndef PQEMBED_MLKEM_H
#define PQEMBED_MLKEM_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define PQEMBED_MLKEM_SHARED_SECRET_BYTES 32
#define PQEMBED_MLKEM_KEYGEN_COINS_BYTES  64
#define PQEMBED_MLKEM_ENCAPS_COINS_BYTES  32

#define PQEMBED_MLKEM768_ENCAPS_KEY_BYTES  1184
#define PQEMBED_MLKEM768_DECAPS_KEY_BYTES  2400
#define PQEMBED_MLKEM768_CIPHERTEXT_BYTES  1088

#define PQEMBED_MLKEM1024_ENCAPS_KEY_BYTES 1568
#define PQEMBED_MLKEM1024_DECAPS_KEY_BYTES 3168
#define PQEMBED_MLKEM1024_CIPHERTEXT_BYTES 1568

/* All functions return 0 on success and a negative value on failure
 * (invalid key, allocation failure). On failure, outputs are zeroized. */

int pqembed_mlkem768_keypair(uint8_t ek[PQEMBED_MLKEM768_ENCAPS_KEY_BYTES],
                             uint8_t dk[PQEMBED_MLKEM768_DECAPS_KEY_BYTES],
                             const uint8_t coins[PQEMBED_MLKEM_KEYGEN_COINS_BYTES]);

/* Checks ek (FIPS 203 section 7.2 modulus check) before encapsulating. */
int pqembed_mlkem768_encaps(uint8_t ct[PQEMBED_MLKEM768_CIPHERTEXT_BYTES],
                            uint8_t ss[PQEMBED_MLKEM_SHARED_SECRET_BYTES],
                            const uint8_t ek[PQEMBED_MLKEM768_ENCAPS_KEY_BYTES],
                            const uint8_t coins[PQEMBED_MLKEM_ENCAPS_COINS_BYTES]);

/* Implicit rejection: a malformed ciphertext yields a pseudorandom secret,
 * so the handshake fails later at Finished, as FIPS 203 intends. */
int pqembed_mlkem768_decaps(uint8_t ss[PQEMBED_MLKEM_SHARED_SECRET_BYTES],
                            const uint8_t ct[PQEMBED_MLKEM768_CIPHERTEXT_BYTES],
                            const uint8_t dk[PQEMBED_MLKEM768_DECAPS_KEY_BYTES]);

int pqembed_mlkem1024_keypair(uint8_t ek[PQEMBED_MLKEM1024_ENCAPS_KEY_BYTES],
                              uint8_t dk[PQEMBED_MLKEM1024_DECAPS_KEY_BYTES],
                              const uint8_t coins[PQEMBED_MLKEM_KEYGEN_COINS_BYTES]);
int pqembed_mlkem1024_encaps(uint8_t ct[PQEMBED_MLKEM1024_CIPHERTEXT_BYTES],
                             uint8_t ss[PQEMBED_MLKEM_SHARED_SECRET_BYTES],
                             const uint8_t ek[PQEMBED_MLKEM1024_ENCAPS_KEY_BYTES],
                             const uint8_t coins[PQEMBED_MLKEM_ENCAPS_COINS_BYTES]);
int pqembed_mlkem1024_decaps(uint8_t ss[PQEMBED_MLKEM_SHARED_SECRET_BYTES],
                             const uint8_t ct[PQEMBED_MLKEM1024_CIPHERTEXT_BYTES],
                             const uint8_t dk[PQEMBED_MLKEM1024_DECAPS_KEY_BYTES]);

/* Memory for ML-KEM temporaries comes from these (32-byte aligned on top of
 * the configured calloc). Set them once at start-up to route allocations to
 * your heap, e.g. mbedtls_calloc/mbedtls_free. NULL restores calloc/free. */
void pqembed_mlkem_set_allocator(void *(*calloc_fn)(size_t, size_t),
                                 void (*free_fn)(void *));

#ifdef __cplusplus
}
#endif

#endif /* PQEMBED_MLKEM_H */
