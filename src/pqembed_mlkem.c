/*
 * pqembed: ML-KEM-768 and ML-KEM-1024 from mlkem-native, built as a single
 * translation unit ("monobuild") with a pqembed_mlkem namespace, so nothing
 * clashes with another copy of mlkem-native or with liboqs in the same image.
 *
 * Copyright The pqembed authors
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 */
#include <stdlib.h>
#include <string.h>

#include "pqembed/mlkem.h"

/* ---- allocator --------------------------------------------------------- */

/* Also declared in pqembed_mlkem_config.h, which mlkem-native includes. */
void *pqembed_mlkem_alloc(size_t n);
void pqembed_mlkem_free(void *p);

static void *(*pqembed_calloc)(size_t, size_t) = NULL;
static void (*pqembed_free)(void *) = NULL;

void pqembed_mlkem_set_allocator(void *(*calloc_fn)(size_t, size_t),
                                 void (*free_fn)(void *))
{
    pqembed_calloc = calloc_fn;
    pqembed_free = free_fn;
}

#define PQEMBED_ALIGN 32

/* Over-allocates by PQEMBED_ALIGN + a pointer, and keeps the original
 * pointer just below the aligned block so pqembed_mlkem_free can find it.
 * mlkem-native zeroizes every buffer before it frees it. */
void *pqembed_mlkem_alloc(size_t n)
{
    size_t total = n + PQEMBED_ALIGN + sizeof(void *);
    unsigned char *raw;
    uintptr_t aligned;

    if (total < n) {
        return NULL;
    }
    raw = pqembed_calloc != NULL ? pqembed_calloc(1, total) : calloc(1, total);
    if (raw == NULL) {
        return NULL;
    }
    aligned = ((uintptr_t) raw + sizeof(void *) + PQEMBED_ALIGN - 1) &
              ~(uintptr_t) (PQEMBED_ALIGN - 1);
    memcpy((unsigned char *) aligned - sizeof(void *), &raw, sizeof(void *));
    return (void *) aligned;
}

void pqembed_mlkem_free(void *p)
{
    void *raw;

    if (p == NULL) {
        return;
    }
    memcpy(&raw, (unsigned char *) p - sizeof(void *), sizeof(void *));
    if (pqembed_free != NULL) {
        pqembed_free(raw);
    } else {
        free(raw);
    }
}

/* ---- mlkem-native, two parameter sets in one translation unit --------- */

#define MLK_CONFIG_FILE "pqembed_mlkem_config.h"

#define MLK_CONFIG_MULTILEVEL_WITH_SHARED
#define MLK_CONFIG_MONOBUILD_KEEP_SHARED_HEADERS
#define MLK_CONFIG_PARAMETER_SET 768
#include "mlkem_native.c"
#undef MLK_CONFIG_PARAMETER_SET
#undef MLK_CONFIG_MULTILEVEL_WITH_SHARED

#define MLK_CONFIG_MULTILEVEL_NO_SHARED
#undef MLK_CONFIG_MONOBUILD_KEEP_SHARED_HEADERS
#define MLK_CONFIG_PARAMETER_SET 1024
#include "mlkem_native.c"
#undef MLK_CONFIG_PARAMETER_SET
#undef MLK_CONFIG_MULTILEVEL_NO_SHARED

/* The public API of both instances. */
#define MLK_CONFIG_PARAMETER_SET 768
#include "mlkem_native.h"
#undef MLK_CONFIG_PARAMETER_SET
#undef MLK_H
#define MLK_CONFIG_PARAMETER_SET 1024
#include "mlkem_native.h"
#undef MLK_CONFIG_PARAMETER_SET

/* ---- pqembed API ------------------------------------------------------- */

static int pqembed_result(int rc)
{
    return rc == 0 ? 0 : -1;
}

int pqembed_mlkem768_keypair(uint8_t ek[PQEMBED_MLKEM768_ENCAPS_KEY_BYTES],
                             uint8_t dk[PQEMBED_MLKEM768_DECAPS_KEY_BYTES],
                             const uint8_t coins[PQEMBED_MLKEM_KEYGEN_COINS_BYTES])
{
    return pqembed_result(pqembed_mlkem768_keypair_derand(ek, dk, coins));
}

int pqembed_mlkem768_encaps(uint8_t ct[PQEMBED_MLKEM768_CIPHERTEXT_BYTES],
                            uint8_t ss[PQEMBED_MLKEM_SHARED_SECRET_BYTES],
                            const uint8_t ek[PQEMBED_MLKEM768_ENCAPS_KEY_BYTES],
                            const uint8_t coins[PQEMBED_MLKEM_ENCAPS_COINS_BYTES])
{
    return pqembed_result(pqembed_mlkem768_enc_derand(ct, ss, ek, coins));
}

int pqembed_mlkem768_decaps(uint8_t ss[PQEMBED_MLKEM_SHARED_SECRET_BYTES],
                            const uint8_t ct[PQEMBED_MLKEM768_CIPHERTEXT_BYTES],
                            const uint8_t dk[PQEMBED_MLKEM768_DECAPS_KEY_BYTES])
{
    return pqembed_result(pqembed_mlkem768_dec(ss, ct, dk));
}

int pqembed_mlkem1024_keypair(uint8_t ek[PQEMBED_MLKEM1024_ENCAPS_KEY_BYTES],
                              uint8_t dk[PQEMBED_MLKEM1024_DECAPS_KEY_BYTES],
                              const uint8_t coins[PQEMBED_MLKEM_KEYGEN_COINS_BYTES])
{
    return pqembed_result(pqembed_mlkem1024_keypair_derand(ek, dk, coins));
}

int pqembed_mlkem1024_encaps(uint8_t ct[PQEMBED_MLKEM1024_CIPHERTEXT_BYTES],
                             uint8_t ss[PQEMBED_MLKEM_SHARED_SECRET_BYTES],
                             const uint8_t ek[PQEMBED_MLKEM1024_ENCAPS_KEY_BYTES],
                             const uint8_t coins[PQEMBED_MLKEM_ENCAPS_COINS_BYTES])
{
    return pqembed_result(pqembed_mlkem1024_enc_derand(ct, ss, ek, coins));
}

int pqembed_mlkem1024_decaps(uint8_t ss[PQEMBED_MLKEM_SHARED_SECRET_BYTES],
                             const uint8_t ct[PQEMBED_MLKEM1024_CIPHERTEXT_BYTES],
                             const uint8_t dk[PQEMBED_MLKEM1024_DECAPS_KEY_BYTES])
{
    return pqembed_result(pqembed_mlkem1024_dec(ss, ct, dk));
}
