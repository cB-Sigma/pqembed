/*
 * pqembed example: a TLS 1.3 client on ESP-IDF that uses the hybrid
 * post-quantum key exchange X25519MLKEM768.
 *
 * It makes one handshake per key exchange group, offering only that group,
 * so a successful handshake proves the group was used. For each it prints
 * the peak heap Mbed TLS held and the stack the handshake used, so the cost
 * of the post-quantum half can be read directly against plain X25519.
 *
 * Then it connects with esp-tls, unconfigured, to a server that accepts only
 * X25519MLKEM768: esp-tls (and so esp_http_client, MQTT, ...) gets the
 * post-quantum key exchange with no code changes.
 *
 * The server's certificate is checked against main/test_ca.pem, Mbed TLS's
 * public test CA. Real firmware uses its own CA or esp_crt_bundle.
 *
 * Copyright The pqembed authors
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "esp_event.h"
#include "esp_tls.h"
#include "esp_log.h"
#include "esp_netif.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "nvs_flash.h"
#include "protocol_examples_common.h"

#include "mbedtls/net_sockets.h"
#include "mbedtls/platform.h"
#include "mbedtls/psa_util.h"
#include "mbedtls/ssl.h"
#include "mbedtls/x509_crt.h"
#include "psa/crypto.h"

#ifndef MBEDTLS_SSL_TLS1_3_HYBRID_MLKEM
#error "Enable CONFIG_MBEDTLS_SSL_TLS1_3_HYBRID_MLKEM (pqembed's mbedtls component)"
#endif

static const char *TAG = "pqembed";

#define HANDSHAKE_STACK 16384
#define SERVER_NAME "localhost" /* the test certificate's name */

extern const char test_ca_start[] asm("_binary_test_ca_pem_start");
extern const char test_ca_end[] asm("_binary_test_ca_pem_end");

/* ---- heap accounting: every Mbed TLS (and ML-KEM) allocation ----------- */

typedef union {
    size_t size;
    max_align_t align;
} alloc_header;

static size_t heap_now, heap_peak;

static void *counting_calloc(size_t n, size_t size)
{
    if (size != 0 && n > (SIZE_MAX - sizeof(alloc_header)) / size) {
        return NULL;
    }
    size_t bytes = n * size;
    alloc_header *h = calloc(1, sizeof(*h) + bytes);
    if (h == NULL) {
        return NULL;
    }
    h->size = bytes;
    heap_now += bytes;
    if (heap_now > heap_peak) {
        heap_peak = heap_now;
    }
    return h + 1;
}

static void counting_free(void *p)
{
    if (p == NULL) {
        return;
    }
    alloc_header *h = (alloc_header *) p - 1;
    heap_now -= h->size;
    free(h);
}

/* ---- one handshake ------------------------------------------------------ */

typedef struct {
    uint16_t group; /* 0: esp-tls with default settings */
    const char *name;
    int ret;
    size_t heap_peak;
    size_t stack_used;
    int64_t usec;
    TaskHandle_t parent;
} job;

static int handshake(job *j)
{
    mbedtls_net_context net;
    mbedtls_ssl_context ssl;
    mbedtls_ssl_config conf;
    mbedtls_x509_crt ca;
    const uint16_t groups[] = { j->group, MBEDTLS_SSL_IANA_TLS_GROUP_NONE };
    char port[8];
    unsigned char buf[256];
    int ret;

    snprintf(port, sizeof(port), "%d", CONFIG_PQ_SERVER_PORT);
    mbedtls_net_init(&net);
    mbedtls_ssl_init(&ssl);
    mbedtls_ssl_config_init(&conf);
    mbedtls_x509_crt_init(&ca);

    /* EMBED_TXTFILES adds the terminating NUL that PEM parsing needs. */
    ret = mbedtls_x509_crt_parse(&ca, (const unsigned char *) test_ca_start,
                                 (size_t) (test_ca_end - test_ca_start));
    if (ret != 0) {
        goto done;
    }
    ret = mbedtls_ssl_config_defaults(&conf, MBEDTLS_SSL_IS_CLIENT,
                                      MBEDTLS_SSL_TRANSPORT_STREAM,
                                      MBEDTLS_SSL_PRESET_DEFAULT);
    if (ret != 0) {
        goto done;
    }
    mbedtls_ssl_conf_min_tls_version(&conf, MBEDTLS_SSL_VERSION_TLS1_3);
    mbedtls_ssl_conf_max_tls_version(&conf, MBEDTLS_SSL_VERSION_TLS1_3);
    mbedtls_ssl_conf_authmode(&conf, MBEDTLS_SSL_VERIFY_REQUIRED);
    mbedtls_ssl_conf_ca_chain(&conf, &ca, NULL);
    mbedtls_ssl_conf_rng(&conf, mbedtls_psa_get_random, MBEDTLS_PSA_RANDOM_STATE);
    mbedtls_ssl_conf_groups(&conf, groups);
    if ((ret = mbedtls_ssl_setup(&ssl, &conf)) != 0 ||
        (ret = mbedtls_ssl_set_hostname(&ssl, SERVER_NAME)) != 0) {
        goto done;
    }

    ret = mbedtls_net_connect(&net, CONFIG_PQ_SERVER_HOST, port, MBEDTLS_NET_PROTO_TCP);
    if (ret != 0) {
        goto done;
    }
    mbedtls_ssl_set_bio(&ssl, &net, mbedtls_net_send, mbedtls_net_recv, NULL);

    int64_t t0 = esp_timer_get_time();
    while ((ret = mbedtls_ssl_handshake(&ssl)) != 0) {
        if (ret != MBEDTLS_ERR_SSL_WANT_READ && ret != MBEDTLS_ERR_SSL_WANT_WRITE) {
            goto done;
        }
    }
    j->usec = esp_timer_get_time() - t0;

    const char *req = "GET / HTTP/1.0\r\n\r\n";
    ret = mbedtls_ssl_write(&ssl, (const unsigned char *) req, strlen(req));
    if (ret < 0) {
        goto done;
    }
    do {
        ret = mbedtls_ssl_read(&ssl, buf, sizeof(buf) - 1);
    } while (ret == MBEDTLS_ERR_SSL_WANT_READ ||
             ret == MBEDTLS_ERR_SSL_RECEIVED_NEW_SESSION_TICKET);
    if (ret <= 0) {
        ret = ret == 0 ? -1 : ret;
        goto done;
    }
    buf[ret] = '\0';
    char *eol = strpbrk((char *) buf, "\r\n");
    if (eol != NULL) {
        *eol = '\0';
    }
    ESP_LOGI(TAG, "%s: %s, %s, server said \"%s\"", j->name,
             mbedtls_ssl_get_version(&ssl), mbedtls_ssl_get_ciphersuite(&ssl), buf);
    mbedtls_ssl_close_notify(&ssl);
    ret = 0;

done:
    mbedtls_ssl_free(&ssl);
    mbedtls_ssl_config_free(&conf);
    mbedtls_x509_crt_free(&ca);
    mbedtls_net_free(&net);
    return ret;
}

/* esp-tls exactly as an application would use it: no group or version
 * settings. The server only accepts X25519MLKEM768. */
static int esp_tls_default(job *j)
{
    esp_tls_cfg_t cfg = {
        .cacert_buf = (const unsigned char *) test_ca_start,
        .cacert_bytes = (unsigned int) (test_ca_end - test_ca_start),
        .common_name = SERVER_NAME,
        .timeout_ms = 20000,
    };
    esp_tls_t *tls = esp_tls_init();
    char buf[128];
    int ret = -1;

    if (tls == NULL) {
        return -1;
    }
    int64_t t0 = esp_timer_get_time();
    if (esp_tls_conn_new_sync(CONFIG_PQ_SERVER_HOST, strlen(CONFIG_PQ_SERVER_HOST),
                              CONFIG_PQ_SERVER_PORT_HYBRID_ONLY, &cfg, tls) != 1) {
        goto done;
    }
    j->usec = esp_timer_get_time() - t0;

    const char *req = "GET / HTTP/1.0\r\n\r\n";
    if (esp_tls_conn_write(tls, req, strlen(req)) < 0) {
        goto done;
    }
    int n;
    do {
        n = esp_tls_conn_read(tls, buf, sizeof(buf) - 1);
    } while (n == ESP_TLS_ERR_SSL_WANT_READ);
    if (n <= 0) {
        goto done;
    }
    buf[n] = '\0';
    char *eol = strpbrk(buf, "\r\n");
    if (eol != NULL) {
        *eol = '\0';
    }
    ESP_LOGI(TAG, "%s: server said \"%s\"", j->name, buf);
    ret = 0;

done:
    esp_tls_conn_destroy(tls);
    return ret;
}

static void handshake_task(void *arg)
{
    job *j = arg;

    heap_now = 0;
    heap_peak = 0;
    j->ret = j->group != 0 ? handshake(j) : esp_tls_default(j);
    j->heap_peak = heap_peak;
    j->stack_used = HANDSHAKE_STACK - uxTaskGetStackHighWaterMark(NULL) * sizeof(StackType_t);
    xTaskNotifyGive(j->parent);
    vTaskDelete(NULL);
}

static void run(job *j)
{
    j->parent = xTaskGetCurrentTaskHandle();
    /* A fresh task per handshake, so its stack high-water mark is its own. */
    xTaskCreate(handshake_task, "handshake", HANDSHAKE_STACK, j, 5, NULL);
    ulTaskNotifyTake(pdTRUE, portMAX_DELAY);
}

void app_main(void)
{
    ESP_ERROR_CHECK(nvs_flash_init());
    ESP_ERROR_CHECK(esp_netif_init());
    ESP_ERROR_CHECK(esp_event_loop_create_default());
    ESP_ERROR_CHECK(example_connect());

    mbedtls_platform_set_calloc_free(counting_calloc, counting_free);
    if (psa_crypto_init() != PSA_SUCCESS) {
        ESP_LOGE(TAG, "psa_crypto_init failed");
        return;
    }

    job jobs[] = {
        { .group = MBEDTLS_SSL_IANA_TLS_GROUP_X25519, .name = "X25519" },
        { .group = MBEDTLS_SSL_IANA_TLS_GROUP_X25519MLKEM768, .name = "X25519MLKEM768" },
        { .group = MBEDTLS_SSL_IANA_TLS_GROUP_SECP256R1, .name = "P-256" },
        { .group = MBEDTLS_SSL_IANA_TLS_GROUP_SECP256R1MLKEM768, .name = "SecP256r1MLKEM768" },
        { .group = 0, .name = "esp-tls defaults" },
    };
    int failed = 0;

    for (size_t i = 0; i < sizeof(jobs) / sizeof(jobs[0]); i++) {
        run(&jobs[i]);
        if (jobs[i].ret != 0) {
            failed++;
            ESP_LOGE(TAG, "%s: handshake failed: -0x%04x", jobs[i].name,
                     (unsigned) -jobs[i].ret);
        }
    }

    printf("\n%-18s %-6s %10s %11s %12s\n", "group", "result", "peak heap", "stack used",
           "handshake");
    for (size_t i = 0; i < sizeof(jobs) / sizeof(jobs[0]); i++) {
        printf("%-18s %-6s %8u B %9u B %9lld ms\n", jobs[i].name,
               jobs[i].ret == 0 ? "ok" : "FAIL", (unsigned) jobs[i].heap_peak,
               (unsigned) jobs[i].stack_used, (long long) (jobs[i].usec / 1000));
    }
    printf("PQEMBED_RESULT %s\n", failed == 0 ? "PASS" : "FAIL");
}
