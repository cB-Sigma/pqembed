/*
 * pqembed example: a Zephyr TLS 1.3 client that uses the hybrid
 * post-quantum key exchange X25519MLKEM768.
 *
 * One handshake per key exchange group, offering only that group, so a
 * successful handshake proves the group was used; the peak heap Mbed TLS
 * held is printed for each. Then a Zephyr TLS socket (IPPROTO_TLS_1_3),
 * with no group settings, connects to a server that accepts only
 * X25519MLKEM768: existing socket code gets the post-quantum key exchange
 * without changes.
 *
 * Certificates are checked against src/test_ca.pem, Mbed TLS's public test
 * CA; the servers use test/esp-idf/server.crt.
 *
 * Copyright The pqembed authors
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 */
#include <stdio.h>
#include <string.h>

#include <zephyr/kernel.h>
#include <zephyr/net/socket.h>
#include <zephyr/net/tls_credentials.h>

#include <mbedtls/platform.h>
#include <mbedtls/psa_util.h>
#include <mbedtls/ssl.h>
#include <mbedtls/x509_crt.h>
#include <psa/crypto.h>

#ifndef MBEDTLS_SSL_TLS1_3_HYBRID_MLKEM
#error "Enable CONFIG_PQEMBED_TLS_HYBRID_MLKEM"
#endif

#define SERVER_ADDR "127.0.0.1"
#define SERVER_PORT 4433             /* X25519, X25519MLKEM768, P-256, SecP256r1MLKEM768 */
#define SERVER_PORT_HYBRID_ONLY 4434 /* X25519MLKEM768 only */
#define SERVER_NAME "localhost"
#define CA_TAG 1

static const unsigned char test_ca[] = {
#include "test_ca.pem.inc"
	0x00 /* PEM parsing needs the terminating NUL */
};

/* ---- heap accounting: every Mbed TLS (and ML-KEM) allocation ----------- */

typedef union {
	size_t size;
	long long align_ll;
	long double align_ld;
	void *align_p;
} alloc_header;

static size_t heap_now, heap_peak;

static void *counting_calloc(size_t n, size_t size)
{
	if (size != 0 && n > (SIZE_MAX - sizeof(alloc_header)) / size) {
		return NULL;
	}
	size_t bytes = n * size;
	alloc_header *h = k_calloc(1, sizeof(*h) + bytes);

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
	alloc_header *h = (alloc_header *)p - 1;

	heap_now -= h->size;
	k_free(h);
}

/* ---- helpers ------------------------------------------------------------ */

static int tcp_connect(int proto, int port)
{
	struct sockaddr_in addr = {
		.sin_family = AF_INET,
		.sin_port = htons(port),
	};
	int fd = zsock_socket(AF_INET, SOCK_STREAM, proto);

	if (fd < 0) {
		return -errno;
	}
	zsock_inet_pton(AF_INET, SERVER_ADDR, &addr.sin_addr);
	if (proto == IPPROTO_TLS_1_3) {
		sec_tag_t tags[] = { CA_TAG };

		zsock_setsockopt(fd, SOL_TLS, TLS_SEC_TAG_LIST, tags, sizeof(tags));
		zsock_setsockopt(fd, SOL_TLS, TLS_HOSTNAME, SERVER_NAME, sizeof(SERVER_NAME));
	}
	if (zsock_connect(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
		int err = -errno;

		zsock_close(fd);
		return err;
	}
	return fd;
}

static int bio_send(void *ctx, const unsigned char *buf, size_t len)
{
	ssize_t n = zsock_send(*(int *)ctx, buf, len, 0);

	return n < 0 ? MBEDTLS_ERR_SSL_INTERNAL_ERROR : (int)n;
}

static int bio_recv(void *ctx, unsigned char *buf, size_t len)
{
	ssize_t n = zsock_recv(*(int *)ctx, buf, len, 0);

	return n < 0 ? MBEDTLS_ERR_SSL_INTERNAL_ERROR : (int)n;
}

static void first_line(char *s)
{
	char *eol = strpbrk(s, "\r\n");

	if (eol != NULL) {
		*eol = '\0';
	}
}

/* ---- one handshake with Mbed TLS directly, one group offered ----------- */

static int handshake(uint16_t group, const char *name)
{
	mbedtls_ssl_context ssl;
	mbedtls_ssl_config conf;
	mbedtls_x509_crt ca;
	const uint16_t groups[] = { group, MBEDTLS_SSL_IANA_TLS_GROUP_NONE };
	unsigned char buf[256];
	int fd = -1;
	int ret;

	mbedtls_ssl_init(&ssl);
	mbedtls_ssl_config_init(&conf);
	mbedtls_x509_crt_init(&ca);

	ret = mbedtls_x509_crt_parse(&ca, test_ca, sizeof(test_ca));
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
	ret = mbedtls_ssl_setup(&ssl, &conf);
	if (ret == 0) {
		ret = mbedtls_ssl_set_hostname(&ssl, SERVER_NAME);
	}
	if (ret != 0) {
		goto done;
	}

	fd = tcp_connect(IPPROTO_TCP, SERVER_PORT);
	if (fd < 0) {
		ret = fd;
		goto done;
	}
	mbedtls_ssl_set_bio(&ssl, &fd, bio_send, bio_recv, NULL);

	while ((ret = mbedtls_ssl_handshake(&ssl)) != 0) {
		if (ret != MBEDTLS_ERR_SSL_WANT_READ && ret != MBEDTLS_ERR_SSL_WANT_WRITE) {
			goto done;
		}
	}
	const char *req = "GET / HTTP/1.0\r\n\r\n";

	ret = mbedtls_ssl_write(&ssl, (const unsigned char *)req, strlen(req));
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
	first_line((char *)buf);
	printk("%s: %s, %s, server said \"%s\"\n", name, mbedtls_ssl_get_version(&ssl),
	       mbedtls_ssl_get_ciphersuite(&ssl), buf);
	mbedtls_ssl_close_notify(&ssl);
	ret = 0;

done:
	mbedtls_ssl_free(&ssl);
	mbedtls_ssl_config_free(&conf);
	mbedtls_x509_crt_free(&ca);
	if (fd >= 0) {
		zsock_close(fd);
	}
	return ret;
}

/* ---- a Zephyr TLS socket with default settings ------------------------- */

static int tls_socket_default(void)
{
	char buf[128];
	int fd = tcp_connect(IPPROTO_TLS_1_3, SERVER_PORT_HYBRID_ONLY);
	int ret = -1;

	if (fd < 0) {
		return fd;
	}
	const char *req = "GET / HTTP/1.0\r\n\r\n";

	if (zsock_send(fd, req, strlen(req), 0) < 0) {
		goto done;
	}
	ssize_t n = zsock_recv(fd, buf, sizeof(buf) - 1, 0);

	if (n <= 0) {
		goto done;
	}
	buf[n] = '\0';
	first_line(buf);
	printk("TLS socket defaults: server said \"%s\"\n", buf);
	ret = 0;
done:
	zsock_close(fd);
	return ret;
}

int main(void)
{
	static const struct {
		uint16_t group;
		const char *name;
	} jobs[] = {
		{ MBEDTLS_SSL_IANA_TLS_GROUP_X25519, "X25519" },
		{ MBEDTLS_SSL_IANA_TLS_GROUP_X25519MLKEM768, "X25519MLKEM768" },
		{ MBEDTLS_SSL_IANA_TLS_GROUP_SECP256R1, "P-256" },
		{ MBEDTLS_SSL_IANA_TLS_GROUP_SECP256R1MLKEM768, "SecP256r1MLKEM768" },
	};
	size_t peak[ARRAY_SIZE(jobs)];
	int rets[ARRAY_SIZE(jobs)];
	int failed = 0;

	if (psa_crypto_init() != PSA_SUCCESS) {
		printk("psa_crypto_init failed\n");
		return 0;
	}
	if (tls_credential_add(CA_TAG, TLS_CREDENTIAL_CA_CERTIFICATE, test_ca,
			       sizeof(test_ca)) != 0) {
		printk("tls_credential_add failed\n");
		return 0;
	}

	mbedtls_platform_set_calloc_free(counting_calloc, counting_free);
	for (size_t i = 0; i < ARRAY_SIZE(jobs); i++) {
		heap_now = 0;
		heap_peak = 0;
		rets[i] = handshake(jobs[i].group, jobs[i].name);
		peak[i] = heap_peak;
		if (rets[i] != 0) {
			failed++;
			printk("%s: handshake failed: -0x%04x\n", jobs[i].name, (unsigned int)-rets[i]);
		}
	}

	int tls_ret = tls_socket_default();

	if (tls_ret != 0) {
		failed++;
		printk("TLS socket defaults: failed: %d\n", tls_ret);
	}

	printk("\n%-20s %-6s %10s\n", "group", "result", "peak heap");
	for (size_t i = 0; i < ARRAY_SIZE(jobs); i++) {
		printk("%-20s %-6s %8u B\n", jobs[i].name, rets[i] == 0 ? "ok" : "FAIL",
		       (unsigned int)peak[i]);
	}
	printk("%-20s %-6s\n", "TLS socket defaults", tls_ret == 0 ? "ok" : "FAIL");
	printk("PQEMBED_RESULT %s\n", failed == 0 ? "PASS" : "FAIL");
	return 0;
}
