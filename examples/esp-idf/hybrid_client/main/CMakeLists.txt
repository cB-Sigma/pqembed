idf_component_register(SRCS "main.c"
                       EMBED_TXTFILES "test_ca.pem"
                       PRIV_REQUIRES mbedtls esp-tls esp_netif esp_timer nvs_flash protocol_examples_common)
