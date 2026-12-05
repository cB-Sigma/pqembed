# pqembed: hybrid post-quantum key exchange for Mbed TLS (TLS 1.3)
# SPDX-License-Identifier: Apache-2.0 OR MIT

if(CONFIG_PQEMBED_TLS_HYBRID_MLKEM)
  set(pqembed_dir ${ZEPHYR_CURRENT_MODULE_DIR})
  set(mbedtls_dir ${ZEPHYR_MBEDTLS_MODULE_DIR})

  if(NOT EXISTS ${mbedtls_dir}/library/ssl_tls13_hybrid.c)
    message(FATAL_ERROR "
      pqembed: the Mbed TLS module (${mbedtls_dir}) is not patched. Run:
        ${pqembed_dir}/scripts/patch-mbedtls.sh ${mbedtls_dir}")
  endif()

  # Every Mbed TLS file (and the application) sees the option.
  target_compile_definitions(mbedTLS INTERFACE MBEDTLS_SSL_TLS1_3_HYBRID_MLKEM)
  target_include_directories(mbedTLS INTERFACE ${pqembed_dir}/include)

  # ML-KEM (mlkem-native), with its private headers.
  zephyr_library_named(pqembed_mlkem)
  zephyr_library_sources(${pqembed_dir}/src/pqembed_mlkem.c)
  zephyr_library_include_directories(
    ${pqembed_dir}/include
    ${pqembed_dir}/src
    ${pqembed_dir}/third_party/mlkem-native/mlkem
  )
  zephyr_library_app_memory(k_mbedtls_partition)   # the allocator pointers

  # The TLS side, from the patched Mbed TLS tree. Zephyr's Mbed TLS module
  # lists its sources by name, so this file is built here.
  zephyr_library_named(pqembed_tls)
  zephyr_library_sources(${mbedtls_dir}/library/ssl_tls13_hybrid.c)
  zephyr_library_include_directories(${mbedtls_dir}/library)
  zephyr_library_link_libraries(mbedTLS pqembed_mlkem)
endif()
