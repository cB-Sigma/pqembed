# pqembed inside Mbed TLS: copied to <mbedtls>/3rdparty/pqembed by
# scripts/patch-mbedtls.sh, next to everest and p256-m, and built the same way.
set(pqembed_target ${MBEDTLS_TARGET_PREFIX}pqembed)

add_library(${pqembed_target}
    src/pqembed_mlkem.c)

target_include_directories(${pqembed_target}
  PUBLIC $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
         $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>
  PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src
          ${CMAKE_CURRENT_SOURCE_DIR}/third_party/mlkem-native/mlkem)

if(INSTALL_MBEDTLS_HEADERS)
  install(DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}/include/pqembed
    DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}
    FILE_PERMISSIONS OWNER_READ OWNER_WRITE GROUP_READ WORLD_READ
    DIRECTORY_PERMISSIONS OWNER_READ OWNER_WRITE OWNER_EXECUTE GROUP_READ GROUP_EXECUTE WORLD_READ WORLD_EXECUTE
    FILES_MATCHING PATTERN "*.h")
endif(INSTALL_MBEDTLS_HEADERS)

install(TARGETS ${pqembed_target}
EXPORT MbedTLSTargets
DESTINATION ${CMAKE_INSTALL_LIBDIR}
PERMISSIONS OWNER_READ OWNER_WRITE GROUP_READ WORLD_READ)
