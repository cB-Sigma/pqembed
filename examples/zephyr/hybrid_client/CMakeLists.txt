cmake_minimum_required(VERSION 3.20.0)
find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(hybrid_client)

target_sources(app PRIVATE src/main.c)

# The test CA as a C string (test_ca.pem.inc).
set(gen_dir ${ZEPHYR_BINARY_DIR}/include/generated)
generate_inc_file_for_target(app src/test_ca.pem ${gen_dir}/test_ca.pem.inc)
