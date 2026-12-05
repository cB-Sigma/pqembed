cmake_minimum_required(VERSION 3.16)

# protocol_examples_common brings up the network (Wi-Fi, or Ethernet under QEMU).
set(EXTRA_COMPONENT_DIRS $ENV{IDF_PATH}/examples/common_components/protocol_examples_common)

include($ENV{IDF_PATH}/tools/cmake/project.cmake)
project(hybrid_client)
