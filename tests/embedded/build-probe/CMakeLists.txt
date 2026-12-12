cmake_minimum_required(VERSION 3.28)
project(embedded_probe LANGUAGES C CXX)

# Generate the real kernel build rules with a host compiler. Only the generated
# portable C and test doubles are compiled, never a foreign instruction.
get_filename_component(PROJECT_SOURCE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../../.." ABSOLUTE)
set(CMAKE_SYSTEM_PROCESSOR "${CPU}")
set(TAILGATE_HAS_RVV_INTRINSICS ON)
if(CPU MATCHES "^mips")
    set(TAILGATE_MIPS32R2 ON)
    set(CMAKE_SIZEOF_VOID_P 4)
    set(CMAKE_C_BYTE_ORDER "${ENDIAN}")
endif()
if(TAILGATE_RVV_VERSION STREQUAL "draft")
    set(TAILGATE_RVV_ROLLBACK_AS "${CMAKE_C_COMPILER}")
    set(TAILGATE_RVV_ROLLBACK_EMIT_CXX "${CMAKE_CXX_COMPILER}")
endif()
include("${PROJECT_SOURCE_DIR}/cmake/Sanitizers.cmake")
include("${PROJECT_SOURCE_DIR}/cmake/Targets.cmake")
block(PROPAGATE TAILGATE_RVV_ENABLED)
    include("${PROJECT_SOURCE_DIR}/cmake/Rvv.cmake")
endblock()
include("${PROJECT_SOURCE_DIR}/cmake/Sodium.cmake")
tailgate_add_sodium("${SODIUM_SOURCE}")

if(TAILGATE_RVV_ENABLED)
    add_executable(dispatch_probe dispatch.c)
    target_include_directories(dispatch_probe PRIVATE
        "${CMAKE_CURRENT_BINARY_DIR}" "${PROJECT_SOURCE_DIR}/src/core/crypto/impl"
        "${SODIUM_SOURCE}/src/libsodium/crypto_kem/mlkem768/ref"
        "$<TARGET_PROPERTY:sodium,INCLUDE_DIRECTORIES>")
    target_compile_definitions(dispatch_probe PRIVATE SODIUM_STATIC CONFIGURED=1)
    target_compile_options(dispatch_probe PRIVATE -std=gnu11 -Werror=implicit-function-declaration
                           -ffunction-sections -fdata-sections)
    target_link_options(dispatch_probe PRIVATE -Wl,--gc-sections)
endif()
