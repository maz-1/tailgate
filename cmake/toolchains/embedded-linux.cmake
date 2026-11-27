# Cross-compilation CMake toolchain template for Embedded Linux (GCC/musl).
# Usage example:
#   cmake -S . -B build-arm64 -G Ninja \
#     -DCMAKE_TOOLCHAIN_FILE=cmake/toolchains/embedded-linux.cmake \
#     -DTAILGATE_CROSS_TRIPLE=aarch64-linux-musl \
#     -DTAILGATE_EMBEDDED_MINIMAL=ON

set(CMAKE_SYSTEM_NAME Linux)

set(TAILGATE_CROSS_TRIPLE "aarch64-linux-musl" CACHE STRING "GCC/musl cross-compiler target triple")
set(TAILGATE_CROSS_SYSROOT "" CACHE PATH "Optional cross-compilation sysroot path")

if(TAILGATE_CROSS_TRIPLE MATCHES "^aarch64")
    set(CMAKE_SYSTEM_PROCESSOR aarch64)
    option(TAILGATE_ARMV8_CRYPTO "Enable ARMv8 AES/SHA crypto extensions for libsodium" ON)
    if(TAILGATE_ARMV8_CRYPTO)
        add_compile_options(-march=armv8-a+crypto)
    endif()
elseif(TAILGATE_CROSS_TRIPLE MATCHES "^arm")
    set(CMAKE_SYSTEM_PROCESSOR armv7)
    option(TAILGATE_ARMV7_NEON "Enable ARMv7 NEON SIMD instructions for libsodium" ON)
    if(TAILGATE_ARMV7_NEON)
        add_compile_options(-mfpu=neon)
    endif()
elseif(TAILGATE_CROSS_TRIPLE MATCHES "^mipsel")
    set(CMAKE_SYSTEM_PROCESSOR mipsel)
elseif(TAILGATE_CROSS_TRIPLE MATCHES "^mips")
    set(CMAKE_SYSTEM_PROCESSOR mips)
elseif(TAILGATE_CROSS_TRIPLE MATCHES "^riscv64")
    set(CMAKE_SYSTEM_PROCESSOR riscv64)
elseif(TAILGATE_CROSS_TRIPLE MATCHES "^x86_64")
    set(CMAKE_SYSTEM_PROCESSOR x86_64)
elseif(TAILGATE_CROSS_TRIPLE MATCHES "^i[3-6]86")
    set(CMAKE_SYSTEM_PROCESSOR i686)
endif()

set(CMAKE_C_COMPILER "${TAILGATE_CROSS_TRIPLE}-gcc")
set(CMAKE_CXX_COMPILER "${TAILGATE_CROSS_TRIPLE}-g++")

if(TAILGATE_CROSS_SYSROOT)
    set(CMAKE_SYSROOT "${TAILGATE_CROSS_SYSROOT}")
    set(CMAKE_FIND_ROOT_PATH "${TAILGATE_CROSS_SYSROOT}")
endif()

set(CMAKE_FIND_ROOT_PATH_MODE_PROGRAM NEVER)
set(CMAKE_FIND_ROOT_PATH_MODE_LIBRARY ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_INCLUDE ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_PACKAGE ONLY)
