# Cross-compilation CMake toolchain template for Embedded Linux (GCC/musl).
# Usage example:
#   cmake -S . -B build-arm64 -G Ninja \
#     -DCMAKE_TOOLCHAIN_FILE=cmake/toolchains/embedded-linux.cmake \
#     -DTAILGATE_CROSS_TRIPLE=aarch64-linux-musl \
#     -DTAILGATE_EMBEDDED_MINIMAL=ON
#
# TAILGATE_CROSS_TRIPLE selects the target architecture and doubles as the default compiler
# prefix. Tools named differently (for example Bootlin's "arm-linux-" prefix for armv7-eabihf)
# can be selected with -DTAILGATE_CROSS_COMPILER_PREFIX=arm-linux-.
#
# Add -DTAILGATE_EMBEDDED_FASTPATH=ON for single-core boards that need the throughput fast path
# (four-block ChaCha20-Poly1305 and fewer per-packet copies). It is opt-in per target so the
# reference data path stays available for comparison.
#
# Boards whose vector unit predates RVV 1.0 (T-Head C906) can additionally use the vectorised
# ChaCha20 kernel: pass -DTAILGATE_RVV_ROLLBACK=ON together with -DTAILGATE_RVV_ROLLBACK_EMIT_CXX,
# -DTAILGATE_RVV_ROLLBACK_SCRIPT and -DTAILGATE_RVV_ROLLBACK_AS. See cmake/RvvRollback.cmake.

set(CMAKE_SYSTEM_NAME Linux)

# Keep values supplied on the command line; the defaults only apply when unset.
if(NOT DEFINED TAILGATE_CROSS_TRIPLE)
    set(TAILGATE_CROSS_TRIPLE
        "aarch64-linux-musl"
        CACHE STRING "GCC/musl cross-compiler target triple")
endif()
if(NOT DEFINED TAILGATE_CROSS_SYSROOT)
    set(TAILGATE_CROSS_SYSROOT "" CACHE PATH "Optional cross-compilation sysroot path")
endif()
if(NOT DEFINED TAILGATE_CROSS_COMPILER_PREFIX)
    set(TAILGATE_CROSS_COMPILER_PREFIX
        "${TAILGATE_CROSS_TRIPLE}-"
        CACHE STRING "Cross-compiler executable prefix")
endif()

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
        add_compile_options(-march=armv7-a -mfpu=neon)
    endif()
elseif(TAILGATE_CROSS_TRIPLE MATCHES "^mipsel")
    set(CMAKE_SYSTEM_PROCESSOR mipsel)
elseif(TAILGATE_CROSS_TRIPLE MATCHES "^mips")
    set(CMAKE_SYSTEM_PROCESSOR mips)
elseif(TAILGATE_CROSS_TRIPLE MATCHES "^riscv64")
    set(CMAKE_SYSTEM_PROCESSOR riscv64)
    option(TAILGATE_RISCV_NO_FENCE_TSO
           "Rewrite RISC-V fence.tso to fence rw,rw for pre-TSO cores such as T-Head C906"
           ON)
elseif(TAILGATE_CROSS_TRIPLE MATCHES "^x86_64")
    set(CMAKE_SYSTEM_PROCESSOR x86_64)
elseif(TAILGATE_CROSS_TRIPLE MATCHES "^i[3-6]86")
    set(CMAKE_SYSTEM_PROCESSOR i686)
endif()

set(CMAKE_C_COMPILER "${TAILGATE_CROSS_COMPILER_PREFIX}gcc")
set(CMAKE_CXX_COMPILER "${TAILGATE_CROSS_COMPILER_PREFIX}g++")

if(TAILGATE_CROSS_SYSROOT)
    set(CMAKE_SYSROOT "${TAILGATE_CROSS_SYSROOT}")
    set(CMAKE_FIND_ROOT_PATH "${TAILGATE_CROSS_SYSROOT}")
endif()

set(CMAKE_FIND_ROOT_PATH_MODE_PROGRAM NEVER)
set(CMAKE_FIND_ROOT_PATH_MODE_LIBRARY ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_INCLUDE ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_PACKAGE ONLY)

# try_compile sub-projects re-read this toolchain without the top-level cache, so the
# architecture selection inputs must be propagated or they silently fall back to the default.
list(
    APPEND
    CMAKE_TRY_COMPILE_PLATFORM_VARIABLES
    TAILGATE_CROSS_TRIPLE
    TAILGATE_CROSS_SYSROOT
    TAILGATE_CROSS_COMPILER_PREFIX
    TAILGATE_ARMV8_CRYPTO
    TAILGATE_ARMV7_NEON
    TAILGATE_RISCV_NO_FENCE_TSO
)
