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
#
# MT7621 (MIPS 1004Kc, 2C4T) preset with the OpenWrt SDK toolchain (soft-float musl):
#   cmake -S . -B build-mt7621 -G Ninja \
#     -DCMAKE_TOOLCHAIN_FILE=cmake/toolchains/embedded-linux.cmake \
#     -DTAILGATE_CROSS_TRIPLE=mipsel-linux-musl \
#     -DTAILGATE_CROSS_COMPILER_PREFIX=mipsel-openwrt-linux-musl- \
#     -DTAILGATE_CROSS_SYSROOT=$SDK/staging_dir/target-mipsel_24kc_musl \
#     -DTAILGATE_EMBEDDED_MINIMAL=ON -DTAILGATE_EMBEDDED_FASTPATH=ON \
#     -DTAILGATE_MIPS32R2=ON -DTAILGATE_DATAPATH_WORKERS=2
# 1004Kc is MIPS32r2, so the scalar ChaCha20 kernel applies. It implements only DSP ASE r1, not
# r2, so TAILGATE_MIPS_DSPR2 (which emits $ac0..$ac3 maddu forms) must stay OFF here; it is for
# cores that really implement DSP ASE r2. The toolchain must be a soft-float one: MT7621 has no
# FPU and hard-float code dies with SIGILL.
# Benchmarks on the board should pin the worker threads to separate 1004Kc cores and watch
# /proc/interrupts: the MT7621 ethernet IRQs are best kept off the AEAD workers.
# Generic mipsel (no MIPS32r2, no DSP) keeps the portable C kernels so it still runs under
# qemu-mipsel-static, which is what the embedded CI matrix uses.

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
elseif(TAILGATE_CROSS_TRIPLE MATCHES "^x86_64")
    set(CMAKE_SYSTEM_PROCESSOR x86_64)
elseif(TAILGATE_CROSS_TRIPLE MATCHES "^i[3-6]86")
    set(CMAKE_SYSTEM_PROCESSOR i686)
endif()

if(CMAKE_SYSTEM_PROCESSOR MATCHES "^mips")
    # Generic mipsel keeps the toolchain's portable instruction set so qemu-mipsel-static and older
    # routers stay supported. Boards with a MIPS32r2 core opt in explicitly:
    #   MT7621 (MIPS 1004Kc):  -DTAILGATE_MIPS32R2=ON
    #   DSP ASE r2 cores only: -DTAILGATE_MIPS_DSPR2=ON (1004Kc has DSP r1, not r2)
    # -DTAILGATE_MIPS_ARCH=24kc overrides the compiler's -march value when a board needs one.
    set(TAILGATE_MIPS_ARCH
        ""
        CACHE STRING "MIPS -march= value (empty keeps the toolchain default)")
    option(TAILGATE_MIPS32R2 "Use the MIPS32r2 scalar ChaCha20 kernel" OFF)
    option(TAILGATE_MIPS_DSPR2
           "Use the DSP ASE r2 (four-accumulator) Poly1305 kernel; not for 1004Kc, which only has \
DSP r1 (implies TAILGATE_MIPS32R2)"
           OFF)
    if(TAILGATE_MIPS_ARCH)
        add_compile_options(-march=${TAILGATE_MIPS_ARCH})
    elseif(TAILGATE_MIPS32R2)
        # The kernel uses ROTR, an instruction the assembler only accepts for MIPS32r2.
        add_compile_options(-march=mips32r2)
    endif()
    if(TAILGATE_MIPS_DSPR2)
        # The four-accumulator kernel needs DSP ASE r2 and the MIPS32r2 ROTR instruction.
        add_compile_options(-mdspr2 -march=mips32r2)
        set(TAILGATE_MIPS32R2
            ON
            CACHE BOOL "Use the MIPS32r2 scalar ChaCha20 kernel" FORCE)
    endif()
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
    TAILGATE_MIPS_ARCH
    TAILGATE_MIPS32R2
    TAILGATE_MIPS_DSPR2
    TAILGATE_RISCV_NO_FENCE_TSO
)
