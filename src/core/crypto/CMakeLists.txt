tailgate_add_library(
    tailgate_core_crypto
    STATIC
    Base64.cpp
    Chacha20Poly1305.cpp
    Crypto.cpp
    Keys.cpp
    MbedTlsThreading.cpp
    MbedTlsThreading.h
    PrefixedKey.cpp
    PsaCryptoContext.cpp
    PsaCryptoContext.h
    Random.cpp
    impl/Poly1305.cpp
)
target_link_libraries(
    tailgate_core_crypto
    PRIVATE
        tailgate_core_base
        sodium
        MbedTLS::mbedtls
        tailgate_wireguard_crypto
)

add_subdirectory(impl)

# The AEAD core is pure arithmetic: size-optimised builds still want the vectoriser and unroller
# to see it, so override the global -Os for this translation unit only.
if(NOT MSVC)
    set_source_files_properties(Chacha20Poly1305.cpp impl/Poly1305.cpp
                                PROPERTIES COMPILE_OPTIONS "-O3")
endif()

if(TAILGATE_MIPS32R2)
    enable_language(ASM)
    target_sources(tailgate_core_crypto PRIVATE impl/Chacha20Mips32.S)
    target_compile_definitions(tailgate_core_crypto PRIVATE TAILGATE_AEAD_MIPS32R2=1)
endif()

if(TAILGATE_MIPS_DSPR2)
    enable_language(ASM)
    target_sources(tailgate_core_crypto PRIVATE impl/Poly1305MipsDsp.S)
    target_compile_definitions(tailgate_core_crypto PRIVATE TAILGATE_POLY1305_DSPR2=1)
endif()

if(CMAKE_SYSTEM_PROCESSOR MATCHES "^riscv(32|64)")
    if(NOT TAILGATE_RVV_VERSION MATCHES "^(off|draft|release)$")
        message(FATAL_ERROR "TAILGATE_RVV_VERSION must be off, draft, or release")
    endif()
    if(NOT TAILGATE_RVV_VERSION STREQUAL "off")
        if(TAILGATE_RVV_VERSION STREQUAL "draft")
            if(NOT CMAKE_SYSTEM_PROCESSOR MATCHES "^riscv64")
                message(FATAL_ERROR "TAILGATE_RVV_VERSION=draft requires a 64-bit RISC-V target")
            endif()
            tailgate_add_rvv_rollback_object(TAILGATE_CHACHA20_RVV_OBJECT
                                             "${CMAKE_CURRENT_SOURCE_DIR}/impl/Chacha20Rvv.cpp")
            tailgate_add_rvv_rollback_object(TAILGATE_POLY1305_RVV_OBJECT
                                             "${CMAKE_CURRENT_SOURCE_DIR}/impl/Poly1305Rvv.cpp")
            target_sources(tailgate_core_crypto PRIVATE "${TAILGATE_CHACHA20_RVV_OBJECT}"
                                                        "${TAILGATE_POLY1305_RVV_OBJECT}")
            target_compile_definitions(tailgate_core_crypto PRIVATE TAILGATE_RVV_CONVERTED=1)
        else()
            if(CMAKE_SYSTEM_PROCESSOR MATCHES "^riscv32")
                set(tailgate_rvv_arch rv32gcv)
            else()
                set(tailgate_rvv_arch rv64gcv)
            endif()
            include(CheckCXXSourceCompiles)
            set(tailgate_saved_required_flags "${CMAKE_REQUIRED_FLAGS}")
            set(CMAKE_REQUIRED_FLAGS "${CMAKE_REQUIRED_FLAGS} -march=${tailgate_rvv_arch}")
            check_cxx_source_compiles("#include <riscv_vector.h>\nint main() { return __riscv_vsetvlmax_e32m1() == 0; }"
                                      TAILGATE_HAS_RVV_INTRINSICS)
            set(CMAKE_REQUIRED_FLAGS "${tailgate_saved_required_flags}")
            if(NOT TAILGATE_HAS_RVV_INTRINSICS)
                message(FATAL_ERROR "TAILGATE_RVV_VERSION=release requires a compiler with RVV intrinsics")
            endif()
            target_sources(tailgate_core_crypto PRIVATE impl/Chacha20Rvv.cpp impl/Poly1305Rvv.cpp)
            set_source_files_properties(impl/Chacha20Rvv.cpp impl/Poly1305Rvv.cpp
                                        PROPERTIES COMPILE_OPTIONS "-O3;-march=${tailgate_rvv_arch}")
        endif()
        target_sources(tailgate_core_crypto PRIVATE impl/Poly1305RvvBatch.cpp impl/RvvSupport.cpp)
        target_compile_definitions(tailgate_core_crypto PUBLIC TAILGATE_AEAD_RVV=1)
    endif()
endif()
