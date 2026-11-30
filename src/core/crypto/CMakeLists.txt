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

if(TAILGATE_RVV_ROLLBACK AND TAILGATE_EMBEDDED_FASTPATH)
    tailgate_add_rvv_rollback_object(TAILGATE_CHACHA20_RVV_OBJECT
                                     "${CMAKE_CURRENT_SOURCE_DIR}/impl/Chacha20Rvv.cpp")
    tailgate_add_rvv_rollback_object(TAILGATE_POLY1305_RVV_OBJECT
                                     "${CMAKE_CURRENT_SOURCE_DIR}/impl/Poly1305Rvv.cpp")
    target_sources(tailgate_core_crypto PRIVATE impl/Poly1305Batch.cpp
                                                "${TAILGATE_CHACHA20_RVV_OBJECT}"
                                                "${TAILGATE_POLY1305_RVV_OBJECT}")
    target_compile_definitions(tailgate_core_crypto PRIVATE TAILGATE_AEAD_RVV_C906=1)
endif()
