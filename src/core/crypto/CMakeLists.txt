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
    set_source_files_properties(Chacha20Poly1305.cpp PROPERTIES COMPILE_OPTIONS "-O3")
endif()
