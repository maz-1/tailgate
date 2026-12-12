tailgate_add_test_library(
    tailgate_tests_core_crypto
    Given_Certificate.cpp
    Given_Chacha20Poly1305.cpp
    Given_Crypto.cpp
    Given_Keccak1600.cpp
    Given_MbedTlsThreading.cpp
    Given_MlKem768.cpp
    Given_Poly1305.cpp
    Given_PrefixedKey.cpp
    Given_PsaCryptoContext.cpp
    Given_RvvSupport.cpp
)
target_include_directories(
    tailgate_tests_core_crypto
    PRIVATE "${PROJECT_SOURCE_DIR}/src/core"
)
target_link_libraries(
    tailgate_tests_core_crypto
    PRIVATE
        MbedTLS::mbedtls
        sodium
        tailgate_core
        tailgate_core_crypto_impl
        tailgate_tests_core_fakes
)

# Exercise the actual kernel on RVV builds. Elsewhere, compile the very same source against
# a scalar model of its intrinsics. Never put the substitute header on the target-wide path.
if(TAILGATE_RVV_ENABLED OR CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    target_sources(tailgate_tests_core_crypto PRIVATE Given_MlKemNtt.cpp)
    if(TAILGATE_RVV_ENABLED)
        target_compile_definitions(tailgate_tests_core_crypto PRIVATE TAILGATE_TEST_NATIVE_RVV=1)
    else()
        set(ntt_source "${PROJECT_SOURCE_DIR}/src/core/crypto/impl/MlKemNttRvv.cpp")
        target_sources(tailgate_tests_core_crypto PRIVATE "${ntt_source}")
        set_source_files_properties(
            "${ntt_source}" PROPERTIES
            INCLUDE_DIRECTORIES "${CMAKE_CURRENT_SOURCE_DIR}/rvv-scalar"
        )
    endif()
endif()
