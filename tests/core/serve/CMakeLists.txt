set(TAILGATE_TEST_SERVE_SOURCES Given_ServeConfig.cpp)
if(TAILGATE_ENABLE_FUNNEL)
    add_subdirectory(acme)
    list(
        APPEND
        TAILGATE_TEST_SERVE_SOURCES
        Given_FunnelConfig.cpp
        Given_HandshakeLimiter.cpp
        Given_PeerApiConnection.cpp
        Given_PeerApiIngress.cpp
    )
endif()

tailgate_add_test_library(
    tailgate_tests_core_serve
    ${TAILGATE_TEST_SERVE_SOURCES}
)
target_link_libraries(
    tailgate_tests_core_serve
    PRIVATE
        tailgate_core
        tailgate_tests_core_fakes
)
