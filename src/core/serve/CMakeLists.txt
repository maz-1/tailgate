set(TAILGATE_SERVE_SOURCES ServeConfig.cpp)
if(TAILGATE_ENABLE_FUNNEL)
    add_subdirectory(acme)
    list(
        APPEND
        TAILGATE_SERVE_SOURCES
        FunnelConfig.cpp
        HandshakeLimiter.cpp
        PeerApiConnection.cpp
        PeerApiIngress.cpp
        TlsServer.cpp
    )
endif()

tailgate_add_library(
    tailgate_core_serve
    STATIC
    ${TAILGATE_SERVE_SOURCES}
)
target_include_directories(
    tailgate_core_serve
    PRIVATE "${PROJECT_SOURCE_DIR}/src/core"
)
target_link_libraries(
    tailgate_core_serve
    PUBLIC
        tailgate_core_base
        tailgate_core_control_client
    PRIVATE
        $<$<BOOL:${TAILGATE_ENABLE_FUNNEL}>:MbedTLS::mbedtls>
        tailgate_core_crypto
)
