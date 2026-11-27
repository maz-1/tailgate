set(TAILGATE_TEST_WGENGINE_SOURCES
    Given_WgengineEndpointDiscovery.cpp
    Given_WgengineEngine.cpp
    Given_WgengineSession.cpp
    Given_WgengineSessionDisco.cpp
)
if(TAILGATE_ENABLE_HOSTED)
    list(APPEND TAILGATE_TEST_WGENGINE_SOURCES Given_PeerProtocol.cpp)
endif()

tailgate_add_test_library(
    tailgate_tests_core_wgengine
    ${TAILGATE_TEST_WGENGINE_SOURCES}
)
target_link_libraries(
    tailgate_tests_core_wgengine
    PRIVATE
        tailgate_core
        tailgate_tests_core_fakes
)

add_subdirectory(magicsock)
if(TAILGATE_ENABLE_TAILDRIVE)
    add_subdirectory(netstack)
endif()
add_subdirectory(ping)
add_subdirectory(router)
add_subdirectory(wireguard)
