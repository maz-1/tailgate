add_subdirectory(capi)
add_subdirectory(cli)
add_subdirectory(core)

add_library(tailgate_tests INTERFACE)
target_link_libraries(
    tailgate_tests
    INTERFACE
        GTest::gtest
        "$<LINK_LIBRARY:WHOLE_ARCHIVE,tailgate_tests_capi>"
        "$<LINK_LIBRARY:WHOLE_ARCHIVE,tailgate_tests_cli>"
        "$<LINK_LIBRARY:WHOLE_ARCHIVE,tailgate_tests_core_base>"
        "$<LINK_LIBRARY:WHOLE_ARCHIVE,tailgate_tests_core_control_base>"
        "$<LINK_LIBRARY:WHOLE_ARCHIVE,tailgate_tests_core_control_client>"
        "$<LINK_LIBRARY:WHOLE_ARCHIVE,tailgate_tests_core_crypto>"
        "$<LINK_LIBRARY:WHOLE_ARCHIVE,tailgate_tests_core_derp>"
        "$<LINK_LIBRARY:WHOLE_ARCHIVE,tailgate_tests_core_di>"
        "$<LINK_LIBRARY:WHOLE_ARCHIVE,tailgate_tests_core_disco>"
        "$<$<BOOL:${TAILGATE_ENABLE_TAILDRIVE}>:$<LINK_LIBRARY:WHOLE_ARCHIVE,tailgate_tests_core_drive>>"
        "$<$<BOOL:${TAILGATE_ENABLE_HOSTED}>:$<LINK_LIBRARY:WHOLE_ARCHIVE,tailgate_tests_core_hosted>>"
        "$<LINK_LIBRARY:WHOLE_ARCHIVE,tailgate_tests_core_ipn_ipnlocal>"
        "$<LINK_LIBRARY:WHOLE_ARCHIVE,tailgate_tests_core_net>"
        "$<LINK_LIBRARY:WHOLE_ARCHIVE,tailgate_tests_core_net_dns>"
        "$<LINK_LIBRARY:WHOLE_ARCHIVE,tailgate_tests_core_net_http>"
        "$<LINK_LIBRARY:WHOLE_ARCHIVE,tailgate_tests_core_netcheck>"
        "$<LINK_LIBRARY:WHOLE_ARCHIVE,tailgate_tests_core_net_packet>"
        "$<LINK_LIBRARY:WHOLE_ARCHIVE,tailgate_tests_core_net_stun>"
        "$<LINK_LIBRARY:WHOLE_ARCHIVE,tailgate_tests_core_net_tls>"
        "$<$<BOOL:${TAILGATE_ENABLE_QR}>:$<LINK_LIBRARY:WHOLE_ARCHIVE,tailgate_tests_core_qr>>"
        "$<$<OR:$<BOOL:${TAILGATE_ENABLE_FUNNEL}>,$<BOOL:${TAILGATE_ENABLE_SERVE}>>:$<LINK_LIBRARY:WHOLE_ARCHIVE,tailgate_tests_core_serve>>"
        "$<$<BOOL:${TAILGATE_ENABLE_FUNNEL}>:$<LINK_LIBRARY:WHOLE_ARCHIVE,tailgate_tests_core_serve_acme>>"
        "$<$<BOOL:${TAILGATE_ENABLE_SSH}>:$<LINK_LIBRARY:WHOLE_ARCHIVE,tailgate_tests_core_ssh>>"
        "$<LINK_LIBRARY:WHOLE_ARCHIVE,tailgate_tests_core_types_netmap>"
        "$<LINK_LIBRARY:WHOLE_ARCHIVE,tailgate_tests_core_wgengine>"
        "$<LINK_LIBRARY:WHOLE_ARCHIVE,tailgate_tests_core_wgengine_magicsock>"
        "$<$<BOOL:${TAILGATE_HAS_NETSTACK}>:$<LINK_LIBRARY:WHOLE_ARCHIVE,tailgate_tests_core_wgengine_netstack>>"
        "$<LINK_LIBRARY:WHOLE_ARCHIVE,tailgate_tests_core_wgengine_ping>"
        "$<LINK_LIBRARY:WHOLE_ARCHIVE,tailgate_tests_core_wgengine_router>"
        "$<LINK_LIBRARY:WHOLE_ARCHIVE,tailgate_tests_core_wgengine_wireguard>"
)

if(TAILGATE_BUILD_LINUX)
    add_subdirectory(linux)
    # Explicit target used by the optional upstream WireGuard compatibility harness.
    add_subdirectory(interop/pq EXCLUDE_FROM_ALL)
endif()
