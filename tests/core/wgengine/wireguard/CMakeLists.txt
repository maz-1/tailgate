tailgate_add_test_library(
    tailgate_tests_core_wgengine_wireguard
    Given_ReplayWindow.cpp
    Given_WireGuardRouter.cpp
    Given_WireGuardTunnel.cpp
    Given_WireGuardTxPath.cpp
)
target_link_libraries(tailgate_tests_core_wgengine_wireguard PRIVATE tailgate_core)
# This allocation-counting test intentionally implements global new/delete using malloc/free.
# GCC 13 inlines the replacement delete at -O3 and misdiagnoses libstdc++ callers. Keep the
# allocation boundary intact in this test only, rather than disabling diagnostics project-wide.
set_property(SOURCE Given_WireGuardTxPath.cpp APPEND PROPERTY COMPILE_OPTIONS
             "$<$<CXX_COMPILER_ID:GNU>:-fno-inline>")
