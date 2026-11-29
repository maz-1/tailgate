tailgate_add_test_library(
    tailgate_tests_core_netcheck
    Given_DerpNetcheck.cpp
)

target_link_libraries(tailgate_tests_core_netcheck PRIVATE tailgate_core_netcheck)
