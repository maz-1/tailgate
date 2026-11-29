tailgate_add_library(tailgate_core_netcheck STATIC DerpNetcheck.cpp)

target_link_libraries(tailgate_core_netcheck PRIVATE tailgate_core_net_http tailgate_core_types_netmap)

target_include_directories(tailgate_core_netcheck PUBLIC ${PROJECT_SOURCE_DIR}/include)
