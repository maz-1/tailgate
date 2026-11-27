tailgate_add_library(
    tailgate_linux_impl
    STATIC
    CaBundle.cpp
    CancellableWait.cpp
    EventLoop.cpp
    HostInfoProvider.cpp
    HttpProxy.cpp
    ../PacketDescriptorProvider.cpp
    TcpPortReservationFactory.cpp
    TcpResolver.cpp
    TcpSocketBinder.cpp
    TcpSocketFactory.cpp
    TcpStream.cpp
    TimeProvider.cpp
    TunDevice.cpp
    UdpSocketFactory.cpp
)
target_include_directories(
    tailgate_linux_impl
    PUBLIC
        ${CMAKE_CURRENT_SOURCE_DIR}/..
)
if(TAILGATE_CA_BUNDLE_FILE)
    if(NOT EXISTS "${TAILGATE_CA_BUNDLE_FILE}")
        message(FATAL_ERROR "TAILGATE_CA_BUNDLE_FILE does not exist: ${TAILGATE_CA_BUNDLE_FILE}")
    endif()
    file(READ "${TAILGATE_CA_BUNDLE_FILE}" TAILGATE_CUSTOM_CA_PEM)
    file(MAKE_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/generated")
    file(
        WRITE
        "${CMAKE_CURRENT_BINARY_DIR}/generated/CustomCaBundle.h"
        "#pragma once\nnamespace tailgate::linux_frontend::impl {\ninline constexpr const char EmbeddedCaBundlePem[] = R\"tailgate_pem(${TAILGATE_CUSTOM_CA_PEM})tailgate_pem\";\n}\n"
    )
    target_compile_definitions(
        tailgate_linux_impl
        PRIVATE
            "TAILGATE_CUSTOM_CA_BUNDLE_HEADER=\"CustomCaBundle.h\""
    )
    target_include_directories(
        tailgate_linux_impl
        PRIVATE
            "${CMAKE_CURRENT_BINARY_DIR}/generated"
    )
endif()
target_link_libraries(
    tailgate_linux_impl
    PUBLIC
        tailgate_core
        tailgate_linux_event
    PRIVATE
        c-ares::cares
)
