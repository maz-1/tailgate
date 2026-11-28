add_subdirectory(event)
add_subdirectory(impl)

set(TAILGATE_LINUX_SOURCES
    BootstrapPlatform.cpp
    DataplaneEvents.cpp
    DerpTransports.cpp
    DI.cpp
    DirectConnection.cpp
    DohClient.cpp
    FdStream.cpp
    FileChangeWaiter.cpp
    Files.cpp
    Frontend.cpp
    GatewayForwarding.cpp
    Lifecycle.cpp
    LocalApiServer.cpp
    ModeControl.cpp
    Netcheck.cpp
    NetlinkRouter.cpp
    Network.cpp
    NetworkMonitor.cpp
    NodeHost.cpp
    PeerDialer.cpp
    PingIpc.cpp
    PortMapClient.cpp
    ProcessWait.cpp
    Registration.cpp
    State.cpp
    StatusWriter.cpp
    SystemDnsBridge.cpp
    UnderlayResolver.cpp
)
if(TAILGATE_ENABLE_QR)
    list(APPEND TAILGATE_LINUX_SOURCES QrCode.cpp)
endif()
if(TAILGATE_ENABLE_USERSPACE_NET)
    list(APPEND TAILGATE_LINUX_SOURCES UserspaceProxyServer.cpp)
endif()
if(TAILGATE_ENABLE_SSH)
    list(APPEND TAILGATE_LINUX_SOURCES SshClient.cpp SshServer.cpp)
endif()
if(TAILGATE_ENABLE_SERVE)
    list(APPEND TAILGATE_LINUX_SOURCES ServeServer.cpp)
endif()
if(TAILGATE_ENABLE_FUNNEL)
    list(APPEND TAILGATE_LINUX_SOURCES PeerApiServer.cpp)
endif()
if(TAILGATE_ENABLE_HOSTED)
    list(
        APPEND
        TAILGATE_LINUX_SOURCES
        HostedClient.cpp
        HostedConnectionRegistry.cpp
        HostedServer.cpp
        RelayServer.cpp
    )
endif()

tailgate_add_library(
    tailgate_linux
    STATIC
    ${TAILGATE_LINUX_SOURCES}
)
target_link_libraries(
    tailgate_linux
    PUBLIC
        tailgate_core
    PRIVATE
        nlohmann_json::nlohmann_json
        tailgate_linux_impl
)

tailgate_add_executable(tailgate Main.cpp)
target_link_libraries(tailgate PRIVATE tailgate_cli tailgate_linux)
