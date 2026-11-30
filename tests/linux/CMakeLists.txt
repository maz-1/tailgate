tailgate_add_test_executable(
    tailgate_linux_tests
    Given_CaBundle.cpp
    Given_DataplaneEvent.cpp
    Given_FdStream.cpp
    Given_GatewayForwarding.cpp
    Given_HttpProxy.cpp
    Given_Lifecycle.cpp
    Given_LinuxBindings.cpp
    Given_LinuxEventLoop.cpp
    Given_LinuxFileChangeWaiter.cpp
    Given_LinuxPacketDevice.cpp
    Given_LinuxProcessWait.cpp
    Given_LinuxTcpPortReservation.cpp
    Given_LinuxTcpSocketFactory.cpp
    Given_LinuxTcpStream.cpp
    Given_LinuxUdpSocketFactory.cpp
    Given_LocalApi.cpp
    Given_Netcheck.cpp
    Given_NetlinkRouter.cpp
    Given_Network.cpp
    Given_PeerDialer.cpp
    Given_PingIpc.cpp
    Given_Registration.cpp
    Given_SocketIo.cpp
    Given_State.cpp
    Given_StatusSchedule.cpp
    Given_SystemDnsBridge.cpp
    LinuxTestEnvironment.h
)
if(TAILGATE_ENABLE_USERSPACE_NET)
    target_sources(tailgate_linux_tests PRIVATE Given_UserspaceProxyServer.cpp)
endif()
if(TAILGATE_ENABLE_SSH)
    target_sources(tailgate_linux_tests PRIVATE Given_SshServer.cpp)
endif()
if(TAILGATE_ENABLE_SERVE)
    target_sources(tailgate_linux_tests PRIVATE Given_ServeServer.cpp)
endif()
if(TAILGATE_ENABLE_HOSTED)
    target_sources(tailgate_linux_tests PRIVATE Given_HostedConnectionRegistry.cpp)
endif()
if(TAILGATE_ENABLE_FUNNEL)
    target_sources(tailgate_linux_tests PRIVATE Given_PeerApiServer.cpp)
endif()
if(TAILGATE_ENABLE_QR)
    target_sources(tailgate_linux_tests PRIVATE Given_QrCode.cpp)
endif()
target_include_directories(
    tailgate_linux_tests
    PRIVATE
        ${PROJECT_SOURCE_DIR}/src/platform/linux
        ${PROJECT_SOURCE_DIR}/tests
)
target_link_libraries(
    tailgate_linux_tests
    PRIVATE
        nlohmann_json::nlohmann_json
        tailgate_tests
        tailgate_linux
)
