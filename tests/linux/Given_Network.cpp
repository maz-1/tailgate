#include <array>
#include <cerrno>
#include <chrono>
#include <map>
#include <string>
#include <thread>
#include <vector>

#include <gtest/gtest.h>

#include "Network.h"
#include "NetworkMonitor.h"
#include "PortMapClient.h"

TEST(Given_Network, When_AcceptIsInterrupted_Then_ItIsRetried)
{
    const tailgate::linux_frontend::AcceptFailureAction action =
        tailgate::linux_frontend::ClassifyAcceptFailure(EINTR, false);

    EXPECT_EQ(action, tailgate::linux_frontend::AcceptFailureAction::Retry);
}

TEST(Given_Network, When_AcceptReachesResourceLimit_Then_ListenerStops)
{
    const tailgate::linux_frontend::AcceptFailureAction action =
        tailgate::linux_frontend::ClassifyAcceptFailure(EMFILE, false);

    EXPECT_EQ(action, tailgate::linux_frontend::AcceptFailureAction::Stop);
}

TEST(Given_Network, When_AcceptFailsDuringShutdown_Then_ListenerStops)
{
    const tailgate::linux_frontend::AcceptFailureAction action =
        tailgate::linux_frontend::ClassifyAcceptFailure(EINTR, true);

    EXPECT_EQ(action, tailgate::linux_frontend::AcceptFailureAction::Stop);
}

TEST(Given_Network, When_ParsingRoutingTablesAndDefaultGateway_Then_Ipv4AndIpv6InterfacesRankByMetric)
{
    const char* procRouteV4 =
        "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n"
        "eth0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n";
    const char* procRouteV6 =
        "00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000032 00000000 00000000 00000003 wwan0\n";
    const std::map<std::string, std::vector<std::string>> addresses{
        {"eth0", {"192.168.1.50"}},
        {"wwan0", {"2001:db8:1::10"}},
    };

    const auto networks =
        tailgate::linux_frontend::ParseLinuxRoutingTables(procRouteV4, procRouteV6, addresses);
    ASSERT_EQ(networks.size(), 2U);
    EXPECT_EQ(networks[0].Interface, "wwan0");
    EXPECT_EQ(networks[0].Addresses, (std::vector<std::string>{"2001:db8:1::10"}));
    EXPECT_EQ(networks[1].Interface, "eth0");

    const auto gw = tailgate::linux_frontend::ParseDefaultGatewayIpv4(procRouteV4);
    ASSERT_TRUE(gw.has_value());
    EXPECT_EQ(*gw, tailgate::net::Ipv4Address::FromOctets(192, 168, 1, 1));
}

TEST(Given_Network, When_QueryingUnderlayAddress_Then_LoopbackResolvesAndMissingInterfaceFails)
{
    const auto lo = tailgate::linux_frontend::TryInterfaceUnderlayAddress("lo");
    ASSERT_TRUE(lo.has_value());
    EXPECT_TRUE(lo->IsLoopback());

    EXPECT_FALSE(
        tailgate::linux_frontend::TryInterfaceUnderlayAddress("tailgate-missing-if0").has_value());
    EXPECT_THROW(
        (void)tailgate::linux_frontend::InterfaceUnderlayAddress("tailgate-missing-if0"),
        std::runtime_error);
}

TEST(Given_Network, When_SendingAndReceivingWithOpenUdpSocket_Then_Ipv4AndIpv6LoopbackRoundTrip)
{
    const auto server = tailgate::linux_frontend::OpenUdpSocket();
    const auto client = tailgate::linux_frontend::OpenUdpSocket();
    const std::uint16_t serverPort = tailgate::linux_frontend::SocketPort(server.Fd);
    const std::uint16_t clientPort = tailgate::linux_frontend::SocketPort(client.Fd);
    ASSERT_GT(serverPort, 0);
    ASSERT_GT(clientPort, 0);

    const std::vector<std::uint8_t> v4Payload{'d', 'n', 's', '4'};
    const tailgate::net::Endpoint v4Server(tailgate::net::Ipv4Address::FromOctets(127, 0, 0, 1),
                                           serverPort);
    ASSERT_TRUE(tailgate::linux_frontend::TrySendUdp(client.Fd, v4Server, v4Payload));

    tailgate::net::Endpoint source{};
    std::vector<std::uint8_t> received;
    for (int attempt = 0; attempt < 20 && received.empty(); ++attempt)
    {
        received = tailgate::linux_frontend::ReceiveUdp(server.Fd, &source);
        if (received.empty())
        {
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
    }
    EXPECT_EQ(received, v4Payload);
    EXPECT_EQ(source.Family(), tailgate::net::AddressFamily::Ipv4);
    EXPECT_EQ(source.Port(), clientPort);

    std::array<std::uint8_t, 16> loopback6Bytes{};
    loopback6Bytes[15] = 1;
    const tailgate::net::Endpoint v6Server(tailgate::net::IpAddress::FromIpv6(loopback6Bytes),
                                           serverPort);
    bool sentIpv6 = false;
    try
    {
        sentIpv6 = tailgate::linux_frontend::TrySendUdp(client.Fd, v6Server, {'d', 'n', 's', '6'});
    }
    catch (const std::runtime_error&)
    {
        // Environments with IPv6 disabled fall back to IPv4-only OpenUdpSocket().
        return;
    }
    if (sentIpv6)
    {
        tailgate::net::Endpoint v6Source{};
        std::vector<std::uint8_t> v6Received;
        for (int attempt = 0; attempt < 20 && v6Received.empty(); ++attempt)
        {
            v6Received = tailgate::linux_frontend::ReceiveUdp(server.Fd, &v6Source);
            if (v6Received.empty())
            {
                std::this_thread::sleep_for(std::chrono::milliseconds(1));
            }
        }
        EXPECT_EQ(v6Received, (std::vector<std::uint8_t>{'d', 'n', 's', '6'}));
        EXPECT_EQ(v6Source.Family(), tailgate::net::AddressFamily::Ipv6);
        EXPECT_TRUE(v6Source.Ip().IsLoopback());
        EXPECT_EQ(v6Source.Port(), clientPort);
    }
}
