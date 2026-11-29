#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <memory>
#include <optional>
#include <span>
#include <vector>

#include <netinet/in.h>
#include <netinet/udp.h>
#include <sys/socket.h>

#include <gtest/gtest.h>

#include <tailgate/base/EventLoop.h>
#include <tailgate/net/Endpoint.h>
#include <tailgate/types/nettype/UdpSocket.h>

#include "event/EventRegistry.h"
#include "impl/EventLoop.h"
#include "impl/UdpSocketFactory.h"

namespace
{

constexpr tailgate::net::Ipv4Address Loopback =
    tailgate::net::Ipv4Address::FromOctets(127, 0, 0, 1);
constexpr tailgate::net::Ipv4Address Broadcast =
    tailgate::net::Ipv4Address::FromOctets(255, 255, 255, 255);
constexpr tailgate::base::EventToken ReceiverToken{.Value = 1};
constexpr std::uint16_t TestDestinationPort = 41641;
constexpr std::size_t MaximumEvents = 4;
constexpr std::size_t MaximumDatagramSize = 4096;

struct DatagramObservation
{
    tailgate::types::nettype::SocketIoResult SendResult =
        tailgate::types::nettype::SocketIoResult::Closed;
    tailgate::base::EventWaitResult WaitResult;
    tailgate::types::nettype::UdpReceiveResult ReceiveResult;
};

} // namespace

TEST(Given_LinuxUdpSocketFactory, When_ReceiveBudgetIsUnboundedAndIdle_Then_ReadWouldBlock)
{
    auto registry = std::make_shared<tailgate::linux_frontend::event::EventRegistry>();
    tailgate::linux_frontend::impl::UdpSocketFactory factory(registry);
    tailgate::types::nettype::UdpSocketOptions options;
    options.BindEndpoint = tailgate::net::Endpoint(Loopback, 0);
    auto receiver = factory.OpenUdpSocket(options);
    ASSERT_NE(receiver, nullptr);

    const auto result = receiver->TryReceive(std::numeric_limits<std::size_t>::max());

    EXPECT_EQ(result.Result, tailgate::types::nettype::SocketIoResult::WouldBlock);
}

TEST(Given_LinuxUdpSocketFactory, When_ShortDatagramArrives_Then_ReturnedStorageMatchesPayload)
{
    auto registry = std::make_shared<tailgate::linux_frontend::event::EventRegistry>();
    tailgate::linux_frontend::impl::UdpSocketFactory factory(registry);
    tailgate::types::nettype::UdpSocketOptions options;
    options.BindEndpoint = tailgate::net::Endpoint(Loopback, 0);
    auto receiver = factory.OpenUdpSocket(options);
    auto sender = factory.OpenUdpSocket(options);
    ASSERT_NE(receiver, nullptr);
    ASSERT_NE(sender, nullptr);
    const std::vector<std::uint8_t> payload{1, 2, 3};
    ASSERT_EQ(sender->TrySendTo(receiver->LocalEndpoint(), payload),
              tailgate::types::nettype::SocketIoResult::Complete);

    const auto result = receiver->TryReceive(MaximumDatagramSize);

    EXPECT_EQ(result.Result, tailgate::types::nettype::SocketIoResult::Complete);
    EXPECT_EQ(result.Datagram.Payload, payload);
    EXPECT_EQ(result.Datagram.Payload.Size(), payload.size());
    EXPECT_GE(result.Datagram.Payload.Capacity(), payload.size());
    EXPECT_EQ(result.Datagram.Source, sender->LocalEndpoint());
}

TEST(Given_LinuxUdpSocketFactory, When_ReceiveBudgetShrinks_Then_TruncationAndOwnershipArePreserved)
{
    auto registry = std::make_shared<tailgate::linux_frontend::event::EventRegistry>();
    tailgate::linux_frontend::impl::UdpSocketFactory factory(registry);
    tailgate::types::nettype::UdpSocketOptions options;
    options.BindEndpoint = tailgate::net::Endpoint(Loopback, 0);
    auto receiver = factory.OpenUdpSocket(options);
    auto sender = factory.OpenUdpSocket(options);
    ASSERT_NE(receiver, nullptr);
    ASSERT_NE(sender, nullptr);
    const std::vector<std::uint8_t> payload{1, 2, 3};
    ASSERT_EQ(receiver->TryReceive(MaximumDatagramSize).Result,
              tailgate::types::nettype::SocketIoResult::WouldBlock);
    ASSERT_EQ(sender->TrySendTo(receiver->LocalEndpoint(), payload),
              tailgate::types::nettype::SocketIoResult::Complete);
    ASSERT_EQ(sender->TrySendTo(receiver->LocalEndpoint(), payload),
              tailgate::types::nettype::SocketIoResult::Complete);

    const auto first = receiver->TryReceive(1);
    const auto second = receiver->TryReceive(MaximumDatagramSize);
    const auto idle = receiver->TryReceive(1);

    EXPECT_EQ(first.Result, tailgate::types::nettype::SocketIoResult::Complete);
    EXPECT_EQ(first.Datagram.Payload, (std::vector<std::uint8_t>{1}));
    EXPECT_EQ(second.Result, tailgate::types::nettype::SocketIoResult::Complete);
    EXPECT_EQ(second.Datagram.Payload, payload);
    EXPECT_EQ(idle.Result, tailgate::types::nettype::SocketIoResult::WouldBlock);
}

TEST(Given_LinuxUdpSocketFactory,
     When_UdpSocketIsOpened_Then_RequestedAddressAndEphemeralPortAreBound)
{
    auto eventRegistry = std::make_shared<tailgate::linux_frontend::event::EventRegistry>();
    tailgate::linux_frontend::impl::UdpSocketFactory factory(eventRegistry);

    const std::unique_ptr<tailgate::types::nettype::UdpSocket> socket =
        factory.OpenUdpSocket(tailgate::types::nettype::UdpSocketOptions{
            .BindEndpoint = tailgate::net::Endpoint(Loopback, 0),
            .NetworkInterface = std::nullopt,
            .ReadinessToken = {},
        });

    ASSERT_NE(socket, nullptr);
    EXPECT_EQ(socket->LocalEndpoint().Address(), Loopback);
    EXPECT_NE(socket->LocalEndpoint().Port(), 0);
}

TEST(Given_LinuxUdpSocketFactory, When_DatagramArrives_Then_ReadinessAndPayloadAreReturned)
{
    auto eventRegistry = std::make_shared<tailgate::linux_frontend::event::EventRegistry>();
    tailgate::linux_frontend::impl::EventLoop eventLoop(eventRegistry);
    tailgate::linux_frontend::impl::UdpSocketFactory factory(eventRegistry);
    const std::unique_ptr<tailgate::types::nettype::UdpSocket> receiver =
        factory.OpenUdpSocket(tailgate::types::nettype::UdpSocketOptions{
            .BindEndpoint = tailgate::net::Endpoint(Loopback, 0),
            .NetworkInterface = std::nullopt,
            .ReadinessToken = ReceiverToken,
        });
    const std::unique_ptr<tailgate::types::nettype::UdpSocket> sender =
        factory.OpenUdpSocket(tailgate::types::nettype::UdpSocketOptions{
            .BindEndpoint = tailgate::net::Endpoint(Loopback, 0),
            .NetworkInterface = std::nullopt,
            .ReadinessToken = {},
        });
    const std::vector<std::uint8_t> payload{1, 2, 3};

    const auto observe = [&]()
    {
        DatagramObservation result;
        result.SendResult = sender->TrySendTo(receiver->LocalEndpoint(), payload);
        result.WaitResult = eventLoop.Wait(MaximumEvents);
        result.ReceiveResult = receiver->TryReceive(MaximumDatagramSize);
        return result;
    };
    const DatagramObservation observation = observe();

    ASSERT_EQ(observation.WaitResult.Events.size(), 1U);
    EXPECT_EQ(observation.SendResult, tailgate::types::nettype::SocketIoResult::Complete);
    EXPECT_EQ(observation.WaitResult.Status, tailgate::base::EventWaitStatus::Events);
    EXPECT_EQ(observation.WaitResult.Events.front().Token, ReceiverToken);
    EXPECT_TRUE(tailgate::base::HasReadiness(observation.WaitResult.Events.front().Readiness,
                                             tailgate::base::EventReadiness::Readable));
    EXPECT_EQ(observation.ReceiveResult.Result, tailgate::types::nettype::SocketIoResult::Complete);
    EXPECT_EQ(observation.ReceiveResult.Datagram.Payload, payload);
    EXPECT_EQ(observation.ReceiveResult.Datagram.Source, sender->LocalEndpoint());
}

TEST(Given_LinuxUdpSocketFactory, When_FactoryIsDestroyed_Then_OpenSocketRetainsItsEventRegistry)
{
    auto eventRegistry = std::make_shared<tailgate::linux_frontend::event::EventRegistry>();
    std::weak_ptr<tailgate::linux_frontend::event::EventRegistry> eventRegistryLifetime =
        eventRegistry;
    std::unique_ptr<tailgate::types::nettype::UdpSocket> socket;
    {
        tailgate::linux_frontend::impl::UdpSocketFactory factory(eventRegistry);
        socket = factory.OpenUdpSocket(tailgate::types::nettype::UdpSocketOptions{
            .BindEndpoint = tailgate::net::Endpoint(Loopback, 0),
            .NetworkInterface = std::nullopt,
            .ReadinessToken = ReceiverToken,
        });
    }

    eventRegistry.reset();

    ASSERT_NE(socket, nullptr);
    EXPECT_FALSE(eventRegistryLifetime.expired());
}

TEST(Given_LinuxUdpSocketFactory, When_DestinationIsUnavailable_Then_TypedResultIsReturned)
{
    auto eventRegistry = std::make_shared<tailgate::linux_frontend::event::EventRegistry>();
    tailgate::linux_frontend::impl::UdpSocketFactory factory(eventRegistry);
    const std::unique_ptr<tailgate::types::nettype::UdpSocket> socket =
        factory.OpenUdpSocket(tailgate::types::nettype::UdpSocketOptions{
            .BindEndpoint = tailgate::net::Endpoint(Loopback, 0),
            .NetworkInterface = std::nullopt,
            .ReadinessToken = {},
        });
    ASSERT_NE(socket, nullptr);

    const tailgate::types::nettype::SocketIoResult result =
        socket->TrySendTo(tailgate::net::Endpoint(Broadcast, TestDestinationPort),
                      std::vector<std::uint8_t>{1, 2, 3});

    EXPECT_EQ(result, tailgate::types::nettype::SocketIoResult::Unavailable);
}

TEST(Given_LinuxUdpSocketFactory, When_SendingAndReceivingBatches_Then_AllDatagramsRoundTrip)
{
    auto registry = std::make_shared<tailgate::linux_frontend::event::EventRegistry>();
    tailgate::linux_frontend::impl::UdpSocketFactory factory(registry);
    const std::unique_ptr<tailgate::types::nettype::UdpSocket> receiver =
        factory.OpenUdpSocket(tailgate::types::nettype::UdpSocketOptions{
            .BindEndpoint = tailgate::net::Endpoint(Loopback, 0),
            .NetworkInterface = std::nullopt,
            .ReadinessToken = {},
        });
    const std::unique_ptr<tailgate::types::nettype::UdpSocket> sender =
        factory.OpenUdpSocket(tailgate::types::nettype::UdpSocketOptions{
            .BindEndpoint = tailgate::net::Endpoint(Loopback, 0),
            .NetworkInterface = std::nullopt,
            .ReadinessToken = {},
        });
    ASSERT_NE(receiver, nullptr);
    ASSERT_NE(sender, nullptr);

    const std::vector<std::uint8_t> first{10, 20, 30};
    const std::vector<std::uint8_t> second{40, 50, 60, 70};
    const std::vector<tailgate::types::nettype::UdpOutboundDatagram> outbound{
        {.Destination = receiver->LocalEndpoint(), .Payload = first},
        {.Destination = receiver->LocalEndpoint(), .Payload = second},
    };
    tailgate::types::nettype::SocketIoResult sendStatus =
        tailgate::types::nettype::SocketIoResult::Closed;
    EXPECT_EQ(sender->TrySendBatch(outbound, sendStatus), 2U);
    EXPECT_EQ(sendStatus, tailgate::types::nettype::SocketIoResult::Complete);

    std::vector<tailgate::types::nettype::UdpDatagram> received;
    tailgate::types::nettype::SocketIoResult recvStatus =
        tailgate::types::nettype::SocketIoResult::Closed;
    const std::size_t receivedCount =
        receiver->TryReceiveBatch(8, MaximumDatagramSize, received, recvStatus);
    ASSERT_EQ(receivedCount, 2U);
    ASSERT_EQ(received.size(), 2U);
    EXPECT_EQ(received[0].Payload, first);
    EXPECT_EQ(received[1].Payload, second);
    EXPECT_EQ(recvStatus, tailgate::types::nettype::SocketIoResult::WouldBlock);
    EXPECT_FALSE(tailgate::linux_frontend::impl::ProbeUdpGsoSupport(-1));
}

TEST(Given_LinuxUdpSocketFactory, When_UsingIpv6AndDualStackSockets_Then_DatagramsRoundTrip)
{
    auto registry = std::make_shared<tailgate::linux_frontend::event::EventRegistry>();
    tailgate::linux_frontend::impl::UdpSocketFactory factory(registry);
    const auto loopbackV6 = tailgate::net::IpAddress::Parse("::1");
    std::unique_ptr<tailgate::types::nettype::UdpSocket> receiver;
    try
    {
        receiver = factory.OpenUdpSocket(tailgate::types::nettype::UdpSocketOptions{
            .BindEndpoint = tailgate::net::Endpoint(tailgate::net::IpAddress::FromIpv6({}), 0),
            .NetworkInterface = std::nullopt,
            .ReadinessToken = {},
        });
    }
    catch (const std::system_error&)
    {
        GTEST_SKIP() << "IPv6 sockets are unavailable in this kernel environment";
    }
    std::unique_ptr<tailgate::types::nettype::UdpSocket> senderV6;
    try
    {
        senderV6 = factory.OpenUdpSocket(tailgate::types::nettype::UdpSocketOptions{
            .BindEndpoint = tailgate::net::Endpoint(loopbackV6, 0),
            .NetworkInterface = std::nullopt,
            .ReadinessToken = {},
        });
    }
    catch (const std::system_error&)
    {
        GTEST_SKIP() << "IPv6 loopback ::1 is unavailable in this kernel environment";
    }
    auto senderV4 = factory.OpenUdpSocket(tailgate::types::nettype::UdpSocketOptions{
        .BindEndpoint = tailgate::net::Endpoint(Loopback, 0),
        .NetworkInterface = std::nullopt,
        .ReadinessToken = {},
    });
    ASSERT_NE(receiver, nullptr);
    ASSERT_NE(senderV6, nullptr);
    ASSERT_NE(senderV4, nullptr);

    const std::uint16_t port = receiver->LocalEndpoint().Port();
    const std::vector<std::uint8_t> v6Payload{1, 3, 5};
    const std::vector<std::uint8_t> v4Payload{2, 4, 6};
    ASSERT_EQ(senderV6->TrySendTo(tailgate::net::Endpoint(loopbackV6, port), v6Payload),
              tailgate::types::nettype::SocketIoResult::Complete);
    ASSERT_EQ(senderV4->TrySendTo(tailgate::net::Endpoint(Loopback, port), v4Payload),
              tailgate::types::nettype::SocketIoResult::Complete);

    const auto first = receiver->TryReceive(MaximumDatagramSize);
    const auto second = receiver->TryReceive(MaximumDatagramSize);
    ASSERT_EQ(first.Result, tailgate::types::nettype::SocketIoResult::Complete);
    ASSERT_EQ(second.Result, tailgate::types::nettype::SocketIoResult::Complete);
    EXPECT_EQ(first.Datagram.Payload, v6Payload);
    EXPECT_EQ(first.Datagram.Source, senderV6->LocalEndpoint());
    EXPECT_EQ(second.Datagram.Payload, v4Payload);
    EXPECT_EQ(second.Datagram.Source, senderV4->LocalEndpoint());
}

TEST(Given_LinuxUdpSocketFactory,
     When_GroBufferAndHomogeneousGsoRunAreProcessed_Then_SegmentsSplitAndCoalesceCleanly)
{
    const tailgate::net::Endpoint source(Loopback, 51820);
    const std::vector<std::uint8_t> coalesced{1, 2, 3, 4, 10, 20, 30, 40, 99};
    std::vector<tailgate::types::nettype::UdpDatagram> split;
    const std::size_t emitted = tailgate::linux_frontend::impl::AppendUdpDatagramsFromBuffer(
        source, tailgate::types::nettype::PacketBuffer::CopyFrom(coalesced), std::uint16_t{4}, MaximumDatagramSize, split);
    ASSERT_EQ(emitted, 3U);
    ASSERT_EQ(split.size(), 3U);
    EXPECT_EQ(split[0].Payload, (std::vector<std::uint8_t>{1, 2, 3, 4}));
    EXPECT_EQ(split[1].Payload, (std::vector<std::uint8_t>{10, 20, 30, 40}));
    EXPECT_EQ(split[2].Payload, (std::vector<std::uint8_t>{99}));

#ifdef UDP_GRO
    alignas(cmsghdr) char control[64]{};
    msghdr hdr{};
    hdr.msg_control = control;
    hdr.msg_controllen = CMSG_SPACE(sizeof(std::uint16_t));
    cmsghdr* cmsg = CMSG_FIRSTHDR(&hdr);
    cmsg->cmsg_level = IPPROTO_UDP;
    cmsg->cmsg_type = UDP_GRO;
    cmsg->cmsg_len = CMSG_LEN(sizeof(std::uint16_t));
    const std::uint16_t groSize = 1280;
    std::memcpy(CMSG_DATA(cmsg), &groSize, sizeof(groSize));
    EXPECT_EQ(tailgate::linux_frontend::impl::ExtractUdpGroSegmentSize(hdr), groSize);
#endif

    const tailgate::net::Endpoint dstA(Loopback, 40001);
    const tailgate::net::Endpoint dstB(Loopback, 40002);
    const std::vector<std::uint8_t> segA1{1, 2, 3, 4};
    const std::vector<std::uint8_t> segA2{5, 6, 7, 8};
    const std::vector<std::uint8_t> segA3{9, 10};
    const std::vector<std::uint8_t> segB1{11, 12};
    const std::vector<tailgate::types::nettype::UdpOutboundDatagram> outbound{
        {.Destination = dstA, .Payload = segA1},
        {.Destination = dstA, .Payload = segA2},
        {.Destination = dstA, .Payload = segA3},
        {.Destination = dstB, .Payload = segB1},
    };
    EXPECT_EQ(tailgate::linux_frontend::impl::CountCoalescedGsoRun(outbound), 3U);
    EXPECT_EQ(tailgate::linux_frontend::impl::CountCoalescedGsoRun(
                  std::span<const tailgate::types::nettype::UdpOutboundDatagram>(outbound).subspan(2)),
              0U);

    auto registry = std::make_shared<tailgate::linux_frontend::event::EventRegistry>();
    tailgate::linux_frontend::impl::UdpSocketFactory factory(registry);
    const tailgate::types::nettype::UdpSocketOptions options{
        .BindEndpoint = tailgate::net::Endpoint(Loopback, 0),
        .NetworkInterface = std::nullopt,
        .ReadinessToken = {},
    };
    const auto receiver = factory.OpenUdpSocket(options);
    const auto sender = factory.OpenUdpSocket(options);
    ASSERT_NE(receiver, nullptr);
    ASSERT_NE(sender, nullptr);
    const std::vector<tailgate::types::nettype::UdpOutboundDatagram> burst{
        {.Destination = receiver->LocalEndpoint(), .Payload = segA1},
        {.Destination = receiver->LocalEndpoint(), .Payload = segA2},
        {.Destination = receiver->LocalEndpoint(), .Payload = segA3},
    };
    tailgate::types::nettype::SocketIoResult sendStatus =
        tailgate::types::nettype::SocketIoResult::Closed;
    EXPECT_EQ(sender->TrySendBatch(burst, sendStatus), 3U);
    EXPECT_EQ(sendStatus, tailgate::types::nettype::SocketIoResult::Complete);

    std::vector<tailgate::types::nettype::UdpDatagram> received;
    tailgate::types::nettype::SocketIoResult recvStatus =
        tailgate::types::nettype::SocketIoResult::Closed;
    EXPECT_EQ(receiver->TryReceiveBatch(8, MaximumDatagramSize, received, recvStatus), 3U);
    ASSERT_EQ(received.size(), 3U);
    EXPECT_EQ(received[0].Payload, segA1);
    EXPECT_EQ(received[1].Payload, segA2);
    EXPECT_EQ(received[2].Payload, segA3);
}

TEST(Given_LinuxUdpSocketFactory, When_ClearingSocketErrorOnOpenOrClosedSocket_Then_ReportsStatus)
{
    auto registry = std::make_shared<tailgate::linux_frontend::event::EventRegistry>();
    tailgate::linux_frontend::impl::UdpSocketFactory factory(registry);
    tailgate::types::nettype::UdpSocketOptions options;
    options.BindEndpoint = tailgate::net::Endpoint(Loopback, 0);
    auto socket = factory.OpenUdpSocket(options);
    ASSERT_NE(socket, nullptr);

    EXPECT_TRUE(socket->ClearTransientError());
    socket->Close();
    EXPECT_FALSE(socket->ClearTransientError());
}
