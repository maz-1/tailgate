#include <cstdint>
#include <memory>
#include <system_error>
#include <utility>
#include <vector>

#include <gtest/gtest.h>

#include <tailgate/crypto/PrefixedKey.h>
#include <tailgate/ipn/ipnlocal/DelegatedNode.h>

#include "fakes/derp/FakeConnection.h"
#include "fakes/di/FakeNetworkBindings.h"

namespace tailgate
{
namespace
{

constexpr base::EventToken DeviceToken{.Value = 1};
constexpr base::EventToken DerpToken{.Value = 3};

class Given_DelegatedNode : public testing::Test, public ipn::ipnlocal::DerpTransportFactory
{
protected:
    void SetNetworkInterface(const std::string&) override
    {
    }

    Given_DelegatedNode()
    {
        tests::fakes::InstallFakeNetworkBindings(Injector);
        Network.SelfAddress("100.64.0.1");
        Network.SelfNodeId(1);
        Network.SelfKey("nodekey:" + std::string(64, '2'));
        Network.Domain("example.ts.net");
        Network.DerpRegion(1);
        Network.DerpHost("derp.example.com");
        Peer.Address("100.64.0.2");
        Peer.Name("peer.example.ts.net");
        Peer.Key("nodekey:" + std::string(64, '1'));
        Peer.DerpRegion(1);
        Peer.DerpHost("derp.example.com");
        Network.Peers({Peer});
        Subject = std::make_unique<ipn::ipnlocal::DelegatedNode>(
            Injector.create<wgengine::Session&>(),
            Injector.create<wgengine::Engine&>(),
            Injector.create<wgengine::magicsock::Connection&>(),
            *this,
            Injector.create<base::TimeProvider&>());
        Subject->Start(Network, {.Name = "test", .ReadinessToken = DeviceToken});
        Events().Next.Status = base::EventWaitStatus::Woken;
    }

    std::unique_ptr<derp::Connection>
    Create(int, const std::string&, bool, std::size_t, bool enabled) override
    {
        auto connection = std::make_unique<tests::fakes::derp::FakeConnection>(
            DerpToken, derp::DerpClient::Packet{});
        connection->SetEnabled(enabled);
        Relay = connection.get();
        return connection;
    }

    tests::fakes::FakeEventLoop& Events()
    {
        return dynamic_cast<tests::fakes::FakeEventLoop&>(Injector.create<base::EventLoop&>());
    }

    void Send(const crypto::Bytes32& peer,
              bool control,
              std::vector<std::uint8_t> payload = {1, 2, 3})
    {
        Injector.create<tests::fakes::FakeDevice&>().Incoming.push_back(
            {.Result = wgengine::tstun::DeviceIoResult::Complete,
             .Packet = hosted::ProtocolCodec::EncodePeerPacket(
                 hosted::PeerPacket(peer, std::move(payload), control, false))});
        Events().Next.Events.push_back(
            {.Token = DeviceToken, .Readiness = base::EventReadiness::Readable});
        (void)Subject->Wait(16, 16, 4096);
    }

    di::Injector Injector;
    types::netmap::NetworkConfig Network;
    types::netmap::PeerConfig Peer;
    tests::fakes::derp::FakeConnection* Relay = nullptr;
    std::unique_ptr<ipn::ipnlocal::DelegatedNode> Subject;
};

TEST_F(Given_DelegatedNode, When_KnownClientPacketArrives_Then_OpaqueBytesReachPeerThroughDerp)
{
    const auto key = crypto::PrefixedKey::TryParse(Peer.Key(), "nodekey:");
    ASSERT_TRUE(key.has_value());

    Send(*key, false);

    EXPECT_EQ(Relay->Sent.size(), 1U);
    EXPECT_EQ(Relay->Sent.at(0).Destination, *key);
    EXPECT_EQ(Relay->Sent.at(0).Payload, (std::vector<std::uint8_t>{1, 2, 3}));
    EXPECT_EQ(Relay->Sent.at(0).Priority, derp::DerpSendQueue::Priority::Data);
}

TEST_F(Given_DelegatedNode, When_ControlPacketArrives_Then_DerpControlPriorityIsPreserved)
{
    const auto key = crypto::PrefixedKey::TryParse(Peer.Key(), "nodekey:");
    ASSERT_TRUE(key.has_value());

    Send(*key, true);

    EXPECT_EQ(Relay->Sent.size(), 1U);
    EXPECT_EQ(Relay->Sent.at(0).Priority, derp::DerpSendQueue::Priority::Control);
}

TEST_F(Given_DelegatedNode, When_HostedHybridHandshakeRetries_Then_OnlyRetriesMirrorToDerp)
{
    const auto key = crypto::PrefixedKey::TryParse(Peer.Key(), "nodekey:");
    ASSERT_TRUE(key);
    auto& udp = Injector.create<wgengine::magicsock::Connection&>();
    ASSERT_TRUE(udp.Open({.BindEndpoint = {},
                          .NetworkInterface = std::nullopt,
                          .ReadinessToken = {.Value = 42}}));
    const net::Endpoint destination(net::Ipv4Address::FromOctets(192, 0, 2, 9), 41641);
    ASSERT_TRUE(udp.MarkDirect(*key, destination));
    auto& sockets = dynamic_cast<tests::fakes::FakeUdpSocketFactory&>(
        Injector.create<types::nettype::UdpSocketFactory&>());
    ASSERT_EQ(sockets.States.size(), 1U);
    auto& socket = *sockets.States.front();

    // The delegate handles opaque packets, so no actual KEM keys are required here.
    std::vector<std::uint8_t> initiation(1348, 0);
    initiation[0] = 1;
    std::vector<std::uint8_t> response(1196, 0);
    response[0] = 2;
    Send(*key, true, initiation);
    Send(*key, true, response);
    Send(*key, false);
    EXPECT_EQ(socket.Sent.size(), 3U);
    EXPECT_TRUE(Relay->Sent.empty());

    initiation[3] = 0x80;
    response[3] = 0x80;
    Send(*key, true, initiation);
    Send(*key, true, response);
    ASSERT_EQ(socket.Sent.size(), 5U);
    EXPECT_EQ(socket.Sent[3].Payload, initiation);
    EXPECT_EQ(socket.Sent[4].Payload, response);
    ASSERT_EQ(Relay->Sent.size(), 2U);
    EXPECT_EQ(Relay->Sent[0].Payload, initiation);
    EXPECT_EQ(Relay->Sent[1].Payload, response);
    EXPECT_EQ(Relay->Sent[1].Priority, derp::DerpSendQueue::Priority::Control);

    // A failed UDP write must not suppress the DERP copy either.
    socket.SendResult = types::nettype::SocketIoResult::Unavailable;
    Send(*key, true, initiation);
    ASSERT_EQ(Relay->Sent.size(), 3U);
    EXPECT_EQ(Relay->Sent[2].Payload, initiation);
}

TEST_F(Given_DelegatedNode, When_UnknownPeerIsRequested_Then_NoPacketIsForwarded)
{
    crypto::Bytes32 unknown{};

    Send(unknown, false);

    EXPECT_TRUE(Relay->Sent.empty());
}

TEST_F(Given_DelegatedNode, When_PeerIsRemoved_Then_PreviousDestinationIsNoLongerUsable)
{
    const auto key = crypto::PrefixedKey::TryParse(Peer.Key(), "nodekey:");
    ASSERT_TRUE(key.has_value());
    auto next = Network;
    next.Peers({});
    const auto update = hosted::Frame(hosted::MessageType::NetworkMap,
                                      hosted::ProtocolCodec::EncodeNetworkConfig(next))
                            .Encode();

    Subject->HandleControl(update);
    Send(*key, false);

    EXPECT_TRUE(Relay->Sent.empty());
}

TEST_F(Given_DelegatedNode, When_TwoControlFramesShareDatagram_Then_InvalidControlIsRejected)
{
    auto bytes = hosted::Frame(hosted::MessageType::Heartbeat, {}).Encode();
    const auto extra = bytes;
    bytes.insert(bytes.end(), extra.begin(), extra.end());

    const auto handle = [&]()
    {
        Subject->HandleControl(bytes);
    };

    EXPECT_THROW(handle(), std::system_error);
}

} // namespace

} // namespace tailgate
