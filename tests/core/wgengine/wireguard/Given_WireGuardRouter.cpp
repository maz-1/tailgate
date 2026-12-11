#include <algorithm>
#include <chrono>
#include <span>
#include <thread>

#include <gtest/gtest.h>

#include <tailgate/crypto/Crypto.h>
#include <tailgate/net/Ipv4Address.h>
#include <tailgate/net/packet/IpPrefix.h>
#include <tailgate/net/packet/Ipv4.h>
#include <tailgate/wgengine/wireguard/Router.h>

namespace
{

tailgate::types::netmap::PeerConfig Peer(const tailgate::crypto::Bytes32& privateKey,
                                         const std::string& address,
                                         const std::string& name = {})
{
    const auto publicKey = tailgate::crypto::X25519PublicFromPrivate(privateKey);
    tailgate::types::netmap::PeerConfig result;
    result.Address(address);
    result.Name(name);
    result.Addresses({address});
    result.Key("nodekey:" + tailgate::crypto::BytesToHex(publicKey.data(), publicKey.size()));
    result.AllowedPrefixes({tailgate::net::packet::Ipv4Prefix(
        tailgate::net::Ipv4Address::Parse(address).HostOrder(), 32)});
    return result;
}

TEST(Given_WireGuardRouter, When_PeersHaveNoRequestedTraffic_Then_MaintenanceDoesNotInitiate)
{
    tailgate::crypto::Bytes32 privateKey{};
    privateKey[1] = 1;
    tailgate::crypto::Bytes32 peerPrivate{};
    peerPrivate[1] = 2;
    tailgate::wgengine::wireguard::WireGuardRouter router(privateKey,
                                                          {Peer(peerPrivate, "192.0.2.2")});

    const auto outbound = router.UpdateTimers();

    EXPECT_TRUE(outbound.empty());
}

TEST(Given_WireGuardRouter, When_OnePeerIsStarted_Then_OtherPeersRemainIdle)
{
    tailgate::crypto::Bytes32 privateKey{};
    privateKey[1] = 1;
    tailgate::crypto::Bytes32 requestedPrivate{};
    requestedPrivate[1] = 2;
    tailgate::crypto::Bytes32 unusedPrivate{};
    unusedPrivate[1] = 3;
    const auto requestedPublic = tailgate::crypto::X25519PublicFromPrivate(requestedPrivate);
    tailgate::wgengine::wireguard::WireGuardRouter router(
        privateKey, {Peer(requestedPrivate, "192.0.2.2"), Peer(unusedPrivate, "192.0.2.3")});

    const auto started = router.Start(requestedPublic);
    const auto duplicate = router.Start(requestedPublic);
    const auto maintenance = router.UpdateTimers();
    const bool requestedHandshake =
        started.size() == 1 && started.front().Peer == requestedPublic && started.front().Handshake;

    EXPECT_TRUE(requestedHandshake);
    EXPECT_TRUE(duplicate.empty());
    EXPECT_TRUE(maintenance.empty());
}

TEST(Given_WireGuardRouter, When_ClassicAndHybridPeersCoexist_Then_OnlyEstablishedKeysReportMode)
{
    using tailgate::wgengine::wireguard::WireGuardRouter;
    tailgate::crypto::Bytes32 local{}, modern{}, legacy{};
    local[1] = 1;
    modern[1] = 2;
    legacy[1] = 3;
    auto toLocal = Peer(local, "100.64.0.1");
    auto toModern = Peer(modern, "100.64.0.2");
    auto toLegacy = Peer(legacy, "100.64.0.3");
    toLocal.CapabilityVersion(152);
    toModern.CapabilityVersion(152);
    const auto modernKey = tailgate::crypto::X25519PublicFromPrivate(modern);
    const auto legacyKey = tailgate::crypto::X25519PublicFromPrivate(legacy);
    const auto localKey = tailgate::crypto::X25519PublicFromPrivate(local);
    WireGuardRouter router(local, {toModern, toLegacy});
    WireGuardRouter modernRouter(modern, {toLocal});
    // A legacy implementation does not support hybrid even if our node does.
    WireGuardRouter legacyRouter(legacy, {Peer(local, "100.64.0.1")});
    EXPECT_FALSE(router.SessionHybrid(modernKey).has_value());
    const auto handshake = [&](WireGuardRouter& remote, const auto& key, bool hybrid) {
        const auto init = router.Start(key);
        ASSERT_EQ(init.size(), 1U);
        EXPECT_EQ(init[0].Payload.size(), hybrid ? 1348U : 148U);
        EXPECT_FALSE(router.SessionHybrid(key).has_value());
        const auto resp = remote.Receive(init[0].Payload);
        ASSERT_EQ(resp.Outbound.size(), 1U);
        const auto done = router.Receive(key, resp.Outbound[0].Payload);
        ASSERT_TRUE(done.Accepted);
        ASSERT_EQ(done.Outbound.size(), 1U);
        ASSERT_TRUE(remote.Receive(done.Outbound[0].Payload).Accepted);
        EXPECT_EQ(router.SessionHybrid(key), std::optional{hybrid});
        EXPECT_EQ(remote.SessionHybrid(localKey), std::optional{hybrid});
    };
    handshake(modernRouter, modernKey, true);
    handshake(legacyRouter, legacyKey, false);

    // Netmap changes do not retroactively change the mode of a live keypair.
    toModern.HybridHandshakesDisabled(true);
    router.UpdatePeers({toModern, toLegacy});
    EXPECT_EQ(router.SessionHybrid(modernKey), std::optional{true});
    EXPECT_EQ(router.SessionHybrid(legacyKey), std::optional{false});
    router.UpdatePeers({toLegacy});
    EXPECT_FALSE(router.SessionHybrid(modernKey).has_value());
    // Re-admission of the same key must not resurrect pre-removal transport keys.
    router.UpdatePeers({toLegacy, toModern});
    EXPECT_FALSE(router.HasSession(modernKey));
    EXPECT_FALSE(router.SessionHybrid(modernKey).has_value());
    const auto readmitted = router.Start(modernKey);
    ASSERT_EQ(readmitted.size(), 1U);
    EXPECT_EQ(readmitted.front().Payload.size(), 148U);
}

TEST(Given_WireGuardRouter, When_ForcedHandshakeIsRequested_Then_IdlePeerSendsInitiation)
{
    tailgate::crypto::Bytes32 privateKey{};
    privateKey[1] = 1;
    tailgate::crypto::Bytes32 peerPrivate{};
    peerPrivate[1] = 2;
    const auto peerPublic = tailgate::crypto::X25519PublicFromPrivate(peerPrivate);
    tailgate::wgengine::wireguard::WireGuardRouter router(privateKey,
                                                          {Peer(peerPrivate, "192.0.2.2")});

    const auto initiated = router.StartHandshake(peerPublic);
    const auto duplicate = router.StartHandshake(peerPublic);

    EXPECT_EQ(initiated.size(), 1U);
    EXPECT_EQ(initiated.front().Peer, peerPublic);
    EXPECT_TRUE(initiated.front().Handshake);
    EXPECT_TRUE(duplicate.empty());
}

TEST(Given_WireGuardRouter, When_PeerIsAddedToLiveMap_Then_ItWaitsForRequestedTraffic)
{
    tailgate::crypto::Bytes32 privateKey{};
    privateKey[1] = 1;
    tailgate::crypto::Bytes32 peerPrivate{};
    peerPrivate[1] = 2;
    tailgate::wgengine::wireguard::WireGuardRouter router(privateKey, {});

    router.UpdatePeers({Peer(peerPrivate, "192.0.2.2")});
    const auto outbound = router.UpdateTimers();

    EXPECT_TRUE(outbound.empty());
}

TEST(Given_WireGuardRouter, When_RequestedHandshakeIsUnanswered_Then_MaintenanceRetries)
{
    tailgate::crypto::Bytes32 privateKey{};
    privateKey[1] = 1;
    tailgate::crypto::Bytes32 peerPrivate{};
    peerPrivate[1] = 2;
    const auto peerPublic = tailgate::crypto::X25519PublicFromPrivate(peerPrivate);
    tailgate::wgengine::wireguard::WireGuardRouter router(privateKey,
                                                          {Peer(peerPrivate, "192.0.2.2")});
    ASSERT_EQ(router.Start(peerPublic).size(), 1U);
    // The WireGuard backend uses a monotonic platform clock and a five-second retry timeout.
    constexpr auto RetryObservationDelay = std::chrono::seconds(6);

    std::this_thread::sleep_for(RetryObservationDelay);
    const auto retried = router.UpdateTimers();
    const bool retryForRequestedPeer = retried.size() == 1 && retried.front().Peer == peerPublic &&
                                       !retried.front().Payload.empty();

    EXPECT_TRUE(retryForRequestedPeer);
}

TEST(Given_WireGuardRouter, When_TransportSourceIsNotProvided_Then_PeerIsIdentifiedFromHandshake)
{
    tailgate::crypto::Bytes32 firstPrivate{};
    firstPrivate[1] = 1;
    tailgate::crypto::Bytes32 secondPrivate{};
    secondPrivate[1] = 2;
    const tailgate::crypto::Bytes32 firstPublic =
        tailgate::crypto::X25519PublicFromPrivate(firstPrivate);
    tailgate::wgengine::wireguard::WireGuardRouter first(firstPrivate,
                                                         {Peer(secondPrivate, "192.0.2.2")});
    tailgate::wgengine::wireguard::WireGuardRouter second(secondPrivate,
                                                          {Peer(firstPrivate, "192.0.2.1")});
    const std::vector<std::uint8_t> plaintext = tailgate::net::packet::Ipv4Packet::Build(
        tailgate::net::Ipv4Address::Parse("192.0.2.1").HostOrder(),
        tailgate::net::Ipv4Address::Parse("192.0.2.2").HostOrder(),
        1,
        {1});
    const auto initiation = first.Send(plaintext);
    ASSERT_EQ(initiation.size(), 1U);

    const tailgate::wgengine::wireguard::WireGuardRouter::ReceiveResult received =
        second.Receive(initiation.front().Payload);

    EXPECT_EQ(received.Source, firstPublic);
    EXPECT_EQ(received.Outbound.size(), 1U);
}

TEST(Given_WireGuardRouter, When_RoutingPublicTraffic_Then_SelectedExitNodeIsUsed)
{
    tailgate::crypto::Bytes32 privateKey{};
    privateKey[1] = 1;
    tailgate::crypto::Bytes32 regularPrivateKey{};
    regularPrivateKey[1] = 2;
    tailgate::crypto::Bytes32 exitPrivateKey{};
    exitPrivateKey[1] = 3;
    tailgate::types::netmap::PeerConfig regular = Peer(regularPrivateKey, "100.64.0.2", "regular");
    tailgate::types::netmap::PeerConfig exit = Peer(exitPrivateKey, "100.64.0.3", "exit");
    exit.ExitNodeOption(true);
    exit.Online(true);
    tailgate::wgengine::wireguard::WireGuardRouter router(privateKey, {regular, exit}, "exit");
    const std::vector<std::uint8_t> packet = tailgate::net::packet::Ipv4Packet::Build(
        tailgate::net::Ipv4Address::Parse("100.64.0.1").HostOrder(),
        tailgate::net::Ipv4Address::Parse("203.0.113.10").HostOrder(),
        1,
        {1});
    const tailgate::crypto::Bytes32 exitPublic =
        tailgate::crypto::X25519PublicFromPrivate(exitPrivateKey);

    const auto outbound = router.Send(packet);
    ASSERT_EQ(outbound.size(), 1U);

    EXPECT_EQ(outbound.front().Peer, exitPublic);
}

TEST(Given_WireGuardRouter, When_RoutingHostedPacket_Then_RelayOnlySeesCiphertext)
{
    tailgate::crypto::Bytes32 firstPrivate{};
    firstPrivate[1] = 1;
    tailgate::crypto::Bytes32 secondPrivate{};
    secondPrivate[1] = 2;
    tailgate::wgengine::wireguard::WireGuardRouter first(firstPrivate,
                                                         {Peer(secondPrivate, "100.64.0.2")});
    tailgate::wgengine::wireguard::WireGuardRouter second(secondPrivate,
                                                          {Peer(firstPrivate, "100.64.0.1")});
    const std::vector<std::uint8_t> plaintext = tailgate::net::packet::Ipv4Packet::Build(
        tailgate::net::Ipv4Address::Parse("100.64.0.1").HostOrder(),
        tailgate::net::Ipv4Address::Parse("100.64.0.2").HostOrder(),
        1,
        {1, 2, 3, 4});
    const auto firstPublic = tailgate::crypto::X25519PublicFromPrivate(firstPrivate);
    const auto secondPublic = tailgate::crypto::X25519PublicFromPrivate(secondPrivate);

    const auto initiation = first.Send(plaintext);
    ASSERT_EQ(initiation.size(), 1U);
    const auto response = second.Receive(firstPublic, initiation[0].Payload);
    ASSERT_EQ(response.Outbound.size(), 1U);
    const auto encrypted = first.Receive(secondPublic, response.Outbound[0].Payload);
    ASSERT_EQ(encrypted.Outbound.size(), 2U);
    const auto confirmation = second.Receive(firstPublic, encrypted.Outbound[0].Payload);
    const auto received = second.Receive(firstPublic, encrypted.Outbound[1].Payload);

    EXPECT_EQ(initiation.size(), 1U);
    EXPECT_EQ(response.Outbound.size(), 1U);
    EXPECT_EQ(encrypted.Outbound.size(), 2U);
    EXPECT_TRUE(confirmation.Plaintext.empty());
    EXPECT_TRUE(std::search(encrypted.Outbound[1].Payload.begin(),
                            encrypted.Outbound[1].Payload.end(),
                            plaintext.begin(),
                            plaintext.end()) == encrypted.Outbound[1].Payload.end());
    EXPECT_TRUE(received.Plaintext.Valid());
    EXPECT_EQ(plaintext, received.Plaintext);
}

TEST(Given_WireGuardRouter, When_AuthenticatedPacketIsReplayed_Then_SessionIsNotRekeyed)
{
    tailgate::crypto::Bytes32 senderPrivate{};
    senderPrivate[1] = 61;
    tailgate::crypto::Bytes32 receiverPrivate{};
    receiverPrivate[1] = 62;
    const auto senderPublic = tailgate::crypto::X25519PublicFromPrivate(senderPrivate);
    const auto receiverPublic = tailgate::crypto::X25519PublicFromPrivate(receiverPrivate);
    tailgate::wgengine::wireguard::WireGuardRouter sender(
        senderPrivate, {Peer(receiverPrivate, "100.64.0.2")});
    tailgate::wgengine::wireguard::WireGuardRouter receiver(
        receiverPrivate, {Peer(senderPrivate, "100.64.0.1")});
    const auto plaintext = tailgate::net::packet::Ipv4Packet::Build(
        tailgate::net::Ipv4Address::Parse("100.64.0.1").HostOrder(),
        tailgate::net::Ipv4Address::Parse("100.64.0.2").HostOrder(), 1, {1, 2, 3});
    const auto initiation = sender.Send(plaintext);
    ASSERT_EQ(initiation.size(), 1U);
    const auto response = receiver.Receive(senderPublic, initiation.front().Payload);
    ASSERT_EQ(response.Outbound.size(), 1U);
    const auto encrypted = sender.Receive(receiverPublic, response.Outbound.front().Payload);
    ASSERT_EQ(encrypted.Outbound.size(), 2U);
    ASSERT_TRUE(receiver.Receive(senderPublic, encrypted.Outbound[0].Payload).Accepted);
    ASSERT_TRUE(receiver.Receive(senderPublic, encrypted.Outbound[1].Payload).Accepted);

    const auto replay = receiver.Receive(senderPublic, encrypted.Outbound[1].Payload);
    EXPECT_FALSE(replay.Accepted);
    EXPECT_TRUE(replay.Outbound.empty());
    const auto periodic = receiver.UpdateTimers();
    EXPECT_TRUE(std::none_of(periodic.begin(), periodic.end(),
                             [](const auto& packet) { return packet.Handshake; }));
    const auto fresh = sender.Send(plaintext);
    ASSERT_EQ(fresh.size(), 1U);
    EXPECT_TRUE(receiver.Receive(senderPublic, fresh.front().Payload).Accepted);
}

TEST(Given_WireGuardRouter, When_TransportSourceIsUnknown_Then_PacketIsRejected)
{
    tailgate::crypto::Bytes32 privateKey{};
    privateKey[1] = 1;
    tailgate::crypto::Bytes32 peerPrivateKey{};
    peerPrivateKey[1] = 2;
    tailgate::crypto::Bytes32 unknownKey{};
    unknownKey[1] = 3;
    tailgate::wgengine::wireguard::WireGuardRouter router(privateKey,
                                                          {Peer(peerPrivateKey, "100.64.0.2")});

    const auto received = router.Receive(unknownKey, std::vector<std::uint8_t>{1, 0, 0, 0});

    EXPECT_TRUE(received.Outbound.empty());
    EXPECT_TRUE(received.Plaintext.empty());
}

TEST(Given_WireGuardRouter, When_RoutingIpv6SubnetAndExitNodePackets_Then_MatchingPeerIsSelected)
{
    tailgate::crypto::Bytes32 privateKey{};
    privateKey[1] = 1;
    tailgate::crypto::Bytes32 subnetPrivate{};
    subnetPrivate[1] = 2;
    tailgate::crypto::Bytes32 exitPrivate{};
    exitPrivate[1] = 3;

    auto subnetPeer = Peer(subnetPrivate, "100.64.0.2", "subnet-peer");
    subnetPeer.AllowedIpPrefixes({
        tailgate::net::packet::IpPrefix::TryParse("100.64.0.2/32").value(),
        tailgate::net::packet::IpPrefix::TryParse("2001:db8:42::/48").value(),
    });
    auto exitPeer = Peer(exitPrivate, "100.64.0.3", "exit-peer");
    exitPeer.Online(true);
    exitPeer.ExitNodeOption(true);
    exitPeer.AllowedIpPrefixes({
        tailgate::net::packet::IpPrefix::TryParse("100.64.0.3/32").value(),
        tailgate::net::packet::IpPrefix::TryParse("::/0").value(),
    });

    tailgate::wgengine::wireguard::WireGuardRouter router(
        privateKey, {subnetPeer, exitPeer}, "exit-peer");

    const auto buildIpv6 = [](std::span<const std::uint8_t> dst)
    {
        std::vector<std::uint8_t> pkt(44, 0);
        pkt[0] = 0x60;
        pkt[4] = 0;
        pkt[5] = 4; // 4-byte payload after 40-byte header
        pkt[6] = 17; // UDP
        pkt[7] = 64; // hop limit
        std::copy(dst.begin(), dst.end(), pkt.begin() + 24);
        return pkt;
    };

    const auto subnetIp = tailgate::net::IpAddress::TryParse("2001:db8:42::99").value();
    const auto internetIp = tailgate::net::IpAddress::TryParse("2606:4700:4700::1111").value();

    const auto toSubnet = router.Send(buildIpv6(subnetIp.Bytes()));
    ASSERT_EQ(toSubnet.size(), 1U);
    EXPECT_EQ(toSubnet.front().Peer, tailgate::crypto::X25519PublicFromPrivate(subnetPrivate));

    const auto toExit = router.Send(buildIpv6(internetIp.Bytes()));
    ASSERT_EQ(toExit.size(), 1U);
    EXPECT_EQ(toExit.front().Peer, tailgate::crypto::X25519PublicFromPrivate(exitPrivate));
}

TEST(Given_WireGuardRouter,
     When_TransportDataArrivesWithoutSession_Then_InitiatesRateLimitedHandshake)
{
    tailgate::crypto::Bytes32 localPrivate{};
    localPrivate[1] = 10;
    tailgate::crypto::Bytes32 peerPrivate{};
    peerPrivate[1] = 11;
    const auto localPublic = tailgate::crypto::X25519PublicFromPrivate(localPrivate);
    const auto peerPublic = tailgate::crypto::X25519PublicFromPrivate(peerPrivate);
    tailgate::wgengine::wireguard::WireGuardRouter restarted(
        localPrivate, {Peer(peerPrivate, "100.64.0.2")});
    std::vector<std::uint8_t> staleTransport(48, 0);
    staleTransport[0] = 4;

    const auto first = restarted.Receive(peerPublic, staleTransport);
    const auto immediateRetry = restarted.Receive(peerPublic, staleTransport);

    EXPECT_FALSE(first.Accepted);
    EXPECT_TRUE(first.Plaintext.empty());
    ASSERT_EQ(first.Outbound.size(), 1U);
    EXPECT_EQ(first.Outbound.front().Peer, peerPublic);
    EXPECT_TRUE(first.Outbound.front().Handshake);
    EXPECT_EQ(restarted.Receive(localPublic, first.Outbound.front().Payload).Plaintext.size(), 0U);
    EXPECT_TRUE(immediateRetry.Outbound.empty());
}

TEST(Given_WireGuardRouter,
     When_UndecryptableTransportDataArrivesWithSession_Then_InitiatesRateLimitedHandshake)
{
    tailgate::crypto::Bytes32 localPrivate{};
    localPrivate[1] = 30;
    tailgate::crypto::Bytes32 peerPrivate{};
    peerPrivate[1] = 31;
    const auto localPublic = tailgate::crypto::X25519PublicFromPrivate(localPrivate);
    const auto peerPublic = tailgate::crypto::X25519PublicFromPrivate(peerPrivate);
    tailgate::wgengine::wireguard::WireGuardRouter local(localPrivate,
                                                         {Peer(peerPrivate, "100.64.0.2")});
    tailgate::wgengine::wireguard::WireGuardRouter peer(peerPrivate,
                                                       {Peer(localPrivate, "100.64.0.1")});
    const std::vector<std::uint8_t> plaintext = tailgate::net::packet::Ipv4Packet::Build(
        tailgate::net::Ipv4Address::Parse("100.64.0.2").HostOrder(),
        tailgate::net::Ipv4Address::Parse("100.64.0.1").HostOrder(),
        1,
        {1, 2, 3, 4});
    // The peer drives the handshake, so the responder keeps a session but no initiation timer.
    const auto initiation = peer.Send(plaintext);
    ASSERT_EQ(initiation.size(), 1U);
    const auto response = local.Receive(peerPublic, initiation.front().Payload);
    ASSERT_TRUE(response.SessionEstablished);
    ASSERT_EQ(response.Outbound.size(), 1U);
    std::vector<std::uint8_t> staleTransport(48, 0);
    staleTransport[0] = 4;

    // A peer that restarted rekeys with material this side never saw; the data is undecryptable
    // even though a session still looks valid locally.
    const auto rejected = local.Receive(peerPublic, staleTransport);
    const auto immediateRetry = local.Receive(peerPublic, staleTransport);

    EXPECT_FALSE(rejected.Accepted);
    ASSERT_EQ(rejected.Outbound.size(), 1U);
    EXPECT_EQ(rejected.Outbound.front().Peer, peerPublic);
    EXPECT_TRUE(rejected.Outbound.front().Handshake);
    const auto answered = peer.Receive(localPublic, rejected.Outbound.front().Payload);
    EXPECT_FALSE(answered.Outbound.empty());
    EXPECT_TRUE(immediateRetry.Outbound.empty());
}

} // namespace
