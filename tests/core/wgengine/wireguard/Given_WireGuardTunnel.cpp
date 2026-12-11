#include <chrono>
#include <thread>

#include <gtest/gtest.h>

#include <tailgate/crypto/Crypto.h>
#include <tailgate/wgengine/wireguard/Tunnel.h>

namespace
{

using WireGuardTunnel = tailgate::wgengine::wireguard::WireGuardTunnel;

bool EstablishSession(WireGuardTunnel& initiator,
                      WireGuardTunnel::PeerId initiatorPeer,
                      WireGuardTunnel& responder,
                      WireGuardTunnel::PeerId responderPeer)
{
    const std::vector<std::uint8_t> initiation = initiator.CreateHandshake(initiatorPeer);
    const auto response = responder.ProcessPacket(responderPeer, initiation);
    if (!response)
    {
        return false;
    }
    const auto completion = initiator.ProcessPacket(initiatorPeer, response->Reply);
    return completion && responder.ProcessPacket(responderPeer, completion->Reply).has_value();
}

struct RestartExchangeResult
{
    bool SessionEstablished = false;
    tailgate::types::nettype::PacketBuffer Plaintext;
};

RestartExchangeResult ExchangeAfterRestart(const WireGuardTunnel::Key& initiatorPrivateKey,
                                           const WireGuardTunnel::Key& responderPrivateKey,
                                           WireGuardTunnel& responder,
                                           WireGuardTunnel::PeerId responderPeer,
                                           const std::vector<std::uint8_t>& plaintext)
{
    WireGuardTunnel restarted(initiatorPrivateKey);
    const WireGuardTunnel::PeerId restartedPeer =
        restarted.AddPeer(tailgate::crypto::X25519PublicFromPrivate(responderPrivateKey));
    const std::vector<std::uint8_t> initiation = restarted.CreateHandshake(restartedPeer);
    const auto response = responder.ProcessPacket(responderPeer, initiation);
    if (!response)
    {
        return {};
    }
    const auto completion = restarted.ProcessPacket(restartedPeer, response->Reply);
    if (!completion || !responder.ProcessPacket(responderPeer, completion->Reply))
    {
        return {};
    }
    const std::vector<std::uint8_t> encrypted = restarted.Encrypt(restartedPeer, plaintext);
    const auto received = responder.ProcessPacket(responderPeer, encrypted);
    if (!received)
    {
        return {};
    }
    return RestartExchangeResult{.SessionEstablished = true, .Plaintext = received->Plaintext};
}

struct HybridPeerPair
{
    WireGuardTunnel::Key firstKey = tailgate::crypto::GeneratePrivateKey();
    WireGuardTunnel::Key secondKey = tailgate::crypto::GeneratePrivateKey();
    WireGuardTunnel first{firstKey};
    WireGuardTunnel second{secondKey};
    WireGuardTunnel::PeerId remote =
        first.AddPeer(tailgate::crypto::X25519PublicFromPrivate(secondKey));
    WireGuardTunnel::PeerId local =
        second.AddPeer(tailgate::crypto::X25519PublicFromPrivate(firstKey));

    HybridPeerPair()
    {
        first.SetHybridHandshake(remote, true);
        second.SetHybridHandshake(local, true);
    }
};

} // namespace

TEST(Given_WireGuardTunnel, When_HybridHandshakeCompletes_Then_OnlyConfirmedKeypairsReportHybrid)
{
    HybridPeerPair pair;
    EXPECT_FALSE(pair.first.SessionHybrid(pair.remote).has_value());
    auto initial = pair.first.CreateHandshake(pair.remote);
    ASSERT_EQ(initial.size(), 1348U);
    EXPECT_TRUE(WireGuardTunnel::IsPacket(initial));
    EXPECT_FALSE(WireGuardTunnel::IsHandshakeRetry(initial));
    auto retry = pair.first.CreateHandshake(pair.remote);
    EXPECT_TRUE(WireGuardTunnel::IsHandshakeRetry(retry));
    EXPECT_NE(initial, retry);
    auto truncated = retry;
    truncated.pop_back();
    EXPECT_FALSE(WireGuardTunnel::IsPacket(truncated));
    EXPECT_FALSE(WireGuardTunnel::IsHandshakeRetry(truncated));
    auto badHeader = retry;
    badHeader[2] = 1;
    EXPECT_FALSE(WireGuardTunnel::IsPacket(badHeader));
    const auto response = pair.second.ProcessPacket(retry); // roaming source; decrypt identity
    ASSERT_TRUE(response);
    EXPECT_EQ(response->Peer, pair.local);
    ASSERT_EQ(response->Reply.size(), 1196U);
    EXPECT_TRUE(WireGuardTunnel::IsHandshakeRetry(response->Reply));
    EXPECT_FALSE(pair.second.SessionHybrid(pair.local).has_value());
    auto bad = response->Reply;
    bad[100] ^= 1;
    EXPECT_FALSE(pair.first.ProcessPacket(pair.remote, bad));
    EXPECT_FALSE(pair.first.SessionHybrid(pair.remote).has_value());
    const auto confirmation = pair.first.ProcessPacket(response->Reply);
    ASSERT_TRUE(confirmation);
    EXPECT_EQ(pair.first.SessionHybrid(pair.remote), true);
    ASSERT_TRUE(pair.second.ProcessPacket(confirmation->Reply));
    EXPECT_EQ(pair.second.SessionHybrid(pair.local), true);
    EXPECT_FALSE(WireGuardTunnel::IsHandshakeRetry(pair.first.CreateHandshake(pair.remote)));
    const std::vector<std::uint8_t> plain{0x45, 0, 0, 4};
    const auto data = pair.first.ProcessPacket(pair.second.Encrypt(pair.local, plain));
    ASSERT_TRUE(data);
    EXPECT_EQ(data->Plaintext, plain);
}

TEST(Given_WireGuardTunnel, When_PeerModeChanges_Then_OnlyTheNextSessionChanges)
{
    HybridPeerPair pair;
    pair.first.SetHybridHandshake(pair.remote, false);
    pair.second.SetHybridHandshake(pair.local, false);
    ASSERT_TRUE(EstablishSession(pair.first, pair.remote, pair.second, pair.local));
    EXPECT_EQ(pair.first.SessionHybrid(pair.remote), false);
    const auto oldInitiation = pair.first.CreateHandshake(pair.remote);
    pair.first.SetHybridHandshake(pair.remote, true);
    const auto hybridInit = pair.first.CreateHandshake(pair.remote);
    EXPECT_FALSE(pair.second.ProcessPacket(pair.local, hybridInit));
    pair.second.SetHybridHandshake(pair.local, true);
    EXPECT_FALSE(pair.second.ProcessPacket(oldInitiation));
    EXPECT_EQ(pair.first.SessionHybrid(pair.remote), false);
    EXPECT_EQ(pair.second.SessionHybrid(pair.local), false);
    ASSERT_TRUE(pair.second.ProcessPacket(pair.first.Encrypt(pair.remote, {})));
    // Hybrid responder respects upstream's 20 ms initiation rate limit on the same peer.
    std::this_thread::sleep_for(std::chrono::milliseconds(21));
    auto response = pair.second.ProcessPacket(hybridInit);
    ASSERT_TRUE(response);
    EXPECT_EQ(pair.second.SessionHybrid(pair.local), false);
    auto confirm = pair.first.ProcessPacket(pair.remote, response->Reply);
    ASSERT_TRUE(confirm);
    ASSERT_TRUE(pair.second.ProcessPacket(pair.local, confirm->Reply));
    EXPECT_EQ(pair.second.SessionHybrid(pair.local), true);
    EXPECT_EQ(pair.first.SessionHybrid(pair.remote), true);
    pair.first.SetHybridHandshake(pair.remote, false);
    pair.second.SetHybridHandshake(pair.local, false);
    ASSERT_TRUE(EstablishSession(pair.first, pair.remote, pair.second, pair.local));
    EXPECT_EQ(pair.first.SessionHybrid(pair.remote), false);
    EXPECT_EQ(pair.second.SessionHybrid(pair.local), false);
}

TEST(Given_WireGuardTunnel,
     When_HybridResponderIsUnderLoad_Then_CookieBindsToSourceAndRetrySucceeds)
{
    for (const bool viaRelay : {false, true})
    {
        SCOPED_TRACE(viaRelay);
        HybridPeerPair pair;
        pair.second.SetUnderLoad(true);
        const std::array<std::uint8_t, 6> source{192, 0, 2, 10, 0xA2, 0xA9};
        auto receive = [&](std::span<const std::uint8_t> packet)
        {
            return viaRelay ? pair.second.ProcessPacket(pair.local, packet)
                            : pair.second.ProcessPacket(packet, source);
        };
        const auto init = pair.first.CreateHandshake(pair.remote);
        EXPECT_FALSE(pair.second.ProcessPacket(init)); // neither endpoint nor relay identity
        auto invalid = init;
        invalid[init.size() - 32] ^= 1;
        EXPECT_FALSE(receive(invalid));
        const auto challenge = receive(init);
        ASSERT_TRUE(challenge);
        ASSERT_EQ(challenge->Reply.size(), 64U);
        EXPECT_FALSE(challenge->SessionEstablished);
        EXPECT_FALSE(challenge->Authenticated);
        EXPECT_FALSE(pair.second.SessionHybrid(pair.local).has_value());
        const auto consumedCookie = pair.first.ProcessPacket(challenge->Reply);
        ASSERT_TRUE(consumedCookie);
        EXPECT_FALSE(consumedCookie->Authenticated);
        const auto retry = pair.first.CreateHandshake(pair.remote);
        EXPECT_TRUE(WireGuardTunnel::IsHandshakeRetry(retry));
        const std::array<std::uint8_t, 6> otherSource{192, 0, 2, 10, 0xA2, 0xAA};
        const auto otherChallenge = pair.second.ProcessPacket(retry, otherSource);
        ASSERT_TRUE(otherChallenge);
        EXPECT_EQ(otherChallenge->Reply.size(), 64U);
        EXPECT_FALSE(otherChallenge->SessionEstablished);
        const auto response = receive(retry);
        ASSERT_TRUE(response);
        ASSERT_TRUE(WireGuardTunnel::IsHandshakeRetry(response->Reply));
        const auto confirm = pair.first.ProcessPacket(response->Reply);
        ASSERT_TRUE(confirm);
        ASSERT_TRUE(receive(confirm->Reply));
        EXPECT_EQ(pair.second.SessionHybrid(pair.local), true);
    }
}

TEST(Given_WireGuardTunnel, When_ModeChangesMidHandshake_Then_StaleResponseCannotEstablish)
{
    HybridPeerPair pair;
    const auto init = pair.first.CreateHandshake(pair.remote);
    const auto other = pair.second.AddPeer(
        tailgate::crypto::X25519PublicFromPrivate(tailgate::crypto::GeneratePrivateKey()));
    pair.second.SetHybridHandshake(other, true);
    EXPECT_FALSE(pair.second.ProcessPacket(other, init));
    const auto response = pair.second.ProcessPacket(pair.local, init);
    ASSERT_TRUE(response);
    pair.first.SetHybridHandshake(pair.remote, false);
    EXPECT_FALSE(pair.first.ProcessPacket(pair.remote, response->Reply));
    pair.first.SetHybridHandshake(pair.remote, true);
    EXPECT_FALSE(pair.first.ProcessPacket(pair.remote, response->Reply));
    EXPECT_FALSE(pair.first.SessionHybrid(pair.remote).has_value());
    EXPECT_FALSE(WireGuardTunnel::IsHandshakeRetry(pair.first.CreateHandshake(pair.remote)));
}

TEST(Given_WireGuardTunnel, When_PeerIsRevokedAndReadded_Then_OnlyFreshHandshakesRestoreTraffic)
{
    HybridPeerPair pair;
    ASSERT_TRUE(EstablishSession(pair.first, pair.remote, pair.second, pair.local));
    const auto oldData = pair.second.Encrypt(pair.local, {});
    const auto pending = pair.first.CreateHandshake(pair.remote);
    std::this_thread::sleep_for(std::chrono::milliseconds(21));
    const auto delayed = pair.second.ProcessPacket(pair.local, pending);
    ASSERT_TRUE(delayed);
    pair.first.SetPeerAllowed(pair.remote, false);
    EXPECT_FALSE(pair.first.SessionHybrid(pair.remote).has_value());
    EXPECT_FALSE(pair.first.ProcessPacket(oldData));
    EXPECT_FALSE(pair.first.ProcessPacket(delayed->Reply));
    const auto inbound = pair.second.CreateHandshake(pair.local);
    EXPECT_FALSE(pair.first.ProcessPacket(inbound));
    EXPECT_FALSE(pair.first.ProcessPacket(pair.remote, inbound));
    pair.first.ActivatePeer(pair.remote);
    pair.first.RequestHandshake(pair.remote);
    EXPECT_EQ(pair.first.UpdateTimers(pair.remote), WireGuardTunnel::TimerAction::None);

    pair.first.SetPeerAllowed(pair.remote, true);
    pair.first.SetHybridHandshake(pair.remote, true);
    EXPECT_FALSE(pair.first.SessionHybrid(pair.remote).has_value());
    EXPECT_FALSE(pair.first.ProcessPacket(oldData));
    EXPECT_FALSE(pair.first.ProcessPacket(delayed->Reply));
    ASSERT_TRUE(EstablishSession(pair.second, pair.local, pair.first, pair.remote));
    EXPECT_FALSE(pair.first.ProcessPacket(oldData));
    EXPECT_EQ(pair.first.SessionHybrid(pair.remote), true);
}

TEST(Given_WireGuardTunnel, When_HandshakeIsComplete_Then_FramingIsRecognized)
{
    const auto privateKey = tailgate::crypto::GeneratePrivateKey();
    WireGuardTunnel tunnel(privateKey);
    const auto peer = tunnel.AddPeer(
        tailgate::crypto::X25519PublicFromPrivate(tailgate::crypto::GeneratePrivateKey()));
    const auto packet = tunnel.CreateHandshake(peer);

    const bool recognized = WireGuardTunnel::IsPacket(packet);

    EXPECT_TRUE(recognized);
}

TEST(Given_WireGuardTunnel, When_HandshakeIsTruncated_Then_FramingIsRejected)
{
    const auto privateKey = tailgate::crypto::GeneratePrivateKey();
    WireGuardTunnel tunnel(privateKey);
    const auto peer = tunnel.AddPeer(
        tailgate::crypto::X25519PublicFromPrivate(tailgate::crypto::GeneratePrivateKey()));
    auto packet = tunnel.CreateHandshake(peer);
    packet.pop_back();

    const bool recognized = WireGuardTunnel::IsPacket(packet);

    EXPECT_FALSE(recognized);
}

TEST(Given_WireGuardTunnel, When_DatagramIsEmptyOrUnrelated_Then_FramingIsRejected)
{
    const std::vector<std::uint8_t> unrelated{0, 1, 2, 3};

    const bool emptyRecognized = WireGuardTunnel::IsPacket({});
    const bool unrelatedRecognized = WireGuardTunnel::IsPacket(unrelated);

    EXPECT_FALSE(emptyRecognized);
    EXPECT_FALSE(unrelatedRecognized);
}

TEST(Given_WireGuardTunnel,
     When_WireGuardHandshakeAndTimerRunsImmediately_Then_InitiationIsNotReplaced)
{
    tailgate::wgengine::wireguard::WireGuardTunnel::Key privateKey{};
    privateKey[1] = 1;
    tailgate::wgengine::wireguard::WireGuardTunnel::Key peerPrivateKey{};
    peerPrivateKey[1] = 2;
    const auto peerPublicKey = tailgate::crypto::X25519PublicFromPrivate(peerPrivateKey);

    tailgate::wgengine::wireguard::WireGuardTunnel tunnel(privateKey);
    const auto peer = tunnel.AddPeer(peerPublicKey, {}, 10, true);
    const bool initiallySessionless = !tunnel.HasSession(peer);
    const auto initialTimerAction = tunnel.UpdateTimers(peer);
    const std::vector<std::uint8_t> initiation = tunnel.CreateHandshake(peer);
    const auto subsequentTimerAction = tunnel.UpdateTimers(peer);

    EXPECT_TRUE(initiallySessionless);
    EXPECT_EQ(initialTimerAction,
              tailgate::wgengine::wireguard::WireGuardTunnel::TimerAction::SendHandshake);
    EXPECT_EQ(initiation.size(), 148U);
    EXPECT_EQ(subsequentTimerAction,
              tailgate::wgengine::wireguard::WireGuardTunnel::TimerAction::None);
}

TEST(Given_WireGuardTunnel,
     When_WireGuardPeerInitiatesAndPacketIsProcessed_Then_ResponderCanExchangeData)
{
    tailgate::wgengine::wireguard::WireGuardTunnel::Key firstPrivateKey{};
    firstPrivateKey[1] = 1;
    tailgate::wgengine::wireguard::WireGuardTunnel::Key secondPrivateKey{};
    secondPrivateKey[1] = 2;

    tailgate::wgengine::wireguard::WireGuardTunnel first(firstPrivateKey);
    tailgate::wgengine::wireguard::WireGuardTunnel second(secondPrivateKey);
    const auto firstPeer =
        first.AddPeer(tailgate::crypto::X25519PublicFromPrivate(secondPrivateKey));
    const auto secondPeer =
        second.AddPeer(tailgate::crypto::X25519PublicFromPrivate(firstPrivateKey));

    const auto initiation = first.CreateHandshake(firstPeer);
    const auto accepted = second.ProcessPacket(secondPeer, initiation);
    ASSERT_TRUE(accepted.has_value());
    const auto completed = first.ProcessPacket(firstPeer, accepted->Reply);
    ASSERT_TRUE(completed.has_value());
    const auto confirmed = second.ProcessPacket(secondPeer, completed->Reply);
    const std::vector<std::uint8_t> plaintext{0x45, 0x00, 0x00, 0x04};
    const auto encrypted = first.Encrypt(firstPeer, plaintext);
    const auto decrypted = second.ProcessPacket(secondPeer, encrypted);
    ASSERT_TRUE(decrypted.has_value());

    EXPECT_TRUE(accepted->SessionEstablished);
    EXPECT_EQ(accepted->Reply.size(), 92U);
    EXPECT_TRUE(completed->SessionEstablished);
    EXPECT_FALSE(completed->Reply.empty());
    EXPECT_TRUE(confirmed.has_value());
    EXPECT_EQ(decrypted->Plaintext, plaintext);
}

TEST(Given_WireGuardTunnel, When_EncryptingIntoReusedStorage_Then_ReservedHeaderIsZero)
{
    WireGuardTunnel::Key senderPrivate{};
    senderPrivate[1] = 81;
    WireGuardTunnel::Key receiverPrivate{};
    receiverPrivate[1] = 82;
    WireGuardTunnel sender(senderPrivate);
    WireGuardTunnel receiver(receiverPrivate);
    const auto senderPeer = sender.AddPeer(tailgate::crypto::X25519PublicFromPrivate(receiverPrivate));
    const auto receiverPeer = receiver.AddPeer(tailgate::crypto::X25519PublicFromPrivate(senderPrivate));
    const auto initiation = sender.CreateHandshake(senderPeer);
    const auto response = receiver.ProcessPacket(receiverPeer, initiation);
    ASSERT_TRUE(response);
    const auto completion = sender.ProcessPacket(senderPeer, response->Reply);
    ASSERT_TRUE(completion);
    ASSERT_TRUE(receiver.ProcessPacket(receiverPeer, completion->Reply));

    auto frame = tailgate::types::nettype::PacketBuffer::Reserve(128);
    std::fill_n(frame.Data(), frame.Capacity(), 0xa5);
    const std::vector<std::uint8_t> plaintext{0x45, 0, 0, 4};
    sender.Encrypt(senderPeer, plaintext, frame);
    ASSERT_GE(frame.Size(), 4U);
    EXPECT_EQ(frame[1], 0U);
    EXPECT_EQ(frame[2], 0U);
    EXPECT_EQ(frame[3], 0U);
    const auto received = receiver.ProcessPacket(receiverPeer, frame);
    ASSERT_TRUE(received);
    EXPECT_EQ(received->Plaintext, plaintext);
}

TEST(Given_WireGuardTunnel,
     When_EstablishedWireGuardSessionAndSendingKeepalive_Then_EmptyPayloadRoundTrips)
{
    tailgate::wgengine::wireguard::WireGuardTunnel::Key firstPrivateKey{};
    firstPrivateKey[1] = 1;
    tailgate::wgengine::wireguard::WireGuardTunnel::Key secondPrivateKey{};
    secondPrivateKey[1] = 2;
    tailgate::wgengine::wireguard::WireGuardTunnel first(firstPrivateKey);
    tailgate::wgengine::wireguard::WireGuardTunnel second(secondPrivateKey);
    const auto firstPeer =
        first.AddPeer(tailgate::crypto::X25519PublicFromPrivate(secondPrivateKey));
    const auto secondPeer =
        second.AddPeer(tailgate::crypto::X25519PublicFromPrivate(firstPrivateKey));
    const auto initiation = first.CreateHandshake(firstPeer);
    const auto accepted = second.ProcessPacket(secondPeer, initiation);
    ASSERT_TRUE(accepted.has_value());
    const auto completed = first.ProcessPacket(firstPeer, accepted->Reply);
    ASSERT_TRUE(completed.has_value());
    const bool confirmationAccepted =
        second.ProcessPacket(secondPeer, completed->Reply).has_value();
    const std::vector<std::uint8_t> encrypted = first.Encrypt(firstPeer, {});
    const auto decrypted = second.ProcessPacket(secondPeer, encrypted);
    ASSERT_TRUE(decrypted.has_value());

    EXPECT_TRUE(confirmationAccepted);
    EXPECT_TRUE(decrypted->Plaintext.empty());
}

TEST(Given_WireGuardTunnel,
     When_EstablishedWireGuardSessionAndRekeyed_Then_BidirectionalDataUsesNewSession)
{
    tailgate::wgengine::wireguard::WireGuardTunnel::Key initiatorPrivateKey{};
    initiatorPrivateKey[1] = 1;
    tailgate::wgengine::wireguard::WireGuardTunnel::Key responderPrivateKey{};
    responderPrivateKey[1] = 2;
    tailgate::wgengine::wireguard::WireGuardTunnel initiator(initiatorPrivateKey);
    tailgate::wgengine::wireguard::WireGuardTunnel responder(responderPrivateKey);
    const auto initiatorPeer =
        initiator.AddPeer(tailgate::crypto::X25519PublicFromPrivate(responderPrivateKey));
    const auto responderPeer =
        responder.AddPeer(tailgate::crypto::X25519PublicFromPrivate(initiatorPrivateKey));
    const auto initialInitiation = initiator.CreateHandshake(initiatorPeer);
    const auto initialResponse = responder.ProcessPacket(responderPeer, initialInitiation);
    ASSERT_TRUE(initialResponse.has_value());
    const auto initialCompletion = initiator.ProcessPacket(initiatorPeer, initialResponse->Reply);
    ASSERT_TRUE(initialCompletion.has_value());
    const bool initialConfirmationAccepted =
        responder.ProcessPacket(responderPeer, initialCompletion->Reply).has_value();
    const auto rekeyInitiation = initiator.CreateHandshake(initiatorPeer);
    const auto rekeyResponse = responder.ProcessPacket(responderPeer, rekeyInitiation);
    ASSERT_TRUE(rekeyResponse.has_value());
    const auto rekeyCompletion = initiator.ProcessPacket(initiatorPeer, rekeyResponse->Reply);
    ASSERT_TRUE(rekeyCompletion.has_value());
    const bool rekeyConfirmationAccepted =
        responder.ProcessPacket(responderPeer, rekeyCompletion->Reply).has_value();
    const std::vector<std::uint8_t> request{0x45, 0x00, 0x00, 0x04};
    const auto encryptedRequest = initiator.Encrypt(initiatorPeer, request);
    const auto decryptedRequest = responder.ProcessPacket(responderPeer, encryptedRequest);
    ASSERT_TRUE(decryptedRequest.has_value());
    const std::vector<std::uint8_t> response{0x45, 0x00, 0x00, 0x05, 0x00};
    const auto encryptedResponse = responder.Encrypt(responderPeer, response);
    const auto decryptedResponse = initiator.ProcessPacket(initiatorPeer, encryptedResponse);
    ASSERT_TRUE(decryptedResponse.has_value());

    EXPECT_TRUE(initialConfirmationAccepted);
    EXPECT_TRUE(rekeyResponse->SessionEstablished);
    EXPECT_TRUE(rekeyConfirmationAccepted);
    EXPECT_EQ(decryptedRequest->Plaintext, request);
    EXPECT_EQ(decryptedResponse->Plaintext, response);
}

TEST(Given_WireGuardTunnel,
     When_DuplicateHandshakeInitiationAndOneResponseIsConfirmed_Then_SessionRemainsUsable)
{
    tailgate::wgengine::wireguard::WireGuardTunnel::Key initiatorPrivateKey{};
    initiatorPrivateKey[1] = 1;
    tailgate::wgengine::wireguard::WireGuardTunnel::Key responderPrivateKey{};
    responderPrivateKey[1] = 2;
    tailgate::wgengine::wireguard::WireGuardTunnel initiator(initiatorPrivateKey);
    tailgate::wgengine::wireguard::WireGuardTunnel responder(responderPrivateKey);
    const auto initiatorPeer =
        initiator.AddPeer(tailgate::crypto::X25519PublicFromPrivate(responderPrivateKey));
    const auto responderPeer =
        responder.AddPeer(tailgate::crypto::X25519PublicFromPrivate(initiatorPrivateKey));
    const std::vector<std::uint8_t> initiation = initiator.CreateHandshake(initiatorPeer);

    const auto firstResponse = responder.ProcessPacket(responderPeer, initiation);
    const auto duplicateResponse = responder.ProcessPacket(responderPeer, initiation);
    ASSERT_TRUE(firstResponse.has_value());
    const auto completion = initiator.ProcessPacket(initiatorPeer, firstResponse->Reply);
    ASSERT_TRUE(completion.has_value());
    const bool confirmationAccepted =
        responder.ProcessPacket(responderPeer, completion->Reply).has_value();
    const std::vector<std::uint8_t> request{0x45, 0x00, 0x00, 0x04};
    const auto encryptedRequest = initiator.Encrypt(initiatorPeer, request);
    const auto decryptedRequest = responder.ProcessPacket(responderPeer, encryptedRequest);
    ASSERT_TRUE(decryptedRequest.has_value());

    EXPECT_FALSE(duplicateResponse.has_value());
    EXPECT_TRUE(confirmationAccepted);
    EXPECT_EQ(decryptedRequest->Plaintext, request);
}

TEST(Given_WireGuardTunnel,
     When_InitiatorRestartsAfterEstablishedSession_Then_PeerAcceptsReplacementSession)
{
    WireGuardTunnel::Key initiatorPrivateKey{};
    initiatorPrivateKey[1] = 1;
    WireGuardTunnel::Key responderPrivateKey{};
    responderPrivateKey[1] = 2;
    WireGuardTunnel responder(responderPrivateKey);
    const WireGuardTunnel::PeerId responderPeer =
        responder.AddPeer(tailgate::crypto::X25519PublicFromPrivate(initiatorPrivateKey));
    bool initialSessionEstablished = false;
    {
        WireGuardTunnel initiator(initiatorPrivateKey);
        const WireGuardTunnel::PeerId initiatorPeer =
            initiator.AddPeer(tailgate::crypto::X25519PublicFromPrivate(responderPrivateKey));
        initialSessionEstablished =
            EstablishSession(initiator, initiatorPeer, responder, responderPeer);
    }
    ASSERT_TRUE(initialSessionEstablished);
    const std::vector<std::uint8_t> plaintext{0x45, 0x00, 0x00, 0x04};

    const RestartExchangeResult result = ExchangeAfterRestart(
        initiatorPrivateKey, responderPrivateKey, responder, responderPeer, plaintext);

    EXPECT_TRUE(result.SessionEstablished);
    EXPECT_EQ(result.Plaintext, plaintext);
}

TEST(Given_WireGuardTunnel, When_MorePeersThanOneUpstreamDeviceAndAdded_Then_TunnelShardsThem)
{
    tailgate::wgengine::wireguard::WireGuardTunnel::Key privateKey{};
    privateKey[1] = 1;
    tailgate::wgengine::wireguard::WireGuardTunnel tunnel(privateKey);
    bool allPeersSessionless = true;

    for (std::uint8_t index = 2; index < 24; ++index)
    {
        tailgate::wgengine::wireguard::WireGuardTunnel::Key peerPrivateKey{};
        peerPrivateKey[1] = index;
        const auto peer = tunnel.AddPeer(tailgate::crypto::X25519PublicFromPrivate(peerPrivateKey));
        allPeersSessionless = allPeersSessionless && !tunnel.HasSession(peer);
    }

    EXPECT_TRUE(allPeersSessionless);
}

TEST(Given_WireGuardTunnel,
     When_SharedTransportWithMultiplePeersAndInitiationArrives_Then_PeerIsIdentified)
{
    tailgate::wgengine::wireguard::WireGuardTunnel::Key receiverPrivateKey{};
    receiverPrivateKey[1] = 1;
    tailgate::wgengine::wireguard::WireGuardTunnel::Key firstPrivateKey{};
    firstPrivateKey[1] = 2;
    tailgate::wgengine::wireguard::WireGuardTunnel::Key secondPrivateKey{};
    secondPrivateKey[1] = 3;
    tailgate::wgengine::wireguard::WireGuardTunnel receiver(receiverPrivateKey);
    (void)receiver.AddPeer(tailgate::crypto::X25519PublicFromPrivate(firstPrivateKey));
    const auto secondPeer =
        receiver.AddPeer(tailgate::crypto::X25519PublicFromPrivate(secondPrivateKey));
    tailgate::wgengine::wireguard::WireGuardTunnel sender(secondPrivateKey);
    const auto receiverPeer =
        sender.AddPeer(tailgate::crypto::X25519PublicFromPrivate(receiverPrivateKey));
    const std::vector<std::uint8_t> initiation = sender.CreateHandshake(receiverPeer);

    const auto received = receiver.ProcessPacket(initiation);
    ASSERT_TRUE(received.has_value());

    EXPECT_EQ(received->Peer, secondPeer);
    EXPECT_TRUE(received->SessionEstablished);
}

TEST(Given_WireGuardTunnel, When_DataArrivesFromSeveralPeersAndRekeys_Then_AuthenticationStillSelectsPeer)
{
    const auto receiverPrivate = tailgate::crypto::GeneratePrivateKey();
    const auto firstPrivate = tailgate::crypto::GeneratePrivateKey();
    const auto secondPrivate = tailgate::crypto::GeneratePrivateKey();
    WireGuardTunnel receiver(receiverPrivate);
    WireGuardTunnel first(firstPrivate);
    WireGuardTunnel second(secondPrivate);
    const auto firstAtReceiver = receiver.AddPeer(tailgate::crypto::X25519PublicFromPrivate(firstPrivate));
    const auto secondAtReceiver = receiver.AddPeer(tailgate::crypto::X25519PublicFromPrivate(secondPrivate));
    const auto receiverPublic = tailgate::crypto::X25519PublicFromPrivate(receiverPrivate);
    const auto receiverAtFirst = first.AddPeer(receiverPublic);
    const auto receiverAtSecond = second.AddPeer(receiverPublic);
    ASSERT_TRUE(EstablishSession(first, receiverAtFirst, receiver, firstAtReceiver));
    ASSERT_TRUE(EstablishSession(second, receiverAtSecond, receiver, secondAtReceiver));

    const std::vector<std::uint8_t> plaintext{0x45, 0, 0, 4};
    const auto firstFrame = first.Encrypt(receiverAtFirst, plaintext);
    auto received = receiver.ProcessPacket(firstFrame);
    ASSERT_TRUE(received);
    EXPECT_EQ(received->Peer, firstAtReceiver);
    EXPECT_EQ(received->Plaintext, plaintext);
    EXPECT_FALSE(receiver.ProcessPacket(firstFrame));
    auto tampered = first.Encrypt(receiverAtFirst, plaintext);
    tampered.back() ^= 1U;
    EXPECT_FALSE(receiver.ProcessPacket(tampered));
    const auto secondFrame = second.Encrypt(receiverAtSecond, plaintext);
    received = receiver.ProcessPacket(secondFrame);
    ASSERT_TRUE(received);
    EXPECT_EQ(received->Peer, secondAtReceiver);
    received = receiver.ProcessPacket(first.Encrypt(receiverAtFirst, plaintext));
    ASSERT_TRUE(received);
    EXPECT_EQ(received->Peer, firstAtReceiver);

    ASSERT_TRUE(EstablishSession(first, receiverAtFirst, receiver, firstAtReceiver));
    received = receiver.ProcessPacket(first.Encrypt(receiverAtFirst, plaintext));
    ASSERT_TRUE(received);
    EXPECT_EQ(received->Peer, firstAtReceiver);
    EXPECT_EQ(received->Plaintext, plaintext);
}

TEST(Given_WireGuardTunnel, When_EncryptingBatchInline_Then_PeerReceivesFramesInOrder)
{
    const auto senderPrivate = tailgate::crypto::GeneratePrivateKey();
    const auto receiverPrivate = tailgate::crypto::GeneratePrivateKey();
    WireGuardTunnel sender(senderPrivate);
    WireGuardTunnel receiver(receiverPrivate);
    const auto senderPeer = sender.AddPeer(tailgate::crypto::X25519PublicFromPrivate(receiverPrivate));
    const auto receiverPeer = receiver.AddPeer(tailgate::crypto::X25519PublicFromPrivate(senderPrivate));
    ASSERT_TRUE(EstablishSession(sender, senderPeer, receiver, receiverPeer));

    std::vector<tailgate::types::nettype::PacketBuffer> plaintexts;
    for (std::uint8_t index = 0; index < 9; ++index)
    {
        const std::size_t size = index == 4 ? 40U : 25U;
        std::vector<std::uint8_t> packet(size, index);
        packet[0] = 0x45;
        packet[2] = 0;
        packet[3] = static_cast<std::uint8_t>(size);
        plaintexts.push_back(tailgate::types::nettype::PacketBuffer::CopyFrom(packet));
    }
    std::vector<tailgate::types::nettype::PacketBuffer> frames;
    sender.EncryptBatch(senderPeer, plaintexts, frames, nullptr);
    ASSERT_EQ(frames.size(), plaintexts.size());
    for (std::size_t index = 0; index < frames.size(); ++index)
    {
        const auto received = receiver.ProcessPacket(receiverPeer, frames[index]);
        ASSERT_TRUE(received) << "index=" << index;
        EXPECT_EQ(received->Plaintext, plaintexts[index]) << "index=" << index;
        EXPECT_FALSE(receiver.ProcessPacket(receiverPeer, frames[index]));
    }
}

TEST(Given_WireGuardTunnel, When_ResponderIsUnderLoad_Then_CookieReplyCompletesHandshake)
{
    WireGuardTunnel::Key initiatorPrivateKey{};
    initiatorPrivateKey[1] = 1;
    WireGuardTunnel::Key responderPrivateKey{};
    responderPrivateKey[1] = 2;

    WireGuardTunnel initiator(initiatorPrivateKey);
    WireGuardTunnel responder(responderPrivateKey);
    const WireGuardTunnel::PeerId initiatorPeer =
        initiator.AddPeer(tailgate::crypto::X25519PublicFromPrivate(responderPrivateKey));
    const WireGuardTunnel::PeerId responderPeer =
        responder.AddPeer(tailgate::crypto::X25519PublicFromPrivate(initiatorPrivateKey));

    responder.SetUnderLoad(true);
    EXPECT_TRUE(responder.UnderLoad());

    const std::array<std::uint8_t, 6> endpoint{192, 0, 2, 10, 0xA2, 0xA9};
    const std::vector<std::uint8_t> init1 = initiator.CreateHandshake(initiatorPeer);

    // Corrupted mac1 under load is rejected immediately
    std::vector<std::uint8_t> badMac1 = init1;
    badMac1[badMac1.size() - 20] ^= 0xFF;
    EXPECT_FALSE(responder.ProcessPacket(responderPeer, badMac1, endpoint).has_value());

    // Valid mac1 without mac2 triggers a 64-byte cookie reply (type 3)
    const auto cookieReply = responder.ProcessPacket(responderPeer, init1, endpoint);
    ASSERT_TRUE(cookieReply.has_value());
    EXPECT_FALSE(cookieReply->SessionEstablished);
    ASSERT_EQ(cookieReply->Reply.size(), 64U);
    EXPECT_EQ(cookieReply->Reply[0], 3U);

    // Initiator consumes cookie reply and re-initiates with valid mac2
    ASSERT_TRUE(initiator.ProcessPacket(initiatorPeer, cookieReply->Reply).has_value());
    const std::vector<std::uint8_t> init2 = initiator.CreateHandshake(initiatorPeer);
    const auto response = responder.ProcessPacket(responderPeer, init2, endpoint);
    ASSERT_TRUE(response.has_value());
    EXPECT_TRUE(response->SessionEstablished);
    ASSERT_FALSE(response->Reply.empty());

    const auto completion = initiator.ProcessPacket(initiatorPeer, response->Reply);
    ASSERT_TRUE(completion.has_value());
    EXPECT_TRUE(responder.ProcessPacket(responderPeer, completion->Reply).has_value());
}
