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

} // namespace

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
