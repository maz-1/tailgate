#include "tailgate/wgengine/wireguard/Tunnel.h"

#include <algorithm>
#include <array>
#include <cstring>
#include <format>
#include <limits>
#include <stdexcept>

#include <sodium.h>

extern "C"
{
#if defined(__GNUC__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wpedantic"
#endif
#include "hybrid/WireGuardHybrid.h"
#include <wireguard.h>
#if defined(__GNUC__)
#pragma GCC diagnostic pop
#endif
}

#include <tailgate/base/Logging.h>
#include <tailgate/base/TaskPool.h>
#include <tailgate/crypto/Chacha20Poly1305.h>
#include <tailgate/wgengine/wireguard/ReplayWindow.h>

namespace tailgate::wgengine::wireguard
{

using tailgate::base::Log;
using tailgate::base::LogLevel;

namespace
{

constexpr std::size_t WireGuardCounterSize = 8;
constexpr std::size_t WireGuardPaddingAlignment = 16;
constexpr std::uint32_t HandshakeLoadWindowMs = 1000U;
constexpr std::uint32_t HandshakeRateThresholdPerSecond = 32U;
constexpr std::uint8_t Ipv4Version = 4;
constexpr std::uint8_t Ipv6Version = 6;
constexpr std::size_t Ipv4MinimumHeaderSize = 4;
constexpr std::size_t Ipv6MinimumHeaderSize = 6;
constexpr std::size_t Ipv6HeaderSize = 40;
constexpr std::size_t WireGuardNonceSize = crypto_aead_chacha20poly1305_ietf_NPUBBYTES;

constexpr std::uint8_t HybridRetryFlag = 0x80; // bit 31 of the little-endian type

bool IsHybridFrame(std::span<const std::uint8_t> packet) noexcept
{
    return (packet.size() == TG_WG_HYBRID_INIT_SIZE || packet.size() == TG_WG_HYBRID_RESP_SIZE) &&
           packet[1] == 0 && packet[2] == 0 && (packet[3] == 0 || packet[3] == HybridRetryFlag) &&
           ((packet[0] == MESSAGE_HANDSHAKE_INITIATION &&
             packet.size() == TG_WG_HYBRID_INIT_SIZE) ||
            (packet[0] == MESSAGE_HANDSHAKE_RESPONSE && packet.size() == TG_WG_HYBRID_RESP_SIZE));
}

std::uint8_t MessageType(std::span<const std::uint8_t> packet) noexcept
{
    return IsHybridFrame(packet) ? packet.front()
                                 : wireguard_get_message_type(packet.data(), packet.size());
}

// Index fields are opaque four-byte tokens in wireguard-lwip. Preserve their exact byte
// representation.
std::uint32_t PacketIndex(std::span<const std::uint8_t> packet, std::size_t offset) noexcept
{
    std::uint32_t value;
    std::memcpy(&value, packet.data() + offset, sizeof(value));
    return value;
}

std::uint64_t ReadCounter(const std::uint8_t* bytes)
{
    std::uint64_t value = 0;
    for (std::size_t index = 0; index < WireGuardCounterSize; ++index)
    {
        value |= static_cast<std::uint64_t>(bytes[index]) << (index * 8);
    }
    return value;
}

void WriteCounter(std::uint8_t* bytes, std::uint64_t value)
{
    for (std::size_t index = 0; index < WireGuardCounterSize; ++index)
    {
        bytes[index] = static_cast<std::uint8_t>(value >> (index * 8));
    }
}

#if !TAILGATE_EMBEDDED_FASTPATH
void EnsureSodium()
{
    static const bool initialized = []()
    {
        if (sodium_init() < 0)
        {
            throw std::runtime_error("Libsodium initialization failed.");
        }
        return true;
    }();
    (void)initialized;
}
#endif

// wireguard-lwip allows one initiation per peer per 500 ms, but it subtracts the timestamps in the
// wrong order: `last_initiation_rx - now` wraps to a huge value as soon as the two calls are a
// millisecond apart, so the guard only ever fires when two initiations land in the same
// millisecond, and then it discards a legitimate rekey. Retire that equality; floods stay limited
// by the MAC2/cookie exchange above us and by the initiator's own retry pacing.
void AvoidInitiationRateLimitCollision(wireguard_peer& peer) noexcept
{
    const std::uint32_t now = wireguard_sys_now();
    if (peer.last_initiation_rx == now)
    {
        peer.last_initiation_rx = now - 1;
    }
}

std::array<std::uint8_t, WireGuardNonceSize> TransportNonce(std::uint64_t counter)
{
    std::array<std::uint8_t, WireGuardNonceSize> nonce{};
    WriteCounter(nonce.data() + 4, counter);
    return nonce;
}

// Encrypts one frame at an explicit counter. Callers own the counter, which lets a batch reserve a
// contiguous range up front and keep the on-wire order even when workers run in parallel.
// `input` may alias `output`: both implementations support in-place encryption.
void EncryptTransportAt(std::uint8_t* output,
                        const std::uint8_t* input,
                        std::size_t inputSize,
                        const wireguard_keypair& keypair,
                        std::uint64_t counter)
{
#if TAILGATE_EMBEDDED_FASTPATH
    const auto nonce = TransportNonce(counter);
    tailgate::crypto::Chacha20Poly1305Encrypt(
        output, input, inputSize, keypair.sending_key, nonce.data());
#else
    EnsureSodium();
    constexpr std::uint8_t EmptyPayload = 0;
    const std::uint8_t* plaintext = inputSize == 0 ? &EmptyPayload : input;
    const auto nonce = TransportNonce(counter);
    unsigned long long encryptedSize = 0;
    if (crypto_aead_chacha20poly1305_ietf_encrypt(output,
                                                  &encryptedSize,
                                                  plaintext,
                                                  static_cast<unsigned long long>(inputSize),
                                                  nullptr,
                                                  0,
                                                  nullptr,
                                                  nonce.data(),
                                                  keypair.sending_key) != 0 ||
        encryptedSize != inputSize + WIREGUARD_AUTHTAG_LEN)
    {
        throw std::runtime_error("WireGuard transport encryption failed.");
    }
#endif
}

std::size_t PaddedLength(std::size_t size) noexcept
{
    return (size + WireGuardPaddingAlignment - 1U) & ~(WireGuardPaddingAlignment - 1U);
}

// Builds the whole transport frame in pooled storage: header, once-copied plaintext, zeroed padding
// tail and tag. The ciphertext replaces the plaintext in place, so no scratch buffer is involved.
void PrepareTransportFrame(const wireguard_keypair& keypair,
                           std::uint64_t counter,
                           std::span<const std::uint8_t> plaintext,
                           tailgate::types::nettype::PacketBuffer& frame)
{
    const std::size_t paddedLength = PaddedLength(plaintext.size());
    const std::size_t frameSize =
        sizeof(message_transport_data) + paddedLength + WIREGUARD_AUTHTAG_LEN;
    if (!frame.Valid() || frame.Capacity() < frameSize)
    {
        frame = tailgate::types::nettype::PacketBuffer::Reserve(frameSize);
    }
    auto* header = reinterpret_cast<message_transport_data*>(frame.Data());
    header->type = MESSAGE_TRANSPORT_DATA;
    std::fill(std::begin(header->reserved), std::end(header->reserved), 0);
    header->receiver = keypair.remote_index;
    WriteCounter(header->counter, counter);
    std::uint8_t* const payload = frame.Data() + sizeof(message_transport_data);
    if (!plaintext.empty())
    {
        std::copy(plaintext.begin(), plaintext.end(), payload);
    }
    std::fill(payload + plaintext.size(),
              payload + static_cast<std::ptrdiff_t>(paddedLength),
              0);
    frame.Resize(frameSize);
}

void BuildTransportFrame(const wireguard_keypair& keypair,
                         std::uint64_t counter,
                         std::span<const std::uint8_t> plaintext,
                         tailgate::types::nettype::PacketBuffer& frame)
{
    PrepareTransportFrame(keypair, counter, plaintext, frame);
    auto* header = reinterpret_cast<message_transport_data*>(frame.Data());
    EncryptTransportAt(
        header->enc_packet, header->enc_packet, PaddedLength(plaintext.size()), keypair, counter);
}

void NoteTransportSent(wireguard_peer& peer, wireguard_keypair& keypair)
{
    const std::uint32_t now = wireguard_sys_now();
    keypair.last_tx = now;
    peer.last_tx = now;
    if (keypair.sending_counter >= REKEY_AFTER_MESSAGES ||
        (keypair.initiator && wireguard_expired(keypair.keypair_millis, REKEY_AFTER_TIME)))
    {
        peer.send_handshake = true;
    }
}

bool DecryptTransport(std::uint8_t* output,
                      const std::uint8_t* input,
                      std::size_t inputSize,
                      std::uint64_t counter,
                      const wireguard_keypair& keypair)
{
#if TAILGATE_EMBEDDED_FASTPATH
    if (inputSize < WIREGUARD_AUTHTAG_LEN)
    {
        return false;
    }
    std::uint8_t emptyPlaintext = 0;
    std::uint8_t* plaintext = inputSize == WIREGUARD_AUTHTAG_LEN ? &emptyPlaintext : output;
    const auto nonce = TransportNonce(counter);
    return tailgate::crypto::Chacha20Poly1305Decrypt(
        plaintext, input, inputSize, keypair.receiving_key, nonce.data());
#else
    EnsureSodium();
    std::uint8_t emptyPlaintext = 0;
    std::uint8_t* plaintext = inputSize == WIREGUARD_AUTHTAG_LEN ? &emptyPlaintext : output;
    const auto nonce = TransportNonce(counter);
    unsigned long long decryptedSize = 0;
    if (crypto_aead_chacha20poly1305_ietf_decrypt(plaintext,
                                                  &decryptedSize,
                                                  nullptr,
                                                  input,
                                                  static_cast<unsigned long long>(inputSize),
                                                  nullptr,
                                                  0,
                                                  nonce.data(),
                                                  keypair.receiving_key) != 0)
    {
        return false;
    }
    return decryptedSize + WIREGUARD_AUTHTAG_LEN == inputSize;
#endif
}

wireguard_keypair* FindSendingKeypair(wireguard_peer& peer)
{
    wireguard_keypair* keypair = &peer.curr_keypair;
    if (keypair->valid && !keypair->initiator && keypair->last_rx == 0)
    {
        keypair = &peer.prev_keypair;
    }
    if (!keypair->valid || (!keypair->initiator && keypair->last_rx == 0) ||
        wireguard_expired(keypair->keypair_millis, REJECT_AFTER_TIME) ||
        keypair->sending_counter >= REJECT_AFTER_MESSAGES)
    {
        return nullptr;
    }
    return keypair;
}

const wireguard_keypair* FindSendingKeypair(const wireguard_peer& peer)
{
    const wireguard_keypair* keypair = &peer.curr_keypair;
    if (keypair->valid && !keypair->initiator && keypair->last_rx == 0)
    {
        keypair = &peer.prev_keypair;
    }
    if (!keypair->valid || (!keypair->initiator && keypair->last_rx == 0) ||
        wireguard_expired(keypair->keypair_millis, REJECT_AFTER_TIME) ||
        keypair->sending_counter >= REJECT_AFTER_MESSAGES)
    {
        return nullptr;
    }
    return keypair;
}

} // namespace

class WireGuardTunnel::Impl
{
public:
    class PeerReference
    {
    public:
        PeerReference(wireguard_device* device, wireguard_peer* peer)
            : m_device(device), m_peer(peer)
        {
        }

        [[nodiscard]] wireguard_device* Device() const noexcept
        {
            return m_device;
        }

        [[nodiscard]] wireguard_peer* Peer() const noexcept
        {
            return m_peer;
        }

        struct KemDeleter
        {
            void operator()(tg_wg_kem_pending* pending) const noexcept
            {
                tg_wg_hybrid_free(pending);
            }
        };

        bool Allowed = true;
        bool HybridRequired = false;
        std::unique_ptr<tg_wg_kem_pending, KemDeleter> PendingKem;
        std::uint32_t LastMacIndex = 0;

        void RememberMac(std::span<const std::uint8_t> message) noexcept
        {
            std::memcpy(m_peer->handshake_mac1,
                        message.data() + message.size() - 2 * WIREGUARD_COOKIE_LEN,
                        WIREGUARD_COOKIE_LEN);
            m_peer->handshake_mac1_valid = true;
            LastMacIndex = PacketIndex(message, 4);
        }

        void AbandonHandshake() noexcept
        {
            PendingKem.reset();
            sodium_memzero(&m_peer->handshake, sizeof(m_peer->handshake));
            m_peer->handshake_mac1_valid = false;
        }

        void Retire() noexcept
        {
            Allowed = false;
            AbandonHandshake();
            keypair_destroy(&m_peer->curr_keypair);
            keypair_destroy(&m_peer->prev_keypair);
            keypair_destroy(&m_peer->next_keypair);
            sodium_memzero(m_peer->cookie, sizeof(m_peer->cookie));
            sodium_memzero(m_peer->handshake_mac1, sizeof(m_peer->handshake_mac1));
            m_peer->cookie_millis = 0;
            m_peer->last_rx = m_peer->last_tx = 0;
            m_peer->last_initiation_rx = m_peer->last_initiation_tx = 0;
            m_peer->active = m_peer->send_handshake = false;
            LastMacIndex = 0;
            HybridRequired = false;
            m_hybridIndices = {};
            m_replaySessions.clear();
            // Preserve the identity, its PSK and authenticated timestamp high-water mark:
            // re-adding the same node key must not make an old initiation usable again.
        }

        void ExpirePendingKem() noexcept
        {
            if (PendingKem && wireguard_expired(m_peer->last_initiation_tx, REJECT_AFTER_TIME))
            {
                AbandonHandshake();
            }
        }

        bool IsHybrid(const wireguard_keypair& keypair) const noexcept
        {
            return keypair.valid && keypair.local_index != 0 &&
                   std::find(m_hybridIndices.begin(), m_hybridIndices.end(), keypair.local_index) !=
                       m_hybridIndices.end();
        }

        void StartSession(bool initiator, bool hybrid) noexcept
        {
            const std::uint32_t newIndex = m_peer->handshake.local_index;
            wireguard_start_session(m_peer, initiator);
            PendingKem.reset();
            // lwIP rotates whole keypairs between current, next and previous. Preserve the
            // protocol with each live index rather than with a slot or the latest peer policy.
            const auto hybridIndex = [&](const wireguard_keypair& pair) -> std::uint32_t
            {
                return pair.valid && (pair.local_index == newIndex ? hybrid : IsHybrid(pair))
                           ? pair.local_index
                           : 0;
            };
            m_hybridIndices = {hybridIndex(m_peer->curr_keypair),
                               hybridIndex(m_peer->prev_keypair),
                               hybridIndex(m_peer->next_keypair)};
        }

        ReplayWindow& ReplayFor(const wireguard_keypair& keypair)
        {
            auto found = std::find_if(m_replaySessions.begin(),
                                      m_replaySessions.end(),
                                      [&](const SessionReplay& session)
                                      {
                                          return session.LocalIndex == keypair.local_index &&
                                                 session.StartedAt == keypair.keypair_millis;
                                      });
            if (found != m_replaySessions.end())
            {
                return found->Window;
            }
            constexpr std::size_t maximumRetainedSessions = 3;
            if (m_replaySessions.size() == maximumRetainedSessions)
            {
                m_replaySessions.erase(m_replaySessions.begin());
            }
            m_replaySessions.push_back(SessionReplay{.LocalIndex = keypair.local_index,
                                                     .StartedAt = keypair.keypair_millis,
                                                     .Window = {}});
            return m_replaySessions.back().Window;
        }

    private:
        struct SessionReplay
        {
            std::uint32_t LocalIndex = 0;
            std::uint32_t StartedAt = 0;
            ReplayWindow Window;
        };

        wireguard_device* m_device;
        wireguard_peer* m_peer;
        std::array<std::uint32_t, 3> m_hybridIndices{};
        std::vector<SessionReplay> m_replaySessions;
    };

    explicit Impl(const Key& privateKey) : PrivateKey(privateKey)
    {
        wireguard_init();
        AddDevice();
    }

    ~Impl()
    {
        // The C device contains ephemeral DH state and active transport keys as well as identity.
        for (auto& device : Devices)
        {
            sodium_memzero(device.get(), sizeof(*device));
        }
        sodium_memzero(PrivateKey.data(), PrivateKey.size());
    }

    wireguard_device& AddDevice()
    {
        auto device = std::make_unique<wireguard_device>();
        if (!wireguard_device_init(device.get(), PrivateKey.data()))
        {
            throw std::runtime_error("Failed to initialize WireGuard device.");
        }
        Devices.push_back(std::move(device));
        return *Devices.back();
    }

    PeerReference& GetPeer(PeerId id)
    {
        if (id >= Peers.size() || Peers[id].Peer() == nullptr)
        {
            throw std::out_of_range("Invalid WireGuard peer.");
        }
        return Peers[id];
    }

    const PeerReference& GetPeer(PeerId id) const
    {
        if (id >= Peers.size() || Peers[id].Peer() == nullptr)
        {
            throw std::out_of_range("Invalid WireGuard peer.");
        }
        return Peers[id];
    }

    [[nodiscard]] bool RecordHandshakeAndIsUnderLoad() noexcept
    {
        const std::uint32_t now = wireguard_sys_now();
        if (HandshakeWindowStartMs == 0 || (now - HandshakeWindowStartMs) >= HandshakeLoadWindowMs)
        {
            HandshakeWindowStartMs = now;
            HandshakeWindowCount = 1;
        }
        else
        {
            ++HandshakeWindowCount;
        }
        return ManualUnderLoad || HandshakeWindowCount > HandshakeRateThresholdPerSecond;
    }

    [[nodiscard]] std::optional<ReceivedPacket>
    ReceiveInitiation(std::optional<PeerId> expected,
                      std::span<const std::uint8_t> packet,
                      std::span<const std::uint8_t> sourceEndpoint)
    {
        const bool hybrid = packet.size() == TG_WG_HYBRID_INIT_SIZE;
        PeerReference* reference = expected ? &GetPeer(*expected) : nullptr;
        if (reference && (!reference->Allowed || reference->HybridRequired != hybrid))
        {
            return std::nullopt;
        }
        // Device shards share one node identity. Use a single cookie secret regardless of
        // whether the path already knows the source peer or needs to discover it.
        auto* cookieDevice = Devices.front().get();
        const std::size_t mac1Offset = packet.size() - 2 * WIREGUARD_COOKIE_LEN;
        const auto* mac1 = packet.data() + mac1Offset;
        if (!wireguard_check_mac1(cookieDevice, packet.data(), mac1Offset, mac1))
        {
            return std::nullopt;
        }
        if (RecordHandshakeAndIsUnderLoad())
        {
            // UDP challenges bind the IP and port. A relayed frame has a peer identity,
            // not an IP: bind its challenge to that key in a disjoint (32-byte) domain.
            std::array<std::uint8_t, WIREGUARD_PUBLIC_KEY_LEN> source{};
            if (sourceEndpoint.empty() && reference)
            {
                sourceEndpoint = reference->Peer()->public_key;
            }
            else if (sourceEndpoint.size() != 6 && sourceEndpoint.size() != 18)
            {
                return std::nullopt;
            }
            std::copy(sourceEndpoint.begin(), sourceEndpoint.end(), source.begin());
            const auto mac2Offset = packet.size() - WIREGUARD_COOKIE_LEN;
            if (!wireguard_check_mac2(cookieDevice,
                                      packet.data(),
                                      mac2Offset,
                                      source.data(),
                                      sourceEndpoint.size(),
                                      packet.data() + mac2Offset))
            {
                message_cookie_reply reply{};
                wireguard_create_cookie_reply(cookieDevice,
                                              &reply,
                                              mac1,
                                              PacketIndex(packet, 4),
                                              source.data(),
                                              sourceEndpoint.size());
                const auto* begin = reinterpret_cast<const std::uint8_t*>(&reply);
                return ReceivedPacket{.Peer = expected.value_or(std::numeric_limits<PeerId>::max()),
                                      .Plaintext = {},
                                      .Reply = {begin, begin + sizeof(reply)},
                                      .SessionEstablished = false,
                                      .Authenticated = false};
            }
        }

        // Resolve the encrypted static identity before the legacy parser can mutate the
        // peer's timestamp/handshake state. A DERP-supplied identity is only a hint.
        if (reference)
        {
            if (!hybrid &&
                tg_wg_lookup_initiator(reference->Device(), packet.data(), packet.size()) !=
                    reference->Peer())
            {
                return std::nullopt;
            }
        }
        else
        {
            for (const auto& device : Devices)
            {
                auto* peer = tg_wg_lookup_initiator(device.get(), packet.data(), packet.size());
                if (!peer)
                {
                    continue;
                }
                const auto found = std::find_if(Peers.begin(),
                                                Peers.end(),
                                                [peer](const PeerReference& candidate)
                                                {
                                                    return candidate.Peer() == peer;
                                                });
                if (found != Peers.end())
                {
                    reference = &*found;
                    expected = static_cast<PeerId>(found - Peers.begin());
                }
                break;
            }
            if (!reference || !reference->Allowed || reference->HybridRequired != hybrid)
            {
                return std::nullopt;
            }
        }
        auto* device = reference->Device();
        auto* peer = reference->Peer();
        std::vector<std::uint8_t> response;
        if (hybrid)
        {
            response.resize(TG_WG_HYBRID_RESP_SIZE);
            if (!tg_wg_hybrid_respond(
                    device, peer, packet.data(), packet.size(), response.data(), response.size()))
            {
                return std::nullopt;
            }
        }
        else
        {
            message_handshake_initiation initiation{};
            message_handshake_response reply{};
            std::memcpy(&initiation, packet.data(), sizeof(initiation));
            AvoidInitiationRateLimitCollision(*peer);
            if (wireguard_process_initiation_message(device, &initiation) != peer ||
                !wireguard_create_handshake_response(device, peer, &reply))
            {
                return std::nullopt;
            }
            const auto* begin = reinterpret_cast<const std::uint8_t*>(&reply);
            response.assign(begin, begin + sizeof(reply));
        }
        reference->StartSession(false, hybrid);
        reference->RememberMac(response);
        return ReceivedPacket{.Peer = *expected,
                              .Plaintext = {},
                              .Reply = std::move(response),
                              .SessionEstablished = true};
    }

    Key PrivateKey;
    std::vector<std::unique_ptr<wireguard_device>> Devices;
    std::vector<PeerReference> Peers;
    // An authenticated transport frame is a useful hint, never proof of the sender.
    std::optional<std::pair<std::uint32_t, PeerId>> RecentTransportPeer;
    bool ManualUnderLoad = false;
    std::uint32_t HandshakeWindowStartMs = 0;
    std::uint32_t HandshakeWindowCount = 0;
};

WireGuardTunnel::WireGuardTunnel(const Key& privateKey)
    : Implementation(std::make_unique<Impl>(privateKey))
{
}

WireGuardTunnel::~WireGuardTunnel() = default;
WireGuardTunnel::WireGuardTunnel(WireGuardTunnel&&) noexcept = default;
WireGuardTunnel& WireGuardTunnel::operator=(WireGuardTunnel&&) noexcept = default;

WireGuardTunnel::PeerId WireGuardTunnel::AddPeer(const Key& publicKey,
                                                 const Key& presharedKey,
                                                 std::uint16_t keepalive,
                                                 bool initiateAutomatically)
{
    wireguard_device* device = Implementation->Devices.back().get();
    wireguard_peer* peer = peer_alloc(device);
    if (peer == nullptr)
    {
        device = &Implementation->AddDevice();
        peer = peer_alloc(device);
    }
    if (peer == nullptr ||
        !wireguard_peer_init(device, peer, publicKey.data(), presharedKey.data()))
    {
        throw std::runtime_error("Failed to initialize WireGuard peer.");
    }
    peer->active = initiateAutomatically;
    peer->keepalive_interval = keepalive;
    Implementation->Peers.emplace_back(device, peer);
    return Implementation->Peers.size() - 1;
}

void WireGuardTunnel::ActivatePeer(PeerId peerId)
{
    auto& reference = Implementation->GetPeer(peerId);
    if (reference.Allowed)
    {
        reference.Peer()->active = true;
    }
}

void WireGuardTunnel::SetPeerAllowed(PeerId peerId, bool allowed)
{
    auto& reference = Implementation->GetPeer(peerId);
    if (!allowed && reference.Allowed)
    {
        reference.Retire();
        if (Implementation->RecentTransportPeer && Implementation->RecentTransportPeer->second == peerId)
        {
            Implementation->RecentTransportPeer.reset();
        }
    }
    else if (allowed)
    {
        reference.Allowed = true;
    }
}

void WireGuardTunnel::SetHybridHandshake(PeerId peerId, bool hybrid)
{
    auto& reference = Implementation->GetPeer(peerId);
    if (reference.HybridRequired != hybrid)
    {
        // Don't let a delayed response from a replaced handshake establish the wrong mode.
        // Existing transport keypairs continue unchanged until the next successful handshake.
        reference.AbandonHandshake();
        reference.HybridRequired = hybrid;
    }
}

std::optional<bool> WireGuardTunnel::SessionHybrid(PeerId peerId) const
{
    const auto& reference = Implementation->GetPeer(peerId);
    const wireguard_peer& peer = *reference.Peer();
    const auto* sending = FindSendingKeypair(peer);
    return sending ? std::optional<bool>(reference.IsHybrid(*sending)) : std::nullopt;
}

void WireGuardTunnel::RequestHandshake(PeerId peerId) noexcept
{
    if (peerId >= Implementation->Peers.size() ||
        !Implementation->Peers[peerId].Allowed || Implementation->Peers[peerId].Peer() == nullptr)
    {
        return;
    }
    Implementation->Peers[peerId].Peer()->send_handshake = true;
}

void WireGuardTunnel::SetUnderLoad(bool underLoad) noexcept
{
    Implementation->ManualUnderLoad = underLoad;
}

bool WireGuardTunnel::UnderLoad() const noexcept
{
    return Implementation->ManualUnderLoad ||
           Implementation->HandshakeWindowCount > HandshakeRateThresholdPerSecond;
}

std::vector<std::uint8_t> WireGuardTunnel::CreateHandshake(PeerId peerId)
{
    Impl::PeerReference& reference = Implementation->GetPeer(peerId);
    if (!reference.Allowed)
    {
        throw std::logic_error("WireGuard peer is no longer allowed.");
    }
    wireguard_peer& peer = *reference.Peer();
    std::vector<std::uint8_t> packet;
    if (reference.HybridRequired)
    {
        reference.ExpirePendingKem();
        packet.resize(TG_WG_HYBRID_INIT_SIZE);
        auto* pending = tg_wg_hybrid_initiate(reference.Device(),
                                              &peer,
                                              reference.PendingKem != nullptr,
                                              packet.data(),
                                              packet.size());
        if (!pending)
        {
            throw std::runtime_error("Failed to create hybrid WireGuard handshake.");
        }
        reference.PendingKem.reset(pending);
    }
    else
    {
        message_handshake_initiation message{};
        if (!wireguard_create_handshake_initiation(reference.Device(), &peer, &message))
        {
            throw std::runtime_error("Failed to create WireGuard handshake.");
        }
        const auto* begin = reinterpret_cast<const std::uint8_t*>(&message);
        packet.assign(begin, begin + sizeof(message));
    }
    reference.RememberMac(packet);
    peer.send_handshake = false;
    peer.last_initiation_tx = wireguard_sys_now();
    return packet;
}

bool WireGuardTunnel::IsPacket(std::span<const std::uint8_t> packet) noexcept
{
    return MessageType(packet) != MESSAGE_INVALID;
}

bool WireGuardTunnel::IsHandshakeRetry(std::span<const std::uint8_t> packet) noexcept
{
    return IsHybridFrame(packet) && packet[3] == HybridRetryFlag;
}

std::optional<WireGuardTunnel::ReceivedPacket>
WireGuardTunnel::ProcessPacket(PeerId peerId, std::span<const std::uint8_t> packet)
{
    return ProcessPacket(peerId, packet, {});
}

std::optional<WireGuardTunnel::ReceivedPacket>
WireGuardTunnel::ProcessPacket(PeerId peerId,
                               std::span<const std::uint8_t> packet,
                               std::span<const std::uint8_t> sourceEndpoint,
                               PacketRejection* rejection)
{
    if (rejection != nullptr)
    {
        *rejection = PacketRejection::Other;
    }
    Impl::PeerReference& reference = Implementation->GetPeer(peerId);
    if (!reference.Allowed)
    {
        return std::nullopt;
    }
    wireguard_peer& peer = *reference.Peer();
    const std::uint8_t type = MessageType(packet);
    if (type == MESSAGE_HANDSHAKE_INITIATION)
    {
        return Implementation->ReceiveInitiation(peerId, packet, sourceEndpoint);
    }
    if (type == MESSAGE_HANDSHAKE_RESPONSE)
    {
        reference.ExpirePendingKem();
        const bool hybrid = packet.size() == TG_WG_HYBRID_RESP_SIZE;
        if (hybrid != reference.HybridRequired || hybrid != bool(reference.PendingKem) ||
            !peer.handshake.valid || !peer.handshake.initiator ||
            PacketIndex(packet, 8) != peer.handshake.local_index)
        {
            return std::nullopt;
        }
        if (hybrid)
        {
            if (!tg_wg_hybrid_finish(reference.Device(),
                                     &peer,
                                     reference.PendingKem.get(),
                                     packet.data(),
                                     packet.size()))
            {
                return std::nullopt;
            }
        }
        else
        {
            message_handshake_response response{};
            std::memcpy(&response, packet.data(), sizeof(response));
            if (!wireguard_check_mac1(reference.Device(),
                                      packet.data(),
                                      packet.size() - 2 * WIREGUARD_COOKIE_LEN,
                                      response.mac1) ||
                !wireguard_process_handshake_response(reference.Device(), &peer, &response))
            {
                return std::nullopt;
            }
        }
        reference.StartSession(true, hybrid);
        peer.handshake_mac1_valid = false;
        std::vector<std::uint8_t> confirmation = Encrypt(peerId, {});
        return ReceivedPacket{.Peer = peerId,
                              .Plaintext = {},
                              .Reply = std::move(confirmation),
                              .SessionEstablished = true};
    }
    if (type == MESSAGE_COOKIE_REPLY && packet.size() == sizeof(message_cookie_reply))
    {
        message_cookie_reply reply{};
        std::memcpy(&reply, packet.data(), sizeof(reply));
        if (reply.receiver != reference.LastMacIndex ||
            !wireguard_process_cookie_message(reference.Device(), &peer, &reply))
        {
            return std::nullopt;
        }
        peer.send_handshake = true;
        return ReceivedPacket{
            .Peer = peerId,
            .Plaintext = {},
            .Reply = {},
            .SessionEstablished = false,
            .Authenticated = false,
        };
    }
    if (type != MESSAGE_TRANSPORT_DATA ||
        packet.size() < sizeof(message_transport_data) + WIREGUARD_AUTHTAG_LEN)
    {
        return std::nullopt;
    }

    const auto* header = reinterpret_cast<const message_transport_data*>(packet.data());
    wireguard_keypair* keypair = get_peer_keypair_for_idx(&peer, header->receiver);
    if (keypair == nullptr || !keypair->receiving_valid ||
        wireguard_expired(keypair->keypair_millis, REJECT_AFTER_TIME))
    {
        if (rejection != nullptr)
        {
            *rejection = PacketRejection::MissingKey;
        }
        return std::nullopt;
    }
    const std::uint64_t counter = ReadCounter(header->counter);
    const std::size_t encryptedLength = packet.size() - sizeof(message_transport_data);
    // Decrypt into pooled storage: the frame is written to the TUN device or delivered locally
    // and then released, so the block returns to the pool instead of being freed.
    tailgate::types::nettype::PacketBuffer plaintext =
        tailgate::types::nettype::PacketBuffer::Reserve(encryptedLength - WIREGUARD_AUTHTAG_LEN);
    if (!DecryptTransport(
            plaintext.Data(), header->enc_packet, encryptedLength, counter, *keypair))
    {
        if (rejection != nullptr)
        {
            *rejection = PacketRejection::Authentication;
        }
        return std::nullopt;
    }
    if (!reference.ReplayFor(*keypair).Accept(counter))
    {
        if (rejection != nullptr)
        {
            *rejection = PacketRejection::Replay;
        }
        return std::nullopt;
    }

    const bool confirmsResponderSession = keypair == &peer.next_keypair;
    const std::uint32_t now = wireguard_sys_now();
    keypair->last_rx = now;
    peer.last_rx = now;
    keypair_update(&peer, keypair);
    if (confirmsResponderSession)
    {
        Log(LogLevel::Debug,
            "wireguard",
            std::format(
                "responder session confirmed receiver={} counter={}", header->receiver, counter));
    }
    if (keypair->initiator &&
        wireguard_expired(keypair->keypair_millis,
                          REJECT_AFTER_TIME - peer.keepalive_interval - REKEY_TIMEOUT))
    {
        peer.send_handshake = true;
    }

    plaintext.Resize(encryptedLength - WIREGUARD_AUTHTAG_LEN);
    const std::span<const std::uint8_t> decrypted = plaintext.Bytes();
    std::size_t innerLength = decrypted.size();
    if (decrypted.size() >= Ipv4MinimumHeaderSize && (decrypted[0] >> 4) == Ipv4Version)
    {
        innerLength = (static_cast<std::size_t>(decrypted[2]) << 8) | decrypted[3];
    }
    else if (decrypted.size() >= Ipv6MinimumHeaderSize && (decrypted[0] >> 4) == Ipv6Version)
    {
        innerLength =
            Ipv6HeaderSize + ((static_cast<std::size_t>(decrypted[4]) << 8) | decrypted[5]);
    }
    if (innerLength > decrypted.size())
    {
        if (rejection != nullptr)
        {
            *rejection = PacketRejection::InvalidPayload;
        }
        return std::nullopt;
    }
    plaintext.Resize(innerLength);
    return ReceivedPacket{.Peer = peerId,
                          .Plaintext = std::move(plaintext),
                          .Reply = {},
                          .SessionEstablished = false};
}

std::optional<WireGuardTunnel::ReceivedPacket>
WireGuardTunnel::ProcessPacket(std::span<const std::uint8_t> packet)
{
    return ProcessPacket(packet, {});
}

std::optional<WireGuardTunnel::ReceivedPacket>
WireGuardTunnel::ProcessPacket(std::span<const std::uint8_t> packet,
                               std::span<const std::uint8_t> sourceEndpoint)
{
    const std::uint8_t type = MessageType(packet);
    if (type == MESSAGE_HANDSHAKE_INITIATION)
    {
        return Implementation->ReceiveInitiation(std::nullopt, packet, sourceEndpoint);
    }
    std::optional<std::uint32_t> receiverIndex;
    std::optional<PeerId> attemptedPeer;
    if (type == MESSAGE_TRANSPORT_DATA &&
        packet.size() >= sizeof(message_transport_data) + WIREGUARD_AUTHTAG_LEN)
    {
        receiverIndex = reinterpret_cast<const message_transport_data*>(packet.data())->receiver;
        const auto& hint = Implementation->RecentTransportPeer;
        if (hint && hint->first == *receiverIndex)
        {
            attemptedPeer = hint->second;
            if (auto received = ProcessPacket(*attemptedPeer, packet, sourceEndpoint))
            {
                return received;
            }
        }
    }
    for (PeerId peer = 0; peer < Implementation->Peers.size(); ++peer)
    {
        if (attemptedPeer && peer == *attemptedPeer)
        {
            continue;
        }
        if (std::optional<ReceivedPacket> received = ProcessPacket(peer, packet, sourceEndpoint))
        {
            if (receiverIndex)
            {
                Implementation->RecentTransportPeer = std::pair{*receiverIndex, peer};
            }
            return received;
        }
    }
    return std::nullopt;
}

std::vector<std::uint8_t> WireGuardTunnel::Encrypt(PeerId peerId,
                                                   std::span<const std::uint8_t> plaintext)
{
    tailgate::types::nettype::PacketBuffer frame;
    Encrypt(peerId, plaintext, frame);
    return std::vector<std::uint8_t>(frame.begin(), frame.end());
}

void WireGuardTunnel::Encrypt(PeerId peerId,
                              std::span<const std::uint8_t> plaintext,
                              tailgate::types::nettype::PacketBuffer& frame)
{
    wireguard_peer& peer = *Implementation->GetPeer(peerId).Peer();
    wireguard_keypair* keypair = FindSendingKeypair(peer);
    if (keypair == nullptr)
    {
        throw std::runtime_error("WireGuard peer has no usable session.");
    }
    const std::uint64_t counter = keypair->sending_counter;
    BuildTransportFrame(*keypair, counter, plaintext, frame);
    keypair->sending_counter = counter + 1;
    NoteTransportSent(peer, *keypair);
}

void WireGuardTunnel::EncryptBatch(PeerId peerId,
                                   std::span<const tailgate::types::nettype::PacketBuffer> plaintexts,
                                   std::vector<tailgate::types::nettype::PacketBuffer>& frames,
                                   tailgate::base::TaskPool* pool)
{
    wireguard_peer& peer = *Implementation->GetPeer(peerId).Peer();
    wireguard_keypair* keypair = FindSendingKeypair(peer);
    if (keypair == nullptr)
    {
        throw std::runtime_error("WireGuard peer has no usable session.");
    }
    frames.clear();
    if (plaintexts.empty())
    {
        return;
    }
    frames.resize(plaintexts.size());
    const std::uint64_t first = keypair->sending_counter;
    const auto encryptOne = [&](std::size_t index)
    {
        BuildTransportFrame(
            *keypair, first + index, plaintexts[index].Bytes(), frames[index]);
    };
    if (pool != nullptr && pool->Workers() > 1 && plaintexts.size() > 1)
    {
        pool->Run(plaintexts.size(), encryptOne);
    }
    else
    {
#if TAILGATE_EMBEDDED_FASTPATH || defined(TAILGATE_AEAD_RVV)
        constexpr std::size_t BatchSize = 4;
        for (std::size_t start = 0; start < plaintexts.size(); start += BatchSize)
        {
            const std::size_t count = std::min(BatchSize, plaintexts.size() - start);
            std::array<std::array<std::uint8_t, WireGuardNonceSize>, BatchSize> nonces{};
            std::array<tailgate::crypto::Chacha20Poly1305BatchItem, BatchSize> items{};
            for (std::size_t lane = 0; lane < count; ++lane)
            {
                const std::size_t index = start + lane;
                const std::uint64_t counter = first + index;
                PrepareTransportFrame(*keypair, counter, plaintexts[index].Bytes(), frames[index]);
                auto* header = reinterpret_cast<message_transport_data*>(frames[index].Data());
                nonces[lane] = TransportNonce(counter);
                items[lane] = {.Output = header->enc_packet,
                               .Input = header->enc_packet,
                               .InputSize = PaddedLength(plaintexts[index].Size()),
                               .Nonce = nonces[lane].data()};
            }
            tailgate::crypto::Chacha20Poly1305EncryptBatch(
                std::span(items).first(count), keypair->sending_key);
        }
#else
        for (std::size_t index = 0; index < plaintexts.size(); ++index)
        {
            encryptOne(index);
        }
#endif
    }
    keypair->sending_counter = first + plaintexts.size();
    NoteTransportSent(peer, *keypair);
}

WireGuardTunnel::TimerAction WireGuardTunnel::UpdateTimers(PeerId peerId)
{
    auto& reference = Implementation->GetPeer(peerId);
    if (!reference.Allowed)
    {
        return TimerAction::None;
    }
    reference.ExpirePendingKem();
    wireguard_peer& peer = *reference.Peer();
    if (peer.curr_keypair.valid &&
        (wireguard_expired(peer.curr_keypair.keypair_millis, REJECT_AFTER_TIME) ||
         peer.curr_keypair.sending_counter >= REJECT_AFTER_MESSAGES))
    {
        keypair_destroy(&peer.curr_keypair);
    }
    const bool hasUsableSession = FindSendingKeypair(peer) != nullptr;
    const bool handshakeNeeded = peer.send_handshake || (!hasUsableSession && peer.active) ||
                                 (peer.curr_keypair.valid && !peer.curr_keypair.initiator &&
                                  wireguard_expired(peer.curr_keypair.keypair_millis,
                                                    REJECT_AFTER_TIME - peer.keepalive_interval));
    const bool initiationAllowed =
        peer.last_initiation_tx == 0 || wireguard_expired(peer.last_initiation_tx, REKEY_TIMEOUT);
    if (handshakeNeeded && initiationAllowed)
    {
        return TimerAction::SendHandshake;
    }
    if (peer.keepalive_interval > 0 && hasUsableSession &&
        wireguard_expired(peer.last_tx, peer.keepalive_interval))
    {
        return TimerAction::SendKeepalive;
    }
    return TimerAction::None;
}

bool WireGuardTunnel::HasSession(PeerId peerId) const
{
    const wireguard_peer& peer = *Implementation->GetPeer(peerId).Peer();
    return FindSendingKeypair(peer) != nullptr;
}

} // namespace tailgate::wgengine::wireguard
