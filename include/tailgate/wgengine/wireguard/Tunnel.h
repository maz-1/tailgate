#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <vector>

#include <tailgate/types/nettype/PacketBuffer.h>

namespace tailgate::base
{
class TaskPool;
}

namespace tailgate::wgengine::wireguard
{

class WireGuardTunnel
{
public:
    using Key = std::array<std::uint8_t, 32>;
    using PeerId = std::size_t;

    enum class TimerAction
    {
        None,
        SendHandshake,
        SendKeepalive,
    };

    enum class PacketRejection
    {
        Other,
        MissingKey,
        Authentication,
        Replay,
        InvalidPayload,
    };

    struct ReceivedPacket
    {
        PeerId Peer;
        // Decrypted in place inside the received frame, so no copy and no allocation.
        tailgate::types::nettype::PacketBuffer Plaintext;
        std::vector<std::uint8_t> Reply;
        bool SessionEstablished;
        // Cookie traffic is handled, but proves neither node identity nor ownership of a path.
        bool Authenticated = true;
    };

    explicit WireGuardTunnel(const Key& privateKey);
    ~WireGuardTunnel();
    WireGuardTunnel(WireGuardTunnel&&) noexcept;
    WireGuardTunnel& operator=(WireGuardTunnel&&) noexcept;
    WireGuardTunnel(const WireGuardTunnel&) = delete;
    WireGuardTunnel& operator=(const WireGuardTunnel&) = delete;

    PeerId AddPeer(const Key& publicKey,
                   const Key& presharedKey = {},
                   std::uint16_t keepalive = 10,
                   bool initiateAutomatically = false);
    void ActivatePeer(PeerId peer);
    // Revocation immediately erases transport and handshake state but reserves the identity slot.
    // A re-added peer must establish fresh keys. Unlike ActivatePeer, this also controls ingress.
    void SetPeerAllowed(PeerId peer, bool allowed);
    // Changes the mode required for future handshakes, not established transport keys.
    void SetHybridHandshake(PeerId peer, bool hybrid);
    // The protocol of the currently usable sending keypair; empty before confirmation or after
    // expiry.
    [[nodiscard]] std::optional<bool> SessionHybrid(PeerId peer) const;
    // Marks the peer for a new handshake. UpdateTimers still applies the usual REKEY_TIMEOUT
    // pacing, so forcing this on every rejected packet cannot cause a handshake storm.
    void RequestHandshake(PeerId peer) noexcept;
    void SetUnderLoad(bool underLoad) noexcept;
    [[nodiscard]] bool UnderLoad() const noexcept;
    [[nodiscard]] std::vector<std::uint8_t> CreateHandshake(PeerId peer);
    // Checks framing only. ProcessPacket must still authenticate the message.
    [[nodiscard]] static bool IsPacket(std::span<const std::uint8_t> packet) noexcept;
    // Unauthenticated framing hint for path selection, never a peer identity or mode signal.
    [[nodiscard]] static bool IsHandshakeRetry(std::span<const std::uint8_t> packet) noexcept;
    [[nodiscard]] std::optional<ReceivedPacket>
    ProcessPacket(PeerId peer, std::span<const std::uint8_t> packet);
    [[nodiscard]] std::optional<ReceivedPacket>
    ProcessPacket(PeerId peer,
                  std::span<const std::uint8_t> packet,
                  std::span<const std::uint8_t> sourceEndpoint,
                  PacketRejection* rejection = nullptr);
    [[nodiscard]] std::optional<ReceivedPacket>
    ProcessPacket(std::span<const std::uint8_t> packet);
    [[nodiscard]] std::optional<ReceivedPacket>
    ProcessPacket(std::span<const std::uint8_t> packet,
                  std::span<const std::uint8_t> sourceEndpoint);
    // Allocating wrapper, kept for callers that need an owned frame (handshakes aside, the data
    // path uses the pooled overload below).
    [[nodiscard]] std::vector<std::uint8_t> Encrypt(PeerId peer,
                                                    std::span<const std::uint8_t> plaintext);
    // Writes the whole transport frame into pooled storage: the plaintext is copied once, padded in
    // place, and encrypted in place, so no scratch buffer or per-packet heap allocation is needed.
    void Encrypt(PeerId peer,
                 std::span<const std::uint8_t> plaintext,
                 tailgate::types::nettype::PacketBuffer& frame);
    // Encrypts several frames for the same peer. Sending counters are reserved up front, so the
    // frames keep their order and a worker batch cannot reorder or reuse a counter. A null pool, or
    // one with zero workers, simply runs the batch inline.
    void EncryptBatch(PeerId peer,
                      std::span<const tailgate::types::nettype::PacketBuffer> plaintexts,
                      std::vector<tailgate::types::nettype::PacketBuffer>& frames,
                      tailgate::base::TaskPool* pool);
    [[nodiscard]] TimerAction UpdateTimers(PeerId peer);
    [[nodiscard]] bool HasSession(PeerId peer) const;

private:
    class Impl;
    std::unique_ptr<Impl> Implementation;
};

} // namespace tailgate::wgengine::wireguard
