#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <vector>

#include <tailgate/crypto/Crypto.h>
#include <tailgate/types/netmap/NetworkMap.h>
#include <tailgate/types/nettype/PacketBuffer.h>

namespace tailgate::wgengine::wireguard
{

class WireGuardRouter final
{
public:
    struct TransportPacket
    {
        tailgate::crypto::Bytes32 Peer{};
        // Pooled frame storage: steady-state sends reuse pool blocks instead of allocating a vector
        // per packet. Handshake frames are copied in, transport frames are written in place.
        tailgate::types::nettype::PacketBuffer Payload;
        bool Control = false;
        bool ExpectResponse = true;
        bool Handshake = false;
    };

    struct ReceiveResult
    {
        tailgate::crypto::Bytes32 Source{};
        std::vector<TransportPacket> Outbound;
        // Decrypted in place inside the received frame: no copy, no allocation.
        tailgate::types::nettype::PacketBuffer Plaintext;
        bool SessionEstablished = false;
        bool Accepted = false;
        // A cookie challenge is not an authenticated handshake. Reply only on the exact
        // ingress: the source UDP endpoint or the known peer's incoming DERP connection.
        std::vector<std::uint8_t> StatelessReply{};
    };

    // `datapathWorkers` runs AEAD batches on a worker pool; 0 (the default) stays inline.
    WireGuardRouter(const tailgate::crypto::Bytes32& nodePrivateKey,
                    const std::vector<tailgate::types::netmap::PeerConfig>& peers,
                    std::string exitNode = {},
                    std::size_t datapathWorkers = TAILGATE_DATAPATH_WORKERS);
    ~WireGuardRouter();
    WireGuardRouter(WireGuardRouter&&) noexcept;
    WireGuardRouter& operator=(WireGuardRouter&&) noexcept;
    WireGuardRouter(const WireGuardRouter&) = delete;
    WireGuardRouter& operator=(const WireGuardRouter&) = delete;

    void UpdatePeers(const std::vector<tailgate::types::netmap::PeerConfig>& peers,
                     std::string exitNode = {});
    // Request cookie challenges independently of the tunnel's automatic load detection.
    void SetUnderLoad(bool underLoad) noexcept;
    [[nodiscard]] std::vector<TransportPacket> Send(std::span<const std::uint8_t> plaintext);
    // Reuses `outbound` so steady-state sends do not allocate a vector per packet.
    void Send(std::span<const std::uint8_t> plaintext, std::vector<TransportPacket>& outbound);
    [[nodiscard]] std::vector<TransportPacket> SendTo(const tailgate::crypto::Bytes32& peer,
                                                      std::span<const std::uint8_t> plaintext);
    [[nodiscard]] std::vector<TransportPacket> Start(const tailgate::crypto::Bytes32& peer);
    // Forces a rekey even when a WireGuard session already exists. Timing is still paced by
    // REKEY_TIMEOUT, so repeated netmap updates cannot flood a peer with initiations.
    [[nodiscard]] std::vector<TransportPacket>
    StartHandshake(const tailgate::crypto::Bytes32& peer);
    [[nodiscard]] ReceiveResult Receive(const tailgate::crypto::Bytes32& source,
                                        std::span<const std::uint8_t> packet);
    [[nodiscard]] ReceiveResult Receive(const tailgate::crypto::Bytes32& source,
                                        std::span<const std::uint8_t> packet,
                                        std::span<const std::uint8_t> sourceEndpoint);
    [[nodiscard]] ReceiveResult Receive(std::span<const std::uint8_t> packet);
    [[nodiscard]] ReceiveResult Receive(std::span<const std::uint8_t> packet,
                                        std::span<const std::uint8_t> sourceEndpoint);
    [[nodiscard]] std::vector<TransportPacket> UpdateTimers();
    [[nodiscard]] bool HasSession(const tailgate::crypto::Bytes32& peer) const;
    // Mode of the currently usable sending keypair, not the configured mode of the next handshake.
    [[nodiscard]] std::optional<bool> SessionHybrid(const tailgate::crypto::Bytes32& peer) const;

private:
    class Impl;
    std::unique_ptr<Impl> m_impl;
};

} // namespace tailgate::wgengine::wireguard
