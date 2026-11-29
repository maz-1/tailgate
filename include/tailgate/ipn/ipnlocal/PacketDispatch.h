#pragma once

#include <functional>
#include <span>

#include <tailgate/ipn/ipnlocal/LocalServices.h>
#include <tailgate/types/nettype/PacketBuffer.h>

namespace tailgate::ipn::ipnlocal
{

struct PacketDelivery
{
    // False stops delivery after a terminal host-device failure.
    std::function<bool(tailgate::types::nettype::PacketBuffer)> Host;
    std::function<void(std::span<const std::uint8_t>)> Network;
    std::function<void(const crypto::Bytes32&, std::span<const std::uint8_t>)> Peer;
};

class PacketDispatch final
{
public:
    explicit PacketDispatch(LocalServices& services);
    void SetNetworkConfig(const types::netmap::NetworkConfig& config);
    [[nodiscard]] bool HandleHostPacket(std::span<const std::uint8_t> packet);
    [[nodiscard]] bool HandlePeerPacket(const crypto::Bytes32& peer,
                                        std::span<const std::uint8_t> packet);
    void Poll(std::size_t maximumPackets, const PacketDelivery& delivery);
    [[nodiscard]] std::optional<base::TimeProvider::TimePoint> NextDeadline() const;

private:
    LocalServices& m_services;
};

} // namespace tailgate::ipn::ipnlocal
