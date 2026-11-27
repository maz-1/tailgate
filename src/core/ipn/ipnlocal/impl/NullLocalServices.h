#pragma once

#include <tailgate/ipn/ipnlocal/LocalServices.h>

namespace tailgate::ipn::ipnlocal::impl
{

class NullLocalServices final : public LocalServices
{
public:
    void SetNetworkConfig(const types::netmap::NetworkConfig& config) override;
    void Stop() noexcept override;
    [[nodiscard]] bool HandleHostPacket(std::span<const std::uint8_t> packet) override;
    [[nodiscard]] bool HandlePeerPacket(const crypto::Bytes32& authenticatedPeer,
                                        std::span<const std::uint8_t> packet) override;
    void Poll() override;
    [[nodiscard]] std::vector<ServicePacket> TakeOutput(std::size_t maximumPackets) override;
    [[nodiscard]] std::optional<base::TimeProvider::TimePoint> NextDeadline() const override;
};

} // namespace tailgate::ipn::ipnlocal::impl
