#include "NullLocalServices.h"

namespace tailgate::ipn::ipnlocal::impl
{

void NullLocalServices::SetNetworkConfig(const types::netmap::NetworkConfig&)
{
}

void NullLocalServices::Stop() noexcept
{
}

bool NullLocalServices::HandleHostPacket(std::span<const std::uint8_t>)
{
    return false;
}

bool NullLocalServices::HandlePeerPacket(const crypto::Bytes32&, std::span<const std::uint8_t>)
{
    return false;
}

void NullLocalServices::Poll()
{
}

std::vector<ServicePacket> NullLocalServices::TakeOutput(std::size_t)
{
    return {};
}

std::optional<base::TimeProvider::TimePoint> NullLocalServices::NextDeadline() const
{
    return std::nullopt;
}

} // namespace tailgate::ipn::ipnlocal::impl
