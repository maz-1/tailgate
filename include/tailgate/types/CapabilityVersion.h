#pragma once

#include <cstdint>

namespace tailgate::types
{

// tailcfg capability levels, not marketing/client versions. The handshake threshold
// remains fixed even when the level advertised to control advances in a future release.
inline constexpr std::uint16_t HybridHandshakeCapabilityVersion = 152;
inline constexpr std::uint16_t CurrentCapabilityVersion = HybridHandshakeCapabilityVersion;

} // namespace tailgate::types
