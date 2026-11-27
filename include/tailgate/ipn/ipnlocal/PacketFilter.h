#pragma once

#include <cstdint>
#include <deque>
#include <span>
#include <vector>

#include <tailgate/base/TimeProvider.h>
#include <tailgate/net/IpAddress.h>
#include <tailgate/types/netmap/NetworkMap.h>
#include <tailgate/types/netmap/PacketFilter.h>

namespace tailgate::ipn::ipnlocal
{

enum class FilterVerdict
{
    Accept,
    Drop,
};

// Stateful L3/L4 packet filter for inbound peer traffic and --shields-up enforcement.
class PacketFilter final
{
public:
    void SetNetworkConfig(const types::netmap::NetworkConfig& config);
    void SetShieldsUp(bool enabled) noexcept;
    [[nodiscard]] bool ShieldsUp() const noexcept;

    void RecordOutbound(std::span<const std::uint8_t> packet,
                        base::TimeProvider::TimePoint now);
    [[nodiscard]] FilterVerdict CheckInbound(std::span<const std::uint8_t> packet,
                                             base::TimeProvider::TimePoint now);

private:
    struct TrackedFlow
    {
        std::uint8_t Protocol = 0;
        net::IpAddress Local;
        net::IpAddress Remote;
        std::uint16_t LocalPort = 0;
        std::uint16_t RemotePort = 0;
        std::uint16_t Identifier = 0;
        base::TimeProvider::TimePoint ExpiresAt{};
    };

    void PruneExpired(base::TimeProvider::TimePoint now);
    void TrackFlow(TrackedFlow flow);
    [[nodiscard]] bool MatchesTrackedFlow(std::uint8_t protocol,
                                          const net::IpAddress& local,
                                          const net::IpAddress& remote,
                                          std::uint16_t localPort,
                                          std::uint16_t remotePort,
                                          std::uint16_t identifier,
                                          base::TimeProvider::TimePoint now,
                                          base::TimeProvider::Duration ttl);

    bool m_shieldsUp = false;
    bool m_enforceRules = false;
    std::vector<types::netmap::PacketFilterRule> m_rules;
    std::deque<TrackedFlow> m_flows;
};

} // namespace tailgate::ipn::ipnlocal
