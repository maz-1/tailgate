#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <unordered_set>
#include <vector>

#include <tailgate/base/TimeProvider.h>
#include <tailgate/net/Endpoint.h>
#include <tailgate/net/Ipv4Address.h>

namespace tailgate::wgengine::magicsock
{

// Bounded birthday-paradox UDP port prober for peers behind symmetric (hard) NATs.
class BirthdayProber final
{
public:
    static constexpr std::size_t DefaultBurstSize = 64;
    static constexpr auto DefaultCooldown = std::chrono::seconds(15);

    std::vector<net::Endpoint> NextBurst(net::Ipv4Address peerAddress,
                                         base::TimeProvider::TimePoint now,
                                         std::size_t burstSize = DefaultBurstSize,
                                         base::TimeProvider::Duration cooldown = DefaultCooldown);
    void MarkSucceeded() noexcept;
    void Reset() noexcept;
    [[nodiscard]] bool Succeeded() const noexcept;
    [[nodiscard]] std::size_t TriedPortCount() const noexcept;

private:
    bool m_succeeded = false;
    std::uint64_t m_rngState = 0x9e3779b97f4a7c15ULL;
    base::TimeProvider::TimePoint m_lastBurst{};
    bool m_hasBurst = false;
    std::unordered_set<std::uint16_t> m_triedPorts;
};

} // namespace tailgate::wgengine::magicsock
