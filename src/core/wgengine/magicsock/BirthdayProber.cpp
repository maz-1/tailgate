#include "tailgate/wgengine/magicsock/BirthdayProber.h"

namespace tailgate::wgengine::magicsock
{
namespace
{

constexpr std::uint16_t MinEphemeralPort = 1024;
constexpr std::uint16_t MaxPort = 65535;
constexpr std::size_t PortRangeCount = MaxPort - MinEphemeralPort + 1;

std::uint64_t NextRandom(std::uint64_t& state) noexcept
{
    state += 0x9e3779b97f4a7c15ULL;
    std::uint64_t z = state;
    z = (z ^ (z >> 30U)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27U)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31U);
}

} // namespace

std::vector<net::Endpoint> BirthdayProber::NextBurst(net::Ipv4Address peerAddress,
                                                     base::TimeProvider::TimePoint now,
                                                     std::size_t burstSize,
                                                     base::TimeProvider::Duration cooldown)
{
    if (m_succeeded || burstSize == 0)
    {
        return {};
    }
    if (m_hasBurst && now < m_lastBurst + cooldown)
    {
        return {};
    }
    m_hasBurst = true;
    m_lastBurst = now;

    if (m_triedPorts.size() >= PortRangeCount)
    {
        return {};
    }

    std::vector<net::Endpoint> result;
    result.reserve(burstSize);
    const std::size_t maxAttempts = burstSize * 8U;
    for (std::size_t attempt = 0; attempt < maxAttempts && result.size() < burstSize &&
                                  m_triedPorts.size() < PortRangeCount;
         ++attempt)
    {
        const std::uint16_t candidate = static_cast<std::uint16_t>(
            MinEphemeralPort + (NextRandom(m_rngState) % PortRangeCount));
        if (m_triedPorts.insert(candidate).second)
        {
            result.emplace_back(peerAddress, candidate);
        }
    }
    return result;
}

void BirthdayProber::MarkSucceeded() noexcept
{
    m_succeeded = true;
}

void BirthdayProber::Reset() noexcept
{
    m_succeeded = false;
    m_hasBurst = false;
    m_triedPorts.clear();
}

bool BirthdayProber::Succeeded() const noexcept
{
    return m_succeeded;
}

std::size_t BirthdayProber::TriedPortCount() const noexcept
{
    return m_triedPorts.size();
}

} // namespace tailgate::wgengine::magicsock
