#include "Netcheck.h"

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <limits>
#include <set>

#include <arpa/inet.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <tailgate/crypto/Crypto.h>
#include <tailgate/crypto/Random.h>
#include <tailgate/net/stun/Stun.h>

#include "UniqueFd.h"
#include "impl/TcpResolver.h"

namespace tailgate::linux_frontend
{
namespace
{

constexpr int ProbeTimeoutMs = 1500;
constexpr auto ResolveTimeout = std::chrono::seconds(2);

struct StunTarget
{
    std::string Host;
    int Port = 3478;
    int RegionId = 0;
    std::string RegionCode;
    std::string RegionName;
};

class StunRandom final : public crypto::Random
{
public:
    void Fill(std::span<std::uint8_t> output) override
    {
        std::size_t offset = 0;
        while (offset < output.size())
        {
            const crypto::Bytes32 block = crypto::GeneratePrivateKey();
            const std::size_t chunk = std::min(block.size(), output.size() - offset);
            std::copy_n(block.begin(), chunk, output.begin() + static_cast<std::ptrdiff_t>(offset));
            offset += chunk;
        }
    }
};

struct IfAddrsGuard
{
    ifaddrs* Ptr = nullptr;
    ~IfAddrsGuard()
    {
        if (Ptr != nullptr)
        {
            freeifaddrs(Ptr);
        }
    }
};

void DetectLocalAddressFamilies(bool& ipv4Available, bool& ipv6Available) noexcept
{
    ipv4Available = false;
    ipv6Available = false;
    ifaddrs* list = nullptr;
    if (getifaddrs(&list) != 0 || list == nullptr)
    {
        return;
    }
    const IfAddrsGuard guard{list};
    for (const ifaddrs* entry = list; entry != nullptr; entry = entry->ifa_next)
    {
        if (entry->ifa_addr == nullptr || (entry->ifa_flags & IFF_UP) == 0 ||
            (entry->ifa_flags & IFF_LOOPBACK) != 0)
        {
            continue;
        }
        if (entry->ifa_addr->sa_family == AF_INET)
        {
            const auto& v4 = reinterpret_cast<const sockaddr_in&>(*entry->ifa_addr);
            const std::uint32_t hostOrder = ntohl(v4.sin_addr.s_addr);
            const bool isLinkLocal = (hostOrder & 0xFFFF0000U) == 0xA9FE0000U;
            if (hostOrder != 0 && !isLinkLocal)
            {
                ipv4Available = true;
            }
        }
        else if (entry->ifa_addr->sa_family == AF_INET6)
        {
            const auto& v6 = reinterpret_cast<const sockaddr_in6&>(*entry->ifa_addr);
            const auto& b = v6.sin6_addr.s6_addr;
            const bool isAllZero = std::all_of(std::begin(b), std::end(b), [](std::uint8_t byte) { return byte == 0; });
            const bool isLinkLocal = b[0] == 0xFE && (b[1] & 0xC0U) == 0x80U;
            if (!isAllZero && !isLinkLocal && !IN6_IS_ADDR_LOOPBACK(&v6.sin6_addr))
            {
                ipv6Available = true;
            }
        }
    }
}

[[nodiscard]] std::optional<net::Endpoint>
ProbeStunOnce(const impl::TcpAddress& target, int& latencyMs) noexcept
{
    UniqueFd fd(socket(target.Family, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0));
    if (fd.Fd < 0)
    {
        return std::nullopt;
    }
    StunRandom random;
    const net::stun::TransactionId txId = net::stun::TransactionId::Generate(random);
    const std::vector<std::uint8_t> request = txId.BuildBindingRequest();

    const auto start = std::chrono::steady_clock::now();
    const ssize_t sent = sendto(fd.Fd,
                                request.data(),
                                request.size(),
                                0,
                                reinterpret_cast<const sockaddr*>(&target.Address),
                                target.Length);
    if (sent < 0 || static_cast<std::size_t>(sent) != request.size())
    {
        return std::nullopt;
    }

    pollfd descriptor{.fd = fd.Fd, .events = POLLIN, .revents = 0};
    const int ready = poll(&descriptor, 1, ProbeTimeoutMs);
    if (ready <= 0 || (descriptor.revents & POLLIN) == 0)
    {
        return std::nullopt;
    }
    std::vector<std::uint8_t> buffer(1024);
    const ssize_t received = recvfrom(fd.Fd, buffer.data(), buffer.size(), 0, nullptr, nullptr);
    if (received <= 0)
    {
        return std::nullopt;
    }
    buffer.resize(static_cast<std::size_t>(received));
    const auto elapsed =
        std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - start);
    latencyMs = static_cast<int>(std::max<std::int64_t>(1, elapsed.count()));
    return txId.ParseMappedIpv4Endpoint(buffer);
}

[[nodiscard]] bool ProbeTcp443Latency(const impl::TcpAddress& target, int& latencyMs) noexcept
{
    UniqueFd fd(socket(target.Family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0));
    if (fd.Fd < 0)
    {
        return false;
    }
    const auto start = std::chrono::steady_clock::now();
    const int rc =
        connect(fd.Fd, reinterpret_cast<const sockaddr*>(&target.Address), target.Length);
    if (rc != 0 && errno != EINPROGRESS)
    {
        return false;
    }
    if (rc != 0)
    {
        pollfd descriptor{.fd = fd.Fd, .events = POLLOUT, .revents = 0};
        if (poll(&descriptor, 1, ProbeTimeoutMs) <= 0 || (descriptor.revents & POLLOUT) == 0)
        {
            return false;
        }
        int soError = 0;
        socklen_t len = sizeof(soError);
        if (getsockopt(fd.Fd, SOL_SOCKET, SO_ERROR, &soError, &len) != 0 || soError != 0)
        {
            return false;
        }
    }
    const auto elapsed =
        std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - start);
    latencyMs = static_cast<int>(std::max<std::int64_t>(1, elapsed.count()));
    return true;
}

} // namespace

std::optional<bool> ClassifyMappingVariance(const std::vector<StunProbeObservation>& observations)
{
    std::optional<net::Endpoint> first;
    std::size_t mappedCount = 0;
    for (const StunProbeObservation& obs : observations)
    {
        if (!obs.Mapped)
        {
            continue;
        }
        ++mappedCount;
        if (!first)
        {
            first = obs.Mapped;
        }
        else if (!(*first == *obs.Mapped))
        {
            return true;
        }
    }
    if (mappedCount < 2)
    {
        return std::nullopt;
    }
    return false;
}

platform::NetcheckReport BuildNetcheckReport(
    bool ipv4Available,
    bool ipv6Available,
    const std::vector<StunProbeObservation>& stunObservations,
    const std::vector<platform::DerpLatencyReport>& derpLatencies)
{
    platform::NetcheckReport report;
    report.Ipv4CanSend = ipv4Available;
    report.Ipv6CanSend = ipv6Available;
    report.Ipv6 = ipv6Available;
    report.MappingVariesByDestIp = ClassifyMappingVariance(stunObservations);
    report.DerpLatencies = derpLatencies;

    for (const StunProbeObservation& obs : stunObservations)
    {
        if (obs.Mapped)
        {
            report.Udp = true;
            report.Ipv4 = true;
            if (report.GlobalV4.empty())
            {
                report.GlobalV4 = obs.Mapped->ToString();
            }
        }
    }

    int bestLatency = std::numeric_limits<int>::max();
    for (const platform::DerpLatencyReport& derp : derpLatencies)
    {
        if (derp.Reachable && derp.LatencyMs < bestLatency)
        {
            bestLatency = derp.LatencyMs;
            report.PreferredDerp = derp.RegionId;
            report.PreferredDerpCode = !derp.RegionCode.empty() ? derp.RegionCode : derp.Host;
        }
    }
    if (report.PreferredDerpCode.empty())
    {
        for (const StunProbeObservation& obs : stunObservations)
        {
            if (obs.Mapped && obs.LatencyMs < bestLatency)
            {
                bestLatency = obs.LatencyMs;
                report.PreferredDerp = obs.RegionId;
                report.PreferredDerpCode = !obs.RegionCode.empty() ? obs.RegionCode : obs.Host;
            }
        }
    }
    return report;
}

platform::NetcheckReport RunNetcheckProbe(const Status& status, bool verbose)
{
    bool ipv4Available = false;
    bool ipv6Available = false;
    DetectLocalAddressFamilies(ipv4Available, ipv6Available);

    std::vector<StunTarget> targets;
    std::set<std::string> seenHosts;
    const auto addTarget = [&](std::string host,
                               int port,
                               int regionId,
                               std::string code,
                               std::string name)
    {
        if (host.empty() || !seenHosts.insert(host).second)
        {
            return;
        }
        targets.push_back(StunTarget{.Host = std::move(host),
                                     .Port = port > 0 ? port : 3478,
                                     .RegionId = regionId,
                                     .RegionCode = std::move(code),
                                     .RegionName = std::move(name)});
    };

    if (!status.StunHost.empty() || !status.DerpHost.empty())
    {
        const std::string primaryHost = !status.StunHost.empty() ? status.StunHost : status.DerpHost;
        const std::string code = !status.DerpCode.empty() ? status.DerpCode : "home";
        addTarget(primaryHost, status.StunPort, 0, code, primaryHost);
    }
    addTarget("derp1.tailscale.com", 3478, 1, "nyc", "New York City");
    addTarget("derp2.tailscale.com", 3478, 2, "sfo", "San Francisco");
    if (verbose)
    {
        addTarget("derp4.tailscale.com", 3478, 4, "fra", "Frankfurt");
        addTarget("derp9.tailscale.com", 3478, 9, "sin", "Singapore");
    }

    impl::TcpResolver resolver;
    std::vector<StunProbeObservation> stunObservations;
    std::vector<platform::DerpLatencyReport> derpLatencies;

    for (const StunTarget& target : targets)
    {
        StunProbeObservation obs;
        obs.Host = target.Host;
        obs.RegionId = target.RegionId;
        obs.RegionCode = target.RegionCode;
        try
        {
            const std::vector<impl::TcpAddress> udpAddrs =
                resolver.Resolve(target.Host, std::to_string(target.Port), ResolveTimeout, {});
            for (const impl::TcpAddress& addr : udpAddrs)
            {
                if (addr.Family == AF_INET)
                {
                    int latencyMs = 0;
                    obs.Mapped = ProbeStunOnce(addr, latencyMs);
                    obs.LatencyMs = latencyMs;
                    break;
                }
            }
        }
        catch (...)
        {
        }
        stunObservations.push_back(std::move(obs));

        platform::DerpLatencyReport derp;
        derp.RegionId = target.RegionId;
        derp.RegionCode = target.RegionCode;
        derp.RegionName = target.RegionName;
        derp.Host = target.Host;
        try
        {
            const std::vector<impl::TcpAddress> tcpAddrs =
                resolver.Resolve(target.Host, "443", ResolveTimeout, {});
            for (const impl::TcpAddress& addr : tcpAddrs)
            {
                int latencyMs = 0;
                if (ProbeTcp443Latency(addr, latencyMs))
                {
                    derp.Reachable = true;
                    derp.LatencyMs = latencyMs;
                    break;
                }
            }
        }
        catch (...)
        {
        }
        derpLatencies.push_back(std::move(derp));
    }

    return BuildNetcheckReport(ipv4Available, ipv6Available, stunObservations, derpLatencies);
}

} // namespace tailgate::linux_frontend
