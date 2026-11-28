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

#include "NetlinkRouter.h"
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
            const bool isAllZero =
                std::all_of(std::begin(b), std::end(b), [](std::uint8_t byte) { return byte == 0; });
            const bool isLinkLocal = b[0] == 0xFE && (b[1] & 0xC0U) == 0x80U;
            if (!isAllZero && !isLinkLocal && !IN6_IS_ADDR_LOOPBACK(&v6.sin6_addr))
            {
                ipv6Available = true;
            }
        }
    }
}

struct PendingProbe
{
    enum class Kind
    {
        StunV4,
        StunV6,
        DerpTcp,
    };

    Kind ProbeKind = Kind::StunV4;
    std::size_t TargetIndex = 0;
    UniqueFd Socket;
    net::stun::TransactionId TxId;
    std::chrono::steady_clock::time_point StartedAt{};
    bool Done = false;
};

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
        if (obs.MappedV6 && !obs.MappedV6->empty())
        {
            report.Udp = true;
            report.Ipv6 = true;
            if (report.GlobalV6.empty())
            {
                report.GlobalV6 = *obs.MappedV6;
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
    StunRandom random;
    std::vector<StunProbeObservation> stunObservations(targets.size());
    std::vector<platform::DerpLatencyReport> derpLatencies(targets.size());
    std::vector<PendingProbe> probes;

    for (std::size_t idx = 0; idx < targets.size(); ++idx)
    {
        const StunTarget& target = targets[idx];
        stunObservations[idx].Host = target.Host;
        stunObservations[idx].RegionId = target.RegionId;
        stunObservations[idx].RegionCode = target.RegionCode;

        derpLatencies[idx].RegionId = target.RegionId;
        derpLatencies[idx].RegionCode = target.RegionCode;
        derpLatencies[idx].RegionName = target.RegionName;
        derpLatencies[idx].Host = target.Host;
    }

    // Resolve every target before sending anything: a lookup can stall for seconds, and time
    // spent resolving between sends would be charged to the probes already in flight.
    std::vector<std::vector<impl::TcpAddress>> stunAddresses(targets.size());
    std::vector<std::vector<impl::TcpAddress>> tcpAddresses(targets.size());
    for (std::size_t idx = 0; idx < targets.size(); ++idx)
    {
        const StunTarget& target = targets[idx];
        try
        {
            stunAddresses[idx] =
                resolver.Resolve(target.Host, std::to_string(target.Port), ResolveTimeout, {});
        }
        catch (...)
        {
        }
        try
        {
            tcpAddresses[idx] = resolver.Resolve(target.Host, "443", ResolveTimeout, {});
        }
        catch (...)
        {
        }
    }

    // Send all probes back to back so a round-trip timer only covers wire time.
    for (std::size_t idx = 0; idx < targets.size(); ++idx)
    {
        bool sentV4 = false;
        bool sentV6 = false;
        for (const impl::TcpAddress& addr : stunAddresses[idx])
        {
            if ((addr.Family == AF_INET && sentV4) || (addr.Family == AF_INET6 && sentV6))
            {
                continue;
            }
            if (addr.Family != AF_INET && addr.Family != AF_INET6)
            {
                continue;
            }
            UniqueFd fd(socket(addr.Family, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0));
            if (fd.Fd < 0)
            {
                continue;
            }
            ApplySocketFwMark(fd.Fd);
            const net::stun::TransactionId txId = net::stun::TransactionId::Generate(random);
            const std::vector<std::uint8_t> req = txId.BuildBindingRequest();
            const auto started = std::chrono::steady_clock::now();
            const ssize_t sent = sendto(fd.Fd,
                                        req.data(),
                                        req.size(),
                                        0,
                                        reinterpret_cast<const sockaddr*>(&addr.Address),
                                        addr.Length);
            if (sent == static_cast<ssize_t>(req.size()))
            {
                PendingProbe probe;
                probe.ProbeKind =
                    addr.Family == AF_INET ? PendingProbe::Kind::StunV4 : PendingProbe::Kind::StunV6;
                probe.TargetIndex = idx;
                probe.Socket = std::move(fd);
                probe.TxId = txId;
                probe.StartedAt = started;
                probes.push_back(std::move(probe));
                if (addr.Family == AF_INET)
                {
                    sentV4 = true;
                }
                else
                {
                    sentV6 = true;
                }
            }
        }
    }

    for (std::size_t idx = 0; idx < targets.size(); ++idx)
    {
        for (const impl::TcpAddress& addr : tcpAddresses[idx])
        {
            if (addr.Family != AF_INET && addr.Family != AF_INET6)
            {
                continue;
            }
            UniqueFd fd(socket(addr.Family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0));
            if (fd.Fd < 0)
            {
                continue;
            }
            ApplySocketFwMark(fd.Fd);
            const auto started = std::chrono::steady_clock::now();
            const int rc =
                connect(fd.Fd, reinterpret_cast<const sockaddr*>(&addr.Address), addr.Length);
            if (rc == 0)
            {
                derpLatencies[idx].Reachable = true;
                derpLatencies[idx].LatencyMs = 1;
                break;
            }
            if (errno == EINPROGRESS)
            {
                PendingProbe probe;
                probe.ProbeKind = PendingProbe::Kind::DerpTcp;
                probe.TargetIndex = idx;
                probe.Socket = std::move(fd);
                probe.StartedAt = started;
                probes.push_back(std::move(probe));
                break;
            }
        }
    }

    const auto deadline =
        std::chrono::steady_clock::now() + std::chrono::milliseconds(ProbeTimeoutMs);
    while (std::chrono::steady_clock::now() < deadline)
    {
        std::vector<pollfd> fds;
        std::vector<std::size_t> probeIndices;
        fds.reserve(probes.size());
        probeIndices.reserve(probes.size());
        for (std::size_t i = 0; i < probes.size(); ++i)
        {
            if (probes[i].Done || probes[i].Socket.Fd < 0)
            {
                continue;
            }
            const short events =
                probes[i].ProbeKind == PendingProbe::Kind::DerpTcp ? POLLOUT : POLLIN;
            fds.push_back(pollfd{.fd = probes[i].Socket.Fd, .events = events, .revents = 0});
            probeIndices.push_back(i);
        }
        if (fds.empty())
        {
            break;
        }
        const auto remainingMs = std::chrono::duration_cast<std::chrono::milliseconds>(
            deadline - std::chrono::steady_clock::now());
        if (remainingMs.count() <= 0)
        {
            break;
        }
        const int ready =
            poll(fds.data(), fds.size(), static_cast<int>(remainingMs.count()));
        if (ready <= 0)
        {
            if (ready < 0 && errno == EINTR)
            {
                continue;
            }
            break;
        }
        const auto now = std::chrono::steady_clock::now();
        for (std::size_t slot = 0; slot < fds.size(); ++slot)
        {
            if (fds[slot].revents == 0)
            {
                continue;
            }
            PendingProbe& probe = probes[probeIndices[slot]];
            probe.Done = true;
            const int rttMs = static_cast<int>(std::max<std::int64_t>(
                1, std::chrono::duration_cast<std::chrono::milliseconds>(now - probe.StartedAt)
                       .count()));

            if (probe.ProbeKind == PendingProbe::Kind::DerpTcp)
            {
                int soErr = 0;
                socklen_t len = sizeof(soErr);
                if (getsockopt(probe.Socket.Fd, SOL_SOCKET, SO_ERROR, &soErr, &len) == 0 &&
                    soErr == 0)
                {
                    derpLatencies[probe.TargetIndex].Reachable = true;
                    derpLatencies[probe.TargetIndex].LatencyMs = rttMs;
                }
            }
            else if ((fds[slot].revents & POLLIN) != 0)
            {
                std::vector<std::uint8_t> buf(1024);
                const ssize_t n = recvfrom(
                    probe.Socket.Fd, buf.data(), buf.size(), 0, nullptr, nullptr);
                if (n > 0)
                {
                    buf.resize(static_cast<std::size_t>(n));
                    if (const auto mapped = probe.TxId.ParseMappedEndpoint(buf))
                    {
                        if (mapped->Address.Family() == net::AddressFamily::Ipv4)
                        {
                            const auto b = mapped->Address.Bytes();
                            stunObservations[probe.TargetIndex].Mapped = net::Endpoint(
                                net::Ipv4Address::FromOctets(b[0], b[1], b[2], b[3]),
                                mapped->Port);
                            stunObservations[probe.TargetIndex].LatencyMs = rttMs;
                        }
                        else
                        {
                            stunObservations[probe.TargetIndex].MappedV6 = mapped->ToString();
                        }
                    }
                }
            }
        }
    }

    std::ranges::stable_sort(derpLatencies,
                             [](const platform::DerpLatencyReport& a,
                                const platform::DerpLatencyReport& b)
                             {
                                 if (a.Reachable != b.Reachable)
                                 {
                                     return a.Reachable;
                                 }
                                 return a.Reachable && a.LatencyMs < b.LatencyMs;
                             });
    return BuildNetcheckReport(ipv4Available, ipv6Available, stunObservations, derpLatencies);
}

} // namespace tailgate::linux_frontend
