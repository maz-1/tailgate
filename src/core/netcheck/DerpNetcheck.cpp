#include <tailgate/netcheck/DerpNetcheck.h>

#include <algorithm>
#include <atomic>
#include <format>
#include <limits>
#include <mutex>
#include <thread>

#include <tailgate/base/Logger.h>

namespace tailgate::netcheck
{
namespace
{

constexpr const char* ProbePath = "/derp/latency-check";
constexpr std::size_t MaximumProbeWorkers = 8;

std::optional<std::string> ProbeHost(const tailgate::types::netmap::DerpRegionInfo& region)
{
    for (const auto& node : region.Nodes)
    {
        if (!node.HostName.empty() && !node.StunOnly)
        {
            return node.HostName;
        }
    }
    return std::nullopt;
}

bool CanServeDerp(const tailgate::types::netmap::DerpRegionInfo& region)
{
    return !region.Avoid && !region.NoMeasureNoHome && ProbeHost(region).has_value();
}

} // namespace

int SelectPreferredDerp(const std::vector<DerpProbeResult>& results,
                        int previousRegion,
                        std::chrono::milliseconds absoluteDifference)
{
    if (results.empty())
    {
        return 0;
    }

    std::optional<DerpProbeResult> best;
    std::optional<DerpProbeResult> previous;
    for (const auto& result : results)
    {
        if (result.Region <= 0 || result.Host.empty())
        {
            continue;
        }
        if (!best || result.Latency < best->Latency)
        {
            best = result;
        }
        if (result.Region == previousRegion)
        {
            previous = result;
        }
    }
    if (!best)
    {
        return 0;
    }
    if (!previous)
    {
        return best->Region;
    }

    // Keep the current home when it is reachable and only marginally slower, or when the new
    // candidate is not meaningfully faster. This is Go's stickiness rule without its latency
    // history: a current region with no successful probe has no latency and is replaced.
    const auto difference = previous->Latency - best->Latency;
    if (difference <= absoluteDifference)
    {
        return previousRegion;
    }
    const auto threshold = previous->Latency * 2 / 3;
    if (best->Latency >= threshold)
    {
        return previousRegion;
    }
    return best->Region;
}

DerpNetcheckReport RunDerpNetcheck(
    const std::vector<tailgate::types::netmap::DerpRegionInfo>& regions,
    int previousRegion,
    tailgate::net::http::Client& http,
    std::chrono::milliseconds timeout)
{
    std::vector<const tailgate::types::netmap::DerpRegionInfo*> candidates;
    for (const auto& region : regions)
    {
        if (CanServeDerp(region))
        {
            candidates.push_back(&region);
        }
    }

    DerpNetcheckReport report;
    std::mutex resultsMutex;
    std::atomic<std::size_t> next{0};
    const auto worker = [&]()
    {
        while (true)
        {
            const std::size_t index = next.fetch_add(1);
            if (index >= candidates.size())
            {
                return;
            }
            const auto& region = *candidates[index];
            const auto host = ProbeHost(region);
            if (!host)
            {
                continue;
            }
            try
            {
                const std::string url = std::format("https://{}{}", *host, ProbePath);
                const auto started = std::chrono::steady_clock::now();
                const auto response = http.Send(tailgate::net::http::Request(
                    "GET",
                    url,
                    {{"User-Agent", "tailgate-netcheck"}},
                    {},
                    timeout));
                const auto latency = std::chrono::duration_cast<std::chrono::milliseconds>(
                    std::chrono::steady_clock::now() - started);
                if (response.Status() < 200 || response.Status() > 299)
                {
                    tailgate::base::Logger("netcheck").LogInfo(
                        "DERP probe failed region={} host={} status={}",
                        region.Region,
                        *host,
                        response.Status());
                    continue;
                }
                std::lock_guard lock(resultsMutex);
                report.Results.push_back(
                    DerpProbeResult{.Region = region.Region, .Host = *host, .Latency = latency});
            }
            catch (const std::exception& error)
            {
                tailgate::base::Logger("netcheck").LogInfo(
                    "DERP probe failed region={} host={} error={}",
                    region.Region,
                    *host,
                    error.what());
            }
        }
    };

    const std::size_t workers = std::min(MaximumProbeWorkers, candidates.size());
    std::vector<std::thread> threads;
    threads.reserve(workers);
    for (std::size_t index = 0; index < workers; ++index)
    {
        threads.emplace_back(worker);
    }
    for (auto& thread : threads)
    {
        thread.join();
    }

    report.PreferredRegion = SelectPreferredDerp(report.Results, previousRegion);
    for (const auto& result : report.Results)
    {
        if (result.Region == report.PreferredRegion)
        {
            report.PreferredHost = result.Host;
            break;
        }
    }
    return report;
}

} // namespace tailgate::netcheck
