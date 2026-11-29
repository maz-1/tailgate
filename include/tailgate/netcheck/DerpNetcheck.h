#pragma once

#include <chrono>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include <tailgate/net/http/Client.h>
#include <tailgate/types/netmap/NetworkMap.h>

namespace tailgate::netcheck
{

struct DerpProbeResult
{
    int Region = 0;
    std::string Host;
    std::chrono::milliseconds Latency{};
};

struct DerpNetcheckReport
{
    std::vector<DerpProbeResult> Results;
    int PreferredRegion = 0;
    std::string PreferredHost;
};

// Mirrors the parts of Go's netcheck that choose a home DERP: probe every candidate region with
// /derp/latency-check, keep only reachable ones, prefer the lowest latency with a small absolute
// and percentage hysteresis around the current region.
[[nodiscard]] int SelectPreferredDerp(const std::vector<DerpProbeResult>& results,
                                      int previousRegion,
                                      std::chrono::milliseconds absoluteDifference =
                                          std::chrono::milliseconds(10));

[[nodiscard]] DerpNetcheckReport RunDerpNetcheck(
    const std::vector<tailgate::types::netmap::DerpRegionInfo>& regions,
    int previousRegion,
    tailgate::net::http::Client& http,
    std::chrono::milliseconds timeout = std::chrono::seconds(2));

} // namespace tailgate::netcheck
