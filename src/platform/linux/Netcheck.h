#pragma once

#include <optional>
#include <string>
#include <vector>

#include <tailgate/PlatformFrontend.h>
#include <tailgate/net/Endpoint.h>

namespace tailgate::linux_frontend
{

struct StunProbeObservation
{
    std::string Host;
    int RegionId = 0;
    std::string RegionCode;
    std::optional<net::Endpoint> Mapped;
    int LatencyMs = 0;
};

[[nodiscard]] std::optional<bool>
ClassifyMappingVariance(const std::vector<StunProbeObservation>& observations);

[[nodiscard]] platform::NetcheckReport
BuildNetcheckReport(bool ipv4Available,
                    bool ipv6Available,
                    const std::vector<StunProbeObservation>& stunObservations,
                    const std::vector<platform::DerpLatencyReport>& derpLatencies);

[[nodiscard]] platform::NetcheckReport RunNetcheckProbe(const Status& status, bool verbose);

} // namespace tailgate::linux_frontend
