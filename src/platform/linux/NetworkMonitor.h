#pragma once

#include <map>
#include <string>
#include <string_view>
#include <vector>

#include <tailgate/net/netmon/Monitor.h>

#include "UniqueFd.h"
#include "event/EventRegistry.h"

namespace tailgate::linux_frontend
{

[[nodiscard]] std::vector<net::netmon::Network> ParseLinuxRoutingTables(
    std::string_view procRouteV4,
    std::string_view procRouteV6,
    const std::map<std::string, std::vector<std::string>>& addresses);

class NetworkMonitor final : public net::netmon::Monitor
{
public:
    NetworkMonitor(event::EventRegistry& events, std::string excludedInterface);
    [[nodiscard]] net::netmon::Snapshot Current() override;
    void ProcessEvent(const base::Event& event);

private:
    std::string m_excludedInterface;
    UniqueFd m_socket;
    event::EventHandle m_registration;
    net::netmon::Snapshot m_snapshot;
    bool m_dirty = true;
};

} // namespace tailgate::linux_frontend
