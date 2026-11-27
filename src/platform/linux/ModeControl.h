#pragma once

#include <optional>
#include <string>

#if TAILGATE_ENABLE_HOSTED
#include <tailgate/hosted/Connection.h>
#include <tailgate/ipn/ipnlocal/SwitchingNode.h>
#else
#include <tailgate/ipn/ipnlocal/NativeNode.h>
#endif

#include "State.h"

namespace tailgate::linux_frontend
{

// Adapts a signalled preferences reload to the active node backend.
class ModeControl final
{
public:
#if TAILGATE_ENABLE_HOSTED
    ModeControl(ipn::ipnlocal::SwitchingNode& node, hosted::ConnectionOptions options);
#else
    explicit ModeControl(ipn::ipnlocal::NativeNode& node);
#endif
    [[nodiscard]] bool Reload();
    [[nodiscard]] bool UpdateStatus(DaemonStatus& status);
    void ChangeNetwork(std::optional<std::string> networkInterface);
    void SetStunServer(std::optional<net::Endpoint> endpoint);
    [[nodiscard]] bool TransportReady() const;

private:
#if TAILGATE_ENABLE_HOSTED
    ipn::ipnlocal::SwitchingNode& m_node;
    hosted::ConnectionOptions m_options;
    std::optional<SettingsState> m_settings;
    std::optional<ipn::ipnlocal::TransitionStatus> m_reported;
#else
    ipn::ipnlocal::NativeNode& m_node;
    std::optional<SettingsState> m_settings;
    bool m_reported = false;
#endif
};

} // namespace tailgate::linux_frontend
