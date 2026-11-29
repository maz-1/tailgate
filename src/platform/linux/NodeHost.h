#pragma once

#include <string>
#include <vector>

#include <tailgate/base/TimeProvider.h>
#include <tailgate/ipn/ipnlocal/NodeBackend.h>
#include <tailgate/net/http/Client.h>
#if TAILGATE_ENABLE_FUNNEL
#include <tailgate/serve/FunnelConfig.h>
#endif
#if TAILGATE_ENABLE_SERVE
#include <tailgate/serve/ServeConfig.h>
#endif

#include "event/EventRegistry.h"

#if TAILGATE_ENABLE_HOSTED
#include "HostedConnectionRegistry.h"
#endif
#include "ModeControl.h"
#include "State.h"

namespace tailgate::linux_frontend
{

struct NodeHostOptions
{
    // Kept in the tailscale family: OpenWrt's LuCI app keys its uci/firewall setup off the name.
    std::string InterfaceName = "tailscale0";
    std::string UnderlayInterface;
    bool AcceptDns = true;
    bool ShieldsUp = false;
    bool AdvertiseRoutes = false;
    bool AdvertiseExitNode = false;
    bool SnatSubnetRoutes = true;
    bool ExitNodeAllowLanAccess = false;
    std::vector<std::string> AdvertisedSubnets;
    bool Ssh = false;
    std::string Socks5Server;
    std::string OutboundHttpProxyListen;
#if TAILGATE_ENABLE_FUNNEL
    serve::FunnelConfig Funnel;
    std::string CertificatePem;
    std::string PrivateKeyPem;
#endif
#if TAILGATE_ENABLE_SERVE
    serve::ServeConfig Serve;
#endif
    std::string RelayName;
};

// Linux host effects around the shared node. Packet processing, protocol deadlines,
// map reconciliation and network transport recovery remain in Core.
class NodeHost final
{
public:
#if TAILGATE_ENABLE_HOSTED
    NodeHost(ipn::ipnlocal::NodeBackend& node,
             wgengine::Session& session,
             event::EventRegistry& events,
             HostedConnectionRegistry& hostedConnections,
             net::http::Client& http,
             base::TimeProvider& time,
             DaemonStatus& status);
#else
    NodeHost(ipn::ipnlocal::NodeBackend& node,
             wgengine::Session& session,
             event::EventRegistry& events,
             net::http::Client& http,
             base::TimeProvider& time,
             DaemonStatus& status);
#endif
    void
    Run(const NodeHostOptions& options, int& readyFd, ModeControl& modes, base::EventLoop& events);

private:
    ipn::ipnlocal::NodeBackend& m_node;
    wgengine::Session& m_session;
    event::EventRegistry& m_events;
#if TAILGATE_ENABLE_HOSTED
    HostedConnectionRegistry& m_hostedConnections;
#endif
    net::http::Client& m_http;
    base::TimeProvider& m_time;
    DaemonStatus& m_status;
};

} // namespace tailgate::linux_frontend
