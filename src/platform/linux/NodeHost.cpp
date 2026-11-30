#include "NodeHost.h"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <filesystem>
#include <format>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <queue>
#include <system_error>
#include <thread>
#include <vector>

#include <arpa/inet.h>
#include <fcntl.h>
#include <unistd.h>

#include <tailgate/base/Logger.h>
#include <tailgate/ipn/ipnlocal/NodeStatus.h>
#include <tailgate/ipn/ipnlocal/UnderlayResolver.h>
#include <tailgate/ipn/ipnlocal/UnderlaySelection.h>
#include <tailgate/net/dns/TailnetDns.h>
#include <tailgate/net/packet/Ip.h>
#include <tailgate/net/packet/Ipv4.h>
#include <tailgate/netcheck/DerpNetcheck.h>

#include "DataplaneEvents.h"
#include "DohClient.h"
#include "Files.h"
#include "GatewayForwarding.h"
#include "Lifecycle.h"
#include "LocalApiServer.h"
#include "NetlinkRouter.h"
#include "Network.h"
#include "NetworkMonitor.h"
#if TAILGATE_ENABLE_FUNNEL
#include "PeerApiServer.h"
#endif
#include "PingIpc.h"
#if TAILGATE_ENABLE_SERVE
#include "ServeServer.h"
#endif
#if TAILGATE_ENABLE_SSH
#include "SshServer.h"
#endif
#include "StatusSchedule.h"
#include "StatusWriter.h"
#include "SystemDnsBridge.h"
#include "UnderlayResolver.h"
#include "UniqueFd.h"
#if TAILGATE_ENABLE_USERSPACE_NET
#include "UserspaceProxyServer.h"
#endif

namespace tailgate::linux_frontend
{
namespace
{

// Drain bursts in bounded batches while leaving other event sources a turn.
constexpr std::size_t MaximumPacketsPerTurn = 64;
constexpr std::size_t PacketBufferSize = 4096;
constexpr int Mtu = 1280;
#if TAILGATE_ENABLE_FUNNEL
constexpr std::uint16_t FunnelPeerApiPort = 41112;
#endif
constexpr std::size_t MaxPendingDohQueries = 32;

class DohDispatcher final
{
public:
    DohDispatcher()
    {
        int pipeFds[2]{-1, -1};
        if (pipe2(pipeFds, O_NONBLOCK | O_CLOEXEC) == 0)
        {
            m_wakeRead = UniqueFd(pipeFds[0]);
            m_wakeWrite = UniqueFd(pipeFds[1]);
            m_worker = std::jthread([this](std::stop_token stopToken) { Run(stopToken); });
        }
    }

    ~DohDispatcher()
    {
        {
            std::lock_guard lock(m_mutex);
            m_stopping = true;
        }
        m_cv.notify_all();
    }

    [[nodiscard]] int WakeFd() const noexcept
    {
        return m_wakeRead.Fd;
    }

    void Enqueue(std::uint16_t wireId,
                 std::string dohUrl,
                 std::vector<std::uint8_t> payload,
                 std::string networkInterface)
    {
        if (m_wakeWrite.Fd < 0)
        {
            return;
        }
        {
            std::lock_guard lock(m_mutex);
            if (m_stopping || m_tasks.size() >= MaxPendingDohQueries)
            {
                return;
            }
            m_tasks.push(Task{.WireId = wireId,
                              .DohUrl = std::move(dohUrl),
                              .Payload = std::move(payload),
                              .NetworkInterface = std::move(networkInterface)});
        }
        m_cv.notify_one();
    }

    [[nodiscard]] std::vector<DohReply> TakeReplies()
    {
        if (m_wakeRead.Fd >= 0)
        {
            char drain[64];
            while (read(m_wakeRead.Fd, drain, sizeof(drain)) > 0)
            {
            }
        }
        std::lock_guard lock(m_mutex);
        std::vector<DohReply> out;
        out.swap(m_replies);
        return out;
    }

private:
    struct Task
    {
        std::uint16_t WireId = 0;
        std::string DohUrl;
        std::vector<std::uint8_t> Payload;
        std::string NetworkInterface;
    };

    void Run(std::stop_token stopToken)
    {
        while (!stopToken.stop_requested())
        {
            Task task;
            {
                std::unique_lock lock(m_mutex);
                m_cv.wait(lock,
                          [&] { return m_stopping || stopToken.stop_requested() || !m_tasks.empty(); });
                if ((m_stopping || stopToken.stop_requested()) && m_tasks.empty())
                {
                    break;
                }
                task = std::move(m_tasks.front());
                m_tasks.pop();
            }
            auto response = ExecuteDohQuery(task.DohUrl, task.Payload, task.NetworkInterface);
            if (!response)
            {
                continue;
            }
            {
                std::lock_guard lock(m_mutex);
                if (m_stopping)
                {
                    break;
                }
                m_replies.push_back(
                    DohReply{.WireId = task.WireId, .Payload = std::move(*response)});
            }
            if (m_wakeWrite.Fd >= 0)
            {
                const char byte = 1;
                if (write(m_wakeWrite.Fd, &byte, 1) < 0)
                {
                }
            }
        }
    }

    UniqueFd m_wakeRead;
    UniqueFd m_wakeWrite;
    std::mutex m_mutex;
    std::condition_variable m_cv;
    std::queue<Task> m_tasks;
    std::vector<DohReply> m_replies;
    bool m_stopping = false;
    std::jthread m_worker;
};

struct PingClient
{
    sockaddr_un Address{};
    socklen_t Length = 0;
};

void InjectDnsReply(ipn::ipnlocal::NodeBackend& node, const ipn::ipnlocal::DnsReply& reply)
{
    std::vector<std::uint8_t> packet =
        reply.Client.Family() == net::AddressFamily::Ipv6
            ? net::packet::Ipv6UdpDatagram::Build(net::dns::MagicDnsIpv6Address(),
                                                  reply.Client.Ip(),
                                                  net::dns::DnsPort,
                                                  reply.Client.Port(),
                                                  reply.Payload)
            : net::packet::Ipv4UdpDatagram::Build(net::dns::MagicDnsIpv4Address,
                                                  reply.Client.Address().HostOrder(),
                                                  net::dns::DnsPort,
                                                  reply.Client.Port(),
                                                  reply.Payload);
    if (!node.WriteHostPacket(std::move(packet)))
    {
        base::Logger("dns").LogWarning("TUN write backpressured; dropped DNS reply");
    }
}

void UpdateResolverFile(const std::vector<std::string>& domains)
{
    try
    {
        WriteResolver("100.100.100.100", domains);
    }
    catch (const std::exception& error)
    {
        base::Logger("dns").LogWarning("could not update /etc/resolv.conf: {}", error.what());
    }
}

class DerpNetcheckRunner final
{
public:
    DerpNetcheckRunner(tailgate::net::http::Client& http,
                       tailgate::base::EventLoop& events,
                       tailgate::base::EventToken token)
        : m_http(http), m_events(events), m_token(token), m_worker([this] { Worker(); })
    {
    }

    ~DerpNetcheckRunner()
    {
        Stop();
    }

    void Request(std::vector<tailgate::types::netmap::DerpRegionInfo> regions, int previous)
    {
        {
            std::lock_guard lock(m_mutex);
            if (m_stopping)
            {
                return;
            }
            m_regions = std::move(regions);
            m_previous = previous;
            ++m_generation;
        }
        m_wake.notify_one();
    }

    [[nodiscard]] std::optional<tailgate::netcheck::DerpNetcheckReport> Take()
    {
        std::lock_guard lock(m_mutex);
        return std::exchange(m_report, std::nullopt);
    }

private:
    void Worker()
    {
        while (true)
        {
            std::vector<tailgate::types::netmap::DerpRegionInfo> regions;
            int previous = 0;
            std::uint64_t generation = 0;
            {
                std::unique_lock lock(m_mutex);
                m_wake.wait(lock,
                            [this]
                            {
                                return m_stopping || m_generation != m_consumed;
                            });
                if (m_stopping)
                {
                    return;
                }
                m_consumed = m_generation;
                generation = m_generation;
                regions = m_regions;
                previous = m_previous;
            }
            auto report = tailgate::netcheck::RunDerpNetcheck(regions, previous, m_http);
            {
                std::lock_guard lock(m_mutex);
                if (!m_stopping && generation == m_generation)
                {
                    m_report = std::move(report);
                }
            }
            m_events.Post({.Token = m_token, .Readiness = tailgate::base::EventReadiness::Readable});
        }
    }

    void Stop()
    {
        {
            std::lock_guard lock(m_mutex);
            if (m_stopping)
            {
                return;
            }
            m_stopping = true;
        }
        m_wake.notify_one();
        if (m_worker.joinable())
        {
            m_worker.join();
        }
    }

    tailgate::net::http::Client& m_http;
    tailgate::base::EventLoop& m_events;
    tailgate::base::EventToken m_token;
    std::mutex m_mutex;
    std::condition_variable m_wake;
    std::thread m_worker;
    std::vector<tailgate::types::netmap::DerpRegionInfo> m_regions;
    std::optional<tailgate::netcheck::DerpNetcheckReport> m_report;
    int m_previous = 0;
    std::uint64_t m_generation = 0;
    std::uint64_t m_consumed = 0;
    bool m_stopping = false;
};

} // namespace

#if TAILGATE_ENABLE_HOSTED
NodeHost::NodeHost(ipn::ipnlocal::NodeBackend& node,
                   wgengine::Session& session,
                   event::EventRegistry& events,
                   HostedConnectionRegistry& hostedConnections,
                   net::http::Client& http,
                   base::TimeProvider& time,
                   DaemonStatus& status)
    : m_node(node),
      m_session(session),
      m_events(events),
      m_hostedConnections(hostedConnections),
      m_http(http),
      m_time(time),
      m_status(status)
{
}
#else
NodeHost::NodeHost(ipn::ipnlocal::NodeBackend& node,
                   wgengine::Session& session,
                   event::EventRegistry& events,
                   net::http::Client& http,
                   base::TimeProvider& time,
                   DaemonStatus& status)
    : m_node(node),
      m_session(session),
      m_events(events),
      m_http(http),
      m_time(time),
      m_status(status)
{
}
#endif

void NodeHost::Run(const NodeHostOptions& options,
                   int& readyFd,
                   ModeControl& modes,
                   base::EventLoop& events)
{
    auto network = m_node.Network();
    auto underlayInterface = options.UnderlayInterface;
    NetworkMonitor monitor(m_events, options.InterfaceName);
    ipn::ipnlocal::UnderlaySelection selection(m_time);
    selection.Start(monitor.Current(), underlayInterface);
    UnderlayResolver platformResolver;
    ipn::ipnlocal::UnderlayResolver resolver(platformResolver, events, m_time);
    const auto resolveStun = [&]()
    {
        resolver.Start(network.StunHost().empty() ? network.DerpHost() : network.StunHost(),
                       network.StunPort(),
                       underlayInterface);
    };
    resolveStun();
    auto originalResolvers = ReadResolverAddresses();
    std::erase(originalResolvers, "100.100.100.100");
    UniqueFd upstreamDns = OpenUdpSocket(options.UnderlayInterface);
    UniqueFd loopbackDns = OpenUdpSocket();
    UniqueFd pingServer = OpenPingServer();
    LocalApiServer localApi(m_events, m_status, LocalApiSocketPath());
    DohDispatcher dohDispatcher;
    const auto registerInput = [this](int descriptor, DataplaneEvent::Kind kind)
    {
        return m_events.Register(
            descriptor, event::EventInterest::Readable, DataplaneEvent(kind).Token());
    };
    auto upstreamEvent = registerInput(upstreamDns.Fd, DataplaneEvent::Kind::UpstreamDns);
    auto loopbackDnsEvent = registerInput(loopbackDns.Fd, DataplaneEvent::Kind::LoopbackDns);
    auto pingEvent = registerInput(pingServer.Fd, DataplaneEvent::Kind::Ping);
    auto dohEvent = registerInput(dohDispatcher.WakeFd(), DataplaneEvent::Kind::DohDns);
    const bool userspaceOnly = (options.InterfaceName == "userspace-networking");
    const auto configureAddresses = [&]()
    {
        if (userspaceOnly)
        {
            return;
        }
        SetInterfaceAddress(options.InterfaceName, network.SelfAddress());
        if (!network.FirstIpv6Address().empty())
        {
            SetInterfaceIpv6Address(options.InterfaceName, network.FirstIpv6Address());
        }
        SetInterfaceMtu(options.InterfaceName, Mtu);
    };
    configureAddresses();
    const bool enableIpv6Policy = !network.FirstIpv6Address().empty();
    NetlinkRouter netlinkRouter;
    auto routes = m_node.Policy().Routes();
    GatewayForwarding gatewayForwarding;
    if (!userspaceOnly)
    {
        netlinkRouter.EnsurePolicyRules(options.ExitNodeAllowLanAccess, enableIpv6Policy);
        for (const auto& route : routes.Routes())
        {
            AddRoute(options.InterfaceName, route);
        }
        for (const auto& routeV6 : routes.RoutesV6())
        {
            netlinkRouter.AddRoute(options.InterfaceName, routeV6);
        }
        gatewayForwarding.Apply(options.InterfaceName,
                                options.AdvertiseRoutes,
                                options.AdvertiseExitNode,
                                options.SnatSubnetRoutes,
                                options.AdvertisedSubnets);
    }
    SystemDnsBridge dnsBridge;
    const auto applyDnsConfig = [&]()
    {
        if (!options.AcceptDns)
        {
            return;
        }
        const std::vector<std::string> domains = BuildEffectiveSplitDnsDomains(network);
        if (!dnsBridge.Apply(domains))
        {
            UpdateResolverFile(domains);
        }
    };
    applyDnsConfig();
#if TAILGATE_ENABLE_USERSPACE_NET
    std::unique_ptr<UserspaceProxyServer> proxyServer;
    m_status.Socks5Server.clear();
    if (!options.Socks5Server.empty() || !options.OutboundHttpProxyListen.empty())
    {
        proxyServer = std::make_unique<UserspaceProxyServer>(options.Socks5Server,
                                                             options.OutboundHttpProxyListen);
        if (proxyServer->Socks5Port() != 0)
        {
            std::string host = "127.0.0.1";
            if (!options.Socks5Server.empty())
            {
                const std::string_view spec(options.Socks5Server);
                if (spec.starts_with('['))
                {
                    if (const std::size_t close = spec.find(']'); close != std::string_view::npos)
                    {
                        const std::string_view inner = spec.substr(1, close - 1);
                        host = (inner == "::" || inner.empty())
                                   ? "[::1]"
                                   : std::string(spec.substr(0, close + 1));
                    }
                }
                else if (const std::size_t colon = spec.rfind(':');
                         colon != std::string_view::npos && colon > 0)
                {
                    const std::string_view inner = spec.substr(0, colon);
                    host = inner == "0.0.0.0" ? "127.0.0.1" : std::string(inner);
                }
                else if (spec != "0.0.0.0")
                {
                    host = std::string(spec);
                }
            }
            m_status.Socks5Server = std::format("{}:{}", host, proxyServer->Socks5Port());
        }
        base::Logger("userspace-net")
            .LogInfo("proxy listeners started socks5={} http={}",
                     proxyServer->Socks5Port(),
                     proxyServer->HttpProxyPort());
    }
#endif
#if TAILGATE_ENABLE_SSH
    std::unique_ptr<SshServer> sshServer;
    if (options.Ssh && !userspaceOnly && !network.SelfAddress().empty())
    {
        try
        {
            sshServer = std::make_unique<SshServer>(network.SelfAddress());
            sshServer->UpdateNetwork(network);
        }
        catch (const std::exception& error)
        {
            base::Logger("ssh").LogWarning("failed to start Tailscale SSH server: {}",
                                           error.what());
        }
    }
#endif
#if TAILGATE_ENABLE_SERVE
    std::unique_ptr<ServeServer> serveServer;
    if (options.Serve.LocalPort != 0 && !userspaceOnly && !network.SelfAddress().empty())
    {
        try
        {
#if TAILGATE_ENABLE_FUNNEL
            serveServer = std::make_unique<ServeServer>(
                network.SelfAddress(),
                options.Serve,
                ServeServer::PeerIdentityFn{},
                options.CertificatePem,
                options.PrivateKeyPem);
#else
            serveServer = std::make_unique<ServeServer>(network.SelfAddress(), options.Serve);
#endif
            serveServer->UpdateNetwork(network);
        }
        catch (const std::exception& error)
        {
            base::Logger("serve").LogWarning("failed to start tailnet Serve server: {}",
                                             error.what());
        }
    }
#endif
#if TAILGATE_ENABLE_FUNNEL
    std::vector<std::unique_ptr<PeerApiServer>> peerApiServers;
    if (serve::IsEnabled(options.Funnel))
    {
        const auto host = network.SelfName().empty() ? network.DisplayName() : network.SelfName();
        const auto target = serve::TargetHostPort(host, options.Funnel.Port);
        for (const auto& address : {network.SelfAddress(), network.FirstIpv6Address()})
        {
            if (!address.empty())
            {
                peerApiServers.push_back(std::make_unique<PeerApiServer>(address,
                                                                         FunnelPeerApiPort,
                                                                         target,
                                                                         options.Funnel.LocalPort,
                                                                         options.CertificatePem,
                                                                         options.PrivateKeyPem));
            }
        }
    }
    m_node.SetPeerApiPort(serve::IsEnabled(options.Funnel) ? FunnelPeerApiPort : 0);
#else
    m_node.SetPeerApiPort(0);
#endif
    m_node.SetShieldsUp(options.ShieldsUp);
    m_status.ShieldsUp = options.ShieldsUp;
    ipn::ipnlocal::NodeStatus status(m_status);
    status.ApplyNetwork(network);
    WriteDaemonStatus(m_status);
    bool notifiedReady = false;
    const auto notifyReadyIfNeeded = [&]()
    {
        if (!m_node.Ready())
        {
            return;
        }
        if (readyFd >= 0)
        {
            const char ready = '1';
            if (write(readyFd, &ready, 1) != 1)
            {
                base::Logger("daemon").LogWarning(
                    "failed to notify parent that the tunnel is ready");
            }
            close(readyFd);
            readyFd = -1;
        }
        if (!notifiedReady)
        {
            Lifecycle::NotifyServiceManager("READY=1\n");
            notifiedReady = true;
        }
    };
    notifyReadyIfNeeded();
    std::string publishedServiceStatus;
    const auto publishServiceStatus = [&](bool force)
    {
        std::string text =
            m_status.BackendState.empty() ? std::string{"Starting"} : m_status.BackendState;
        if (!m_status.Error.empty())
        {
            text += ": " + m_status.Error;
        }
        else if (!m_status.AuthorizationUrl.empty())
        {
            text += ": login at " + m_status.AuthorizationUrl;
        }
        if (!force && text == publishedServiceStatus)
        {
            return;
        }
        publishedServiceStatus = std::move(text);
        Lifecycle::PublishStatus(publishedServiceStatus);
    };
    publishServiceStatus(true);
    // The heartbeat is driven by a helper thread guarded by a liveness counter: a stalled main
    // loop stops advancing the counter, so heartbeats stop and the service manager can restart us.
    std::atomic<std::uint64_t> loopIterations = 0;
    std::jthread watchdog;
    if (const std::optional<std::chrono::milliseconds> watchdogInterval =
            Lifecycle::WatchdogInterval())
    {
        watchdog = std::jthread(
            [&loopIterations, interval = *watchdogInterval](std::stop_token stopToken)
            {
                std::uint64_t observed = loopIterations.load();
                while (!stopToken.stop_requested())
                {
                    const auto step = std::min<std::chrono::milliseconds>(interval,
                                                                          std::chrono::seconds(1));
                    for (auto remaining = interval;
                         remaining > std::chrono::milliseconds::zero() &&
                         !stopToken.stop_requested();
                         remaining -= step)
                    {
                        std::this_thread::sleep_for(std::min(step, remaining));
                    }
                    if (stopToken.stop_requested())
                    {
                        return;
                    }
                    const std::uint64_t current = loopIterations.load();
                    if (current == observed)
                    {
                        continue;
                    }
                    observed = current;
                    Lifecycle::NotifyWatchdog();
                }
            });
    }
    StatusWriter writer;
    std::map<std::uint64_t, PingClient> pings;
    std::uint64_t nextPing = 1;
    StatusSchedule statusSchedule(m_time.Now());
    std::optional<DaemonStatus> lastSubmittedStatus;
    const auto submitStatus = [&]()
    {
        writer.Submit(m_status);
        lastSubmittedStatus = m_status;
        statusSchedule.Submitted(m_time.Now());
        publishServiceStatus(false);
    };
    bool routesDirty = false;
    DerpNetcheckRunner netcheck(m_http, events, DataplaneEvent(DataplaneEvent::Kind::Netcheck).Token());
    while (!Lifecycle::Stopping())
    {
        loopIterations.fetch_add(1, std::memory_order_relaxed);
        if (Lifecycle::Reloading())
        {
            if (!modes.Reload())
            {
                break;
            }
            Lifecycle::ClearReload();
        }
        if (const auto change = selection.Poll(monitor.Current(), modes.TransportReady()))
        {
            resolver.Cancel();
            modes.SetStunServer(std::nullopt);
            const auto selected = change->Network ? change->Network->Interface : std::nullopt;
            if (auto* control = m_session.ControlConnection())
            {
                control->SetEndpoints({});
                control->ChangeNetwork(selected);
            }
            modes.ChangeNetwork(selected);
            upstreamEvent.Reset();
            upstreamDns.Reset();
            if (selected)
            {
                underlayInterface = *selected;
                upstreamDns = OpenUdpSocket(underlayInterface);
                upstreamEvent = registerInput(upstreamDns.Fd, DataplaneEvent::Kind::UpstreamDns);
                resolveStun();
                if (!userspaceOnly)
                {
                    gatewayForwarding.Apply(options.InterfaceName,
                                            options.AdvertiseRoutes,
                                            options.AdvertiseExitNode,
                                            options.SnatSubnetRoutes,
                                            options.AdvertisedSubnets);
                        }
                        netcheck.Request(network.DerpRegions(), network.DerpRegion());
                    }
                    }
        if (const auto resolved = resolver.Poll())
        {
            modes.SetStunServer(resolved);
        }
        if (modes.UpdateStatus(m_status))
        {
            submitStatus();
        }
        const auto eventCount =
            std::max<std::size_t>(16, network.Peers().size() + m_session.DerpConnectionCount() + 8);
        auto completed = m_node.Wait(eventCount, MaximumPacketsPerTurn, PacketBufferSize);
        for (const auto& event : completed.Transport.PlatformEvents)
        {
            if (DataplaneEvent::FromValue(event.Token.Value).Type() ==
                DataplaneEvent::Kind::Network)
            {
                routesDirty = true;
            }
            monitor.ProcessEvent(event);
            localApi.ProcessEvent(event);
        }
        notifyReadyIfNeeded();
        if (routesDirty && !userspaceOnly)
        {
            routesDirty = false;
            try
            {
                tailgate::linux_frontend::EnsureRoutes(options.InterfaceName,
                                                       m_node.Policy().Routes());
            }
            catch (const std::exception& error)
            {
                tailgate::base::Logger("routes").LogWarning("could not reconcile routes: {}",
                                                            error.what());
            }
        }
        if (completed.NetworkChanged)
        {
            network = m_node.Network();
            if (!userspaceOnly)
            {
                configureAddresses();
                ApplyRouteChanges(options.InterfaceName, routes, m_node.Policy().Routes());
            }
            routes = m_node.Policy().Routes();
            routesDirty = true;
            applyDnsConfig();
#if TAILGATE_ENABLE_SSH
            if (sshServer)
            {
                sshServer->UpdateNetwork(network);
            }
#endif
#if TAILGATE_ENABLE_SERVE
            if (serveServer)
            {
                serveServer->UpdateNetwork(network);
            }
#endif
#if TAILGATE_ENABLE_HOSTED
            m_hostedConnections.UpdateNetworkMap(network);
#endif
            status.ApplyNetwork(network);
            submitStatus();
        }
        if (completed.Endpoints)
        {
            const auto port = completed.Endpoints->BoundEndpoint.Port();
            std::vector<net::Endpoint> locals;
            if (const auto primary = TryInterfaceUnderlayAddress(underlayInterface))
            {
                locals.emplace_back(*primary, port);
            }
            for (const auto& address : LocalInterfaceAddresses(options.InterfaceName))
            {
                net::Endpoint local(address, port);
                if (std::find(locals.begin(), locals.end(), local) == locals.end())
                {
                    locals.push_back(std::move(local));
                }
            }
            if (!locals.empty())
            {
                m_node.PublishEndpoints(locals, completed.Endpoints->PublicEndpoint);
            }
        }
        for (auto& query : completed.HostDnsQueries)
        {
            auto forward =
                m_node.ForwardDns(query.Client, std::move(query.Payload), originalResolvers);
            if (forward.Status == ipn::ipnlocal::DnsForwardStatus::UnsupportedResolver)
            {
                base::Logger("dns").LogWarning("dropping query for unsupported resolver transport");
                continue;
            }
            if (forward.Status == ipn::ipnlocal::DnsForwardStatus::Ready &&
                !forward.DohUrl.empty())
            {
                dohDispatcher.Enqueue(forward.WireId,
                                      std::move(forward.DohUrl),
                                      std::move(forward.Payload),
                                      underlayInterface);
            }
            else if (forward.Status == ipn::ipnlocal::DnsForwardStatus::Ready &&
                     !forward.TunnelPacket)
            {
                const int targetFd =
                    forward.Resolver.Ip().IsLoopback() ? loopbackDns.Fd : upstreamDns.Fd;
                if (targetFd >= 0)
                {
                    (void)TrySendUdp(targetFd, forward.Resolver, forward.Payload);
                }
            }
            if (forward.LocalReply)
            {
                InjectDnsReply(m_node, *forward.LocalReply);
            }
        }
        for (const auto& received : completed.Received)
        {
            if (!received.HostAvailable)
            {
                throw std::system_error(std::make_error_code(std::errc::no_buffer_space));
            }
            if (received.Dns)
            {
                InjectDnsReply(m_node, *received.Dns);
            }
            if (received.Ping)
            {
                const auto client = pings.find(received.Ping->RequestId);
                if (client != pings.end())
                {
                    const auto& result = *received.Ping;
                    PingResponse response;
                    response.Responded = result.Responded;
                    response.LatencyMilliseconds = static_cast<int>(
                        std::chrono::duration_cast<std::chrono::milliseconds>(result.Latency)
                            .count());
                    response.NodeName = result.PeerName;
                    response.NodeAddress = result.PeerAddress;
                    response.Endpoint =
                        received.DirectSource ? received.DirectSource->ToString() : std::string{};
#if TAILGATE_ENABLE_HOSTED
                    const auto peer =
                        std::ranges::find_if(network.Peers(),
                                             [&](const auto& candidate)
                                             {
                                                 return candidate.Address() == result.PeerAddress;
                                             });
                    if (peer != network.Peers().end())
                    {
                        response.Endpoint = m_hostedConnections.PathForNode(peer->NodeId())
                                                .value_or(response.Endpoint);
                    }
#endif
                    if (!options.RelayName.empty())
                    {
                        response.Endpoint = std::format("tailgate({})", options.RelayName);
                    }
                    response.Relay = result.Relay;
                    response.PeerApiPort = result.PeerApiPort;
                    SendPingResponse(
                        pingServer.Fd, client->second.Address, client->second.Length, response);
                    pings.erase(client);
                }
            }
        }
        status.UpdatePaths(completed.Transport, network);
        if (completed.Transport.MaintenanceDue)
        {
            m_node.UpdateStatus(m_status);
        }
        const auto statusNow = m_time.Now();
        const bool pathChanged = !completed.Transport.PathEvents.empty();
        if (pathChanged || statusSchedule.CheckDue(statusNow))
        {
            const bool changed = !lastSubmittedStatus || m_status != *lastSubmittedStatus;
            if (statusSchedule.ShouldSubmit(statusNow, changed, pathChanged))
            {
                submitStatus();
            }
        }
        for (const auto& event : completed.Transport.PlatformEvents)
        {
            if (!base::HasReadiness(event.Readiness, base::EventReadiness::Readable))
            {
                continue;
            }
            switch (DataplaneEvent::FromValue(event.Token.Value).Type())
            {
            case DataplaneEvent::Kind::UpstreamDns:
            case DataplaneEvent::Kind::LoopbackDns:
            {
                const int dnsFd =
                    DataplaneEvent::FromValue(event.Token.Value).Type() ==
                            DataplaneEvent::Kind::LoopbackDns
                        ? loopbackDns.Fd
                        : upstreamDns.Fd;
                net::Endpoint source{};
                auto payload = ReceiveUdp(dnsFd, &source);
                if (const auto reply = m_node.CompleteDns(source, std::move(payload)))
                {
                    InjectDnsReply(m_node, *reply);
                }
                break;
            }
            case DataplaneEvent::Kind::DohDns:
            {
                for (auto& replyItem : dohDispatcher.TakeReplies())
                {
                    if (const auto reply =
                            m_node.CompleteDoh(replyItem.WireId, std::move(replyItem.Payload)))
                    {
                        InjectDnsReply(m_node, *reply);
                    }
                }
                break;
            }
            case DataplaneEvent::Kind::Netcheck:
            {
                const auto report = netcheck.Take();
                if (!report || report->PreferredRegion <= 0 ||
                    report->PreferredRegion == network.DerpRegion())
                {
                    break;
                }
                tailgate::base::Log(
                    tailgate::base::LogLevel::Info,
                    "netcheck",
                    std::format("home DERP changed from {} to {} ({})",
                                network.DerpRegion(),
                                report->PreferredRegion,
                                report->PreferredHost));
                m_node.SetHomeDerpRegion(report->PreferredRegion, report->PreferredHost);
                network = m_node.Network();
                status.ApplyNetwork(network);
                submitStatus();
                if (auto* control = m_session.ControlConnection())
                {
                    control->SetPreferredDerp(report->PreferredRegion);
                }
                break;
            }
            case DataplaneEvent::Kind::Ping:
            {
                PingRequest request;
                PingClient client;
                client.Length = sizeof(client.Address);
                if (ReceivePingRequest(pingServer.Fd, request, client.Address, client.Length))
                {
                    const auto id = nextPing++;
                    const auto started = m_node.StartPing(
                        {.Id = id,
                         .Target = request.Target,
                         .PingMode = request.Tsmp ? wgengine::ping::Mode::Tsmp
                                                  : wgengine::ping::Mode::Disco,
                         .Timeout = std::chrono::seconds(std::max(1, request.TimeoutSeconds)),
                         .Relay = {}});
                    if (started == wgengine::ping::StartStatus::Ready)
                    {
                        pings.emplace(id, client);
                    }
                    else
                    {
                        SendPingResponse(pingServer.Fd, client.Address, client.Length, {});
                    }
                }
                break;
            }
            default:
                break;
            }
        }
    }
    watchdog.request_stop();
    dnsBridge.Cleanup();
    if (!userspaceOnly)
    {
        gatewayForwarding.Cleanup();
        netlinkRouter.RemovePolicyRules(enableIpv6Policy);
    }
    if (Lifecycle::Stopping())
    {
        Lifecycle::NotifyServiceManager("STOPPING=1\n");
        m_node.Shutdown();
    }
    std::error_code ignored;
    std::filesystem::remove(PingSocketPath(), ignored);
}

} // namespace tailgate::linux_frontend
