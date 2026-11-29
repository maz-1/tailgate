#include "tailgate/ipn/ipnlocal/NodeBootstrap.h"

#include <algorithm>
#include <chrono>
#include <format>
#include <utility>

#include <tailgate/base/Logging.h>
#include <tailgate/base/Strings.h>
#include <tailgate/ipn/ipnlocal/NodeError.h>
#include <tailgate/netcheck/DerpNetcheck.h>
#if TAILGATE_ENABLE_FUNNEL
#include <tailgate/serve/acme/Client.h>
#endif

namespace
{

constexpr auto StunResponseTimeout = std::chrono::seconds(3);

#if TAILGATE_ENABLE_FUNNEL
constexpr int FunnelPeerApiPort = 41112;

std::string FeatureEnablementSummary(const tailgate::control::client::FeatureEnablement& enablement)
{
    std::string result;
    if (!enablement.Text.empty())
    {
        result += enablement.Text;
        if (enablement.Text.back() != '\n')
        {
            result += '\n';
        }
    }
    if (!enablement.Url.empty())
    {
        result += enablement.Url;
        if (enablement.Url.back() != '\n')
        {
            result += '\n';
        }
    }
    if (enablement.ShouldWait)
    {
        result += "Open the URL above to enable Funnel, then retry the command.";
    }
    else if (!enablement.Complete)
    {
        result += "Funnel is not enabled for this node.";
    }
    return result;
}

class ControlDnsPublisher final : public tailgate::serve::acme::ChallengePublisher
{
public:
    explicit ControlDnsPublisher(tailgate::control::client::Connection& control)
        : m_control(control)
    {
    }

    void PublishDnsTxt(const std::string& name, const std::string& value) override
    {
        tailgate::base::Log(
            tailgate::base::LogLevel::Info, "acme", "publishing DNS-01 record " + name);
        m_control.SetDnsTxt(name, value);
    }

private:
    tailgate::control::client::Connection& m_control;
};
#endif

} // namespace

namespace tailgate::ipn::ipnlocal
{

NodeBootstrap::NodeBootstrap(control::client::Connection& control,
                             wgengine::Session& session,
                             net::http::Client& http,
                             crypto::Certificate& crypto,
                             BootstrapPlatform& platform)
    : m_control(control), m_session(session), m_http(http), m_crypto(crypto), m_platform(platform)
{
}

#if TAILGATE_ENABLE_FUNNEL
serve::acme::CertificateState NodeBootstrap::IssueOrReuseCertificate(
    control::client::Connection& control,
    const types::netmap::NetworkConfig& network,
    net::http::Client& http,
    crypto::Certificate& crypto,
    const std::optional<serve::acme::CertificateState>& cached,
    std::string_view domain,
    std::chrono::hours minimumValidity,
    bool& usedCache)
{
    std::string normalizedDomain = base::ToLower(base::Trim(domain));
    while (!normalizedDomain.empty() && normalizedDomain.back() == '.')
    {
        normalizedDomain.pop_back();
    }
    if (!network.HasCapability("https"))
    {
        base::Log(base::LogLevel::Error,
                  "control",
                  "HTTPS capability is not enabled; capabilities=" + network.CapabilitySummary());
        throw NodeError(NodeFailure::HttpsUnavailable);
    }
    const bool authorized = std::any_of(network.CertDomains().begin(),
                                        network.CertDomains().end(),
                                        [&](const std::string& candidate)
                                        { return base::ToLower(candidate) == normalizedDomain; });
    if (normalizedDomain.empty() || !authorized)
    {
        base::Log(base::LogLevel::Error,
                  "control",
                  "control did not authorize an HTTPS certificate for " + normalizedDomain);
        throw NodeError(NodeFailure::CertificateDenied);
    }

    if (cached && base::ToLower(cached->Domain) == normalizedDomain &&
        !cached->CertificatePem.empty() && !cached->PrivateKeyPem.empty() &&
        crypto.CertificateValidFor(cached->CertificatePem, minimumValidity))
    {
        usedCache = true;
        base::Log(base::LogLevel::Info, "acme", "using cached certificate for " + normalizedDomain);
        return *cached;
    }

    usedCache = false;
    ControlDnsPublisher publisher(control);
    tailgate::serve::acme::AcmeClient acme(http, crypto, publisher);
    const std::optional<std::string> accountKey =
        cached && !cached->AccountPrivateKey.empty()
            ? std::optional<std::string>(cached->AccountPrivateKey)
            : std::nullopt;
    base::Log(base::LogLevel::Info, "acme", "requesting certificate for " + normalizedDomain);
    const tailgate::serve::acme::Certificate issued = acme.Issue(normalizedDomain, accountKey);
    return serve::acme::CertificateState{.Domain = normalizedDomain,
                                         .AccountPrivateKey = acme.AccountPrivateKey(),
                                         .CertificatePem = issued.CertificatePem,
                                         .PrivateKeyPem = issued.PrivateKeyPem};
}

void NodeBootstrap::ConfigureHost(const serve::FunnelConfig& funnel,
                                  control::client::HostInfo& host)
{
    tailgate::serve::ApplyToHostInfo(funnel, host);
    if (tailgate::serve::IsEnabled(funnel))
    {
        host.AddService(tailgate::control::client::HostService{.Protocol = "peerapi4",
                                                               .Port = FunnelPeerApiPort});
        host.AddService(tailgate::control::client::HostService{.Protocol = "peerapi6",
                                                               .Port = FunnelPeerApiPort});
        host.AddService(
            tailgate::control::client::HostService{.Protocol = "peerapi-dns-proxy", .Port = 1});
        tailgate::base::Log(
            tailgate::base::LogLevel::Info,
            "control",
            std::format("advertising funnel hostinfo: ingress={} wire-ingress={} peerapi-port={}",
                        host.IngressEnabled() ? 1 : 0,
                        host.WireIngress() ? 1 : 0,
                        FunnelPeerApiPort));
    }
}
#endif

#if TAILGATE_ENABLE_HOSTED
HostedBootstrapResult
NodeBootstrap::RegisterHosted(control::client::Connection& control,
                              const std::string& authKey,
                              const control::client::RegistrationOptions& options,
                              const std::string& exitNode)
{
    auto registration = control.RegisterUntilAuthorized(authKey, options);
    if (!registration.Network)
    {
        throw NodeError(NodeFailure::MissingNetworkMap);
    }
    auto network = std::move(*registration.Network);
    control.UpdateHostInfo(network.DerpRegion());
    if (!registration.NetworkMapStreaming)
    {
        control.SetPreferredDerp(network.DerpRegion());
    }
    const auto effectiveExit = network.FindExitNode(exitNode, true) ? exitNode : std::string{};
    return {.Network = std::move(network), .ExitNode = effectiveExit};
}
#endif

std::vector<control::client::MapEndpoint>
NodeBootstrap::DiscoverEndpoints(wgengine::Session& session,
                                 const net::Endpoint& localEndpoint,
                                 const std::optional<net::Endpoint>& stunServer)
{
    std::vector<control::client::MapEndpoint> endpoints{
        {.AddressPort = localEndpoint.ToString(), .Type = control::client::EndpointType::Local}};
    if (stunServer)
    {
        if (const auto discovered = session.DiscoverEndpoint(*stunServer, StunResponseTimeout))
        {
            endpoints.insert(endpoints.begin(),
                             {.AddressPort = discovered->ToString(),
                              .Type = control::client::EndpointType::Stun});
        }
    }
    return endpoints;
}

#if TAILGATE_ENABLE_FUNNEL
BootstrapResult
NodeBootstrap::Start(const std::string& authKey,
                     const control::client::RegistrationOptions& registrationOptions,
                     const net::Endpoint& localEndpoint,
                     const serve::FunnelConfig& funnel,
                     const std::string& exitNode)
#else
BootstrapResult
NodeBootstrap::Start(const std::string& authKey,
                     const control::client::RegistrationOptions& registrationOptions,
                     const net::Endpoint& localEndpoint,
                     const std::string& exitNode)
#endif
{
    (void)m_http;
    (void)m_crypto;
    auto& control = m_control;
    std::vector<tailgate::control::client::MapEndpoint> advertisedEndpoints{
        tailgate::control::client::MapEndpoint{.AddressPort = localEndpoint.ToString(),
                                               .Type =
                                                   tailgate::control::client::EndpointType::Local}};
    control.SetEndpoints(advertisedEndpoints);
    tailgate::control::client::RegistrationResult registration =
        control.RegisterUntilAuthorized(authKey, registrationOptions);
    if (!registration.Network)
    {
        tailgate::base::Log(tailgate::base::LogLevel::Error,
                            "control",
                            "control registration completed without a network map");
        throw NodeError(NodeFailure::MissingNetworkMap);
    }
    tailgate::types::netmap::NetworkConfig config = std::move(*registration.Network);
    m_platform.Registered(config);
    std::string funnelCertificatePem;
    std::string funnelPrivateKeyPem;
#if TAILGATE_ENABLE_FUNNEL
    if (tailgate::serve::IsEnabled(funnel))
    {
        tailgate::base::Log(tailgate::base::LogLevel::Info,
                            "control",
                            "node capabilities=" + config.CapabilitySummary());
        if (!config.HasCapability("https") || !config.HasCapability("funnel"))
        {
            const tailgate::control::client::FeatureEnablement enablement =
                control.QueryFeature("funnel");
            if (!enablement.Complete)
            {
                tailgate::base::Log(tailgate::base::LogLevel::Error,
                                    "control",
                                    std::format("{}\ncapabilities={}",
                                                FeatureEnablementSummary(enablement),
                                                config.CapabilitySummary()));
                throw NodeError(NodeFailure::FunnelEnablementRequired);
            }
            config = control.RequestNetworkMap();
            tailgate::base::Log(tailgate::base::LogLevel::Info,
                                "control",
                                "node capabilities after Funnel enablement=" +
                                    config.CapabilitySummary());
        }
        if (!config.HasCapability("https"))
        {
            tailgate::base::Log(tailgate::base::LogLevel::Error,
                                "control",
                                "Funnel not available; HTTPS capability is not enabled; "
                                "capabilities=" +
                                    config.CapabilitySummary());
            throw NodeError(NodeFailure::HttpsUnavailable);
        }
        if (!config.HasCapability("funnel"))
        {
            tailgate::base::Log(tailgate::base::LogLevel::Error,
                                "control",
                                "Funnel not available; node does not have funnel capability; "
                                "capabilities=" +
                                    config.CapabilitySummary());
            throw NodeError(NodeFailure::FunnelUnavailable);
        }
        if (!config.AllowsFunnelPort(funnel.Port))
        {
            tailgate::base::Log(
                tailgate::base::LogLevel::Error,
                "control",
                std::format("Funnel not available; port {} is not allowed by control; "
                            "capabilities={}",
                            funnel.Port,
                            config.CapabilitySummary()));
            throw NodeError(NodeFailure::FunnelPortDenied);
        }

        std::string certificateDomain = config.SelfName();
        constexpr std::chrono::hours RenewalWindow = std::chrono::hours(24 * 30);
        const std::optional<serve::acme::CertificateState> cached = m_platform.ReadCertificate();
        bool usedCache = false;
        const serve::acme::CertificateState certificate =
            IssueOrReuseCertificate(control,
                                    config,
                                    m_http,
                                    m_crypto,
                                    cached,
                                    certificateDomain,
                                    RenewalWindow,
                                    usedCache);
        funnelCertificatePem = certificate.CertificatePem;
        funnelPrivateKeyPem = certificate.PrivateKeyPem;
        if (!usedCache)
        {
            m_platform.WriteCertificate(certificate);
        }
    }
#endif
    int derpRegion = config.DerpRegion();
    std::string derpHost = config.DerpHost();
    if (!exitNode.empty())
    {
        const auto selectedExitNode = config.FindExitNode(exitNode, true);
        if (!selectedExitNode)
        {
            tailgate::base::Log(tailgate::base::LogLevel::Error,
                                "control",
                                "exit node was not found in the network map: " + exitNode);
            throw NodeError(NodeFailure::ExitNodeMissing);
        }
        const tailgate::types::netmap::PeerConfig& peer = config.Peers()[*selectedExitNode];
        if (peer.DerpRegion() == 0 || peer.DerpHost().empty())
        {
            tailgate::base::Log(tailgate::base::LogLevel::Error,
                                "control",
                                "exit node has no usable DERP region: " + exitNode);
            throw NodeError(NodeFailure::ExitNodeDerpMissing);
        }
        derpRegion = peer.DerpRegion();
        derpHost = peer.DerpHost();
    }

    // Go clients report the reachable home DERP from netcheck. Probe only when the control map
    // actually describes regions; a Headscale map without DERP metadata keeps the parsed value.
    if (!config.DerpRegions().empty())
    {
        const auto report = tailgate::netcheck::RunDerpNetcheck(
            config.DerpRegions(), derpRegion, m_http, std::chrono::seconds(2));
        if (report.PreferredRegion > 0 && report.PreferredRegion != derpRegion)
        {
            tailgate::base::Log(tailgate::base::LogLevel::Info,
                                "netcheck",
                                std::format("home DERP changed from {} to {} ({})",
                                            derpRegion,
                                            report.PreferredRegion,
                                            report.PreferredHost));
            derpRegion = report.PreferredRegion;
            derpHost = report.PreferredHost;
        }
    }

    std::optional<net::Endpoint> stunServer;
    if (derpRegion != 0 && !derpHost.empty())
    {
        try
        {
            stunServer = m_platform.ResolveUdp(
                config.StunHost().empty() ? derpHost : config.StunHost(), config.StunPort());
            advertisedEndpoints = DiscoverEndpoints(m_session, localEndpoint, stunServer);
            if (advertisedEndpoints.size() > 1)
            {
                control.SetEndpoints(advertisedEndpoints);
                tailgate::base::Log(tailgate::base::LogLevel::Info,
                                    "control",
                                    std::format("advertising STUN endpoint {} via {}",
                                                advertisedEndpoints.front().AddressPort,
                                                derpHost));
            }
        }
        catch (const std::exception& error)
        {
            tailgate::base::Log(tailgate::base::LogLevel::Warning,
                                "control",
                                "failed to discover STUN endpoint: " + std::string(error.what()));
        }
    }
    // Streaming map requests are read-only at modern capability versions, so control may ignore
    // their Hostinfo. Publish the home DERP and endpoints before opening the map stream.
    control.UpdateHostInfo(derpRegion);
    if (!registration.NetworkMapStreaming)
    {
        control.SetPreferredDerp(derpRegion);
    }
    control.StartStreaming();
    config.DerpRegion(derpRegion);
    config.DerpHost(derpHost);
    return BootstrapResult{.Network = std::move(config),
                           .DerpRegion = derpRegion,
                           .DerpHost = std::move(derpHost),
                           .CertificatePem = std::move(funnelCertificatePem),
                           .PrivateKeyPem = std::move(funnelPrivateKeyPem),
                           .StunServer = stunServer};
}

} // namespace tailgate::ipn::ipnlocal
