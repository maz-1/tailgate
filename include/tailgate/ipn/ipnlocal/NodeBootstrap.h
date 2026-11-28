#pragma once

#include <tailgate/control/client/Connection.h>
#include <tailgate/crypto/Certificate.h>
#include <tailgate/net/http/Client.h>
#if TAILGATE_ENABLE_FUNNEL
#include <tailgate/serve/FunnelConfig.h>
#include <tailgate/serve/acme/CertificateState.h>
#endif
#include <tailgate/wgengine/Session.h>

namespace tailgate::ipn::ipnlocal
{

class BootstrapPlatform
{
public:
    virtual ~BootstrapPlatform() = default;
    [[nodiscard]] virtual net::Endpoint ResolveUdp(const std::string& host, std::uint16_t port) = 0;
#if TAILGATE_ENABLE_FUNNEL
    [[nodiscard]] virtual std::optional<serve::acme::CertificateState> ReadCertificate() = 0;
    virtual void WriteCertificate(const serve::acme::CertificateState& state) = 0;
#endif
    virtual void Registered(const types::netmap::NetworkConfig& network) = 0;
};

struct BootstrapResult
{
    types::netmap::NetworkConfig Network;
    int DerpRegion = 0;
    std::string DerpHost;
    std::string CertificatePem;
    std::string PrivateKeyPem;
    std::optional<net::Endpoint> StunServer;
};

#if TAILGATE_ENABLE_HOSTED
struct HostedBootstrapResult
{
    types::netmap::NetworkConfig Network;
    std::string ExitNode;
};
#endif

// Registration, DNS lookup and certificate issuance run on the bootstrap worker,
// never from a VPN packet callback. Streaming processing remains event driven.
class NodeBootstrap final
{
public:
    NodeBootstrap(control::client::Connection& control,
                  wgengine::Session& session,
                  net::http::Client& http,
                  crypto::Certificate& crypto,
                  BootstrapPlatform& platform);
#if TAILGATE_ENABLE_FUNNEL
    static void ConfigureHost(const serve::FunnelConfig& funnel, control::client::HostInfo& host);
    [[nodiscard]] static serve::acme::CertificateState IssueOrReuseCertificate(
        control::client::Connection& control,
        const types::netmap::NetworkConfig& network,
        net::http::Client& http,
        crypto::Certificate& crypto,
        const std::optional<serve::acme::CertificateState>& cached,
        std::string_view domain,
        std::chrono::hours minimumValidity,
        bool& usedCache);
#endif
#if TAILGATE_ENABLE_HOSTED
    [[nodiscard]] static HostedBootstrapResult
    RegisterHosted(control::client::Connection& control,
                   const std::string& authKey,
                   const control::client::RegistrationOptions& registration,
                   const std::string& exitNode);
#endif
    [[nodiscard]] static std::vector<control::client::MapEndpoint>
    DiscoverEndpoints(wgengine::Session& session,
                      const net::Endpoint& localEndpoint,
                      const std::optional<net::Endpoint>& stunServer);
#if TAILGATE_ENABLE_FUNNEL
    [[nodiscard]] BootstrapResult Start(const std::string& authKey,
                                        const control::client::RegistrationOptions& registration,
                                        const net::Endpoint& localEndpoint,
                                        const serve::FunnelConfig& funnel,
                                        const std::string& exitNode);
#else
    [[nodiscard]] BootstrapResult Start(const std::string& authKey,
                                        const control::client::RegistrationOptions& registration,
                                        const net::Endpoint& localEndpoint,
                                        const std::string& exitNode);
#endif

private:
    control::client::Connection& m_control;
    wgengine::Session& m_session;
    net::http::Client& m_http;
    crypto::Certificate& m_crypto;
    BootstrapPlatform& m_platform;
};

} // namespace tailgate::ipn::ipnlocal
