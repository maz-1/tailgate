#include "BootstrapPlatform.h"

#include "Network.h"
#include "State.h"

namespace tailgate::linux_frontend
{

#if TAILGATE_ENABLE_HOSTED
BootstrapPlatform::BootstrapPlatform(Registration& registration, HostedConnectionRegistry& hosted)
    : m_registration(registration), m_hosted(hosted)
{
}
#else
BootstrapPlatform::BootstrapPlatform(Registration& registration) : m_registration(registration)
{
}
#endif

tailgate::net::Endpoint BootstrapPlatform::ResolveUdp(const std::string& host, std::uint16_t port)
{
    return ResolveIpv4UdpEndpoint(host, port);
}

#if TAILGATE_ENABLE_FUNNEL
std::optional<tailgate::serve::acme::CertificateState> BootstrapPlatform::ReadCertificate()
{
    return ReadAcmeState();
}

void BootstrapPlatform::WriteCertificate(const tailgate::serve::acme::CertificateState& state)
{
    WriteAcmeState(state);
}
#endif

void BootstrapPlatform::Registered(const tailgate::types::netmap::NetworkConfig& network)
{
    m_registration.Accepted();
#if TAILGATE_ENABLE_HOSTED
    m_hosted.UpdateNetworkMap(network);
#else
    (void)network;
#endif
}

} // namespace tailgate::linux_frontend
