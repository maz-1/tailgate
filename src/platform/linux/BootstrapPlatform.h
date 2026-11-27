#pragma once

#include <tailgate/ipn/ipnlocal/NodeBootstrap.h>

#if TAILGATE_ENABLE_HOSTED
#include "HostedConnectionRegistry.h"
#endif
#include "Registration.h"

namespace tailgate::linux_frontend
{

class BootstrapPlatform final : public tailgate::ipn::ipnlocal::BootstrapPlatform
{
public:
#if TAILGATE_ENABLE_HOSTED
    BootstrapPlatform(Registration& registration, HostedConnectionRegistry& hosted);
#else
    explicit BootstrapPlatform(Registration& registration);
#endif
    [[nodiscard]] tailgate::net::Endpoint ResolveUdp(const std::string& host,
                                                     std::uint16_t port) override;
#if TAILGATE_ENABLE_FUNNEL
    [[nodiscard]] std::optional<tailgate::serve::acme::CertificateState> ReadCertificate() override;
    void WriteCertificate(const tailgate::serve::acme::CertificateState& state) override;
#endif
    void Registered(const tailgate::types::netmap::NetworkConfig& network) override;

private:
    Registration& m_registration;
#if TAILGATE_ENABLE_HOSTED
    HostedConnectionRegistry& m_hosted;
#endif
};

} // namespace tailgate::linux_frontend
