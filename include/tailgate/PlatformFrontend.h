#pragma once

#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include <tailgate/Status.h>
#include <tailgate/cli/Arguments.h>

namespace tailgate::platform
{

struct PingResult
{
    bool Responded = false;
    bool Local = false;
    std::string NodeName;
    std::string NodeAddress;
    std::string Endpoint;
    std::string Relay;
    int LatencyMilliseconds = 0;
    std::uint16_t PeerApiPort = 0;
};

struct UpResult
{
    bool Ready = false;
};

struct WhoIsResult
{
    bool Found = false;
    bool Self = false;
    tailgate::PeerStatus Node;
};

struct DerpLatencyReport
{
    int RegionId = 0;
    std::string RegionCode;
    std::string RegionName;
    std::string Host;
    int LatencyMs = 0;
    bool Reachable = false;
};

struct NetcheckReport
{
    bool Udp = false;
    bool Ipv4 = false;
    bool Ipv6 = false;
    bool Ipv4CanSend = false;
    bool Ipv6CanSend = false;
    std::optional<bool> MappingVariesByDestIp;
    std::string GlobalV4;
    std::string GlobalV6;
    int PreferredDerp = 0;
    std::string PreferredDerpCode;
    std::vector<DerpLatencyReport> DerpLatencies;
};

class IPlatformFrontend
{
public:
    virtual ~IPlatformFrontend() = default;
    virtual void Configure(const cli::GlobalOptions& options) = 0;
    virtual UpResult Up(const cli::UpOptions& options) = 0;
    virtual int Login(const cli::UpOptions& options) = 0;
    virtual int Daemon(const cli::UpOptions& options) = 0;
    virtual int Cleanup() = 0;
    virtual int Down() = 0;
    virtual int Logout() = 0;
    virtual int Set(const cli::SetOptions& options) = 0;
    virtual int Funnel(const cli::FunnelOptions& options) = 0;
    virtual int Serve(const cli::ServeOptions& options) = 0;
    virtual int Expose(const cli::ExposeOptions& options) = 0;
    virtual int Cert(const cli::CertOptions& options) = 0;
    [[nodiscard]] virtual tailgate::Status ReadStatus() = 0;
    [[nodiscard]] virtual PingResult
    PingOnce(const std::string& target, int timeoutSeconds, std::uint16_t sequence, bool tsmp) = 0;
    [[nodiscard]] virtual WhoIsResult WhoIs(const std::string& target) = 0;
    [[nodiscard]] virtual NetcheckReport Netcheck(bool verbose) = 0;
    [[nodiscard]] virtual std::optional<std::string> ReadHealthJson() = 0;
    [[nodiscard]] virtual std::optional<std::string> ReadMetrics() = 0;
    [[nodiscard]] virtual std::string ActiveProfile() = 0;
    [[nodiscard]] virtual std::vector<std::string> ListProfiles() = 0;
    virtual int SwitchProfile(const std::string& name) = 0;
    virtual int Nc(const cli::NcOptions& options) = 0;
    virtual int Ssh(const cli::SshOptions& options) = 0;
};

[[nodiscard]] std::unique_ptr<IPlatformFrontend> CreateFrontend();

} // namespace tailgate::platform
