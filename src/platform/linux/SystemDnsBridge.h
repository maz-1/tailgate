#pragma once

#include <string>
#include <string_view>
#include <vector>

namespace tailgate::linux_frontend
{

[[nodiscard]] std::string BuildDnsmasqSplitDnsConfig(const std::vector<std::string>& domains,
                                                     std::string_view dnsIp = "100.100.100.100");

[[nodiscard]] std::string BuildSystemdResolvedDropIn(const std::vector<std::string>& domains,
                                                     std::string_view dnsIp = "100.100.100.100");

// Manages split-DNS integration for dnsmasq or systemd-resolved, falling back to /etc/resolv.conf.
class SystemDnsBridge final
{
public:
    struct Paths
    {
        std::string DnsmasqDir = "/etc/dnsmasq.d";
        std::string SystemdResolvedDir = "/run/systemd/resolved.conf.d";
        std::string SystemdResolvedDetectDir = "/run/systemd/resolve";
        std::string DropInFileName = "99-tailgate.conf";
    };

    SystemDnsBridge() = default;
    explicit SystemDnsBridge(Paths paths) : m_paths(std::move(paths))
    {
    }
    ~SystemDnsBridge();

    SystemDnsBridge(const SystemDnsBridge&) = delete;
    SystemDnsBridge& operator=(const SystemDnsBridge&) = delete;

    // Returns true if a native bridge handled configuration; false if caller should fall back to /etc/resolv.conf.
    [[nodiscard]] bool Apply(const std::vector<std::string>& domains,
                             std::string_view dnsIp = "100.100.100.100");
    void Cleanup() noexcept;

private:
    Paths m_paths;
    std::string m_activePath;
};

} // namespace tailgate::linux_frontend
