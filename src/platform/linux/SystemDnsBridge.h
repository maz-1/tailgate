#pragma once

#include <functional>
#include <string>
#include <string_view>
#include <vector>

#include <tailgate/types/netmap/NetworkMap.h>

namespace tailgate::linux_frontend
{

enum class DnsBridgeKind
{
    None,
    Dnsmasq,
    SystemdResolved,
};

[[nodiscard]] std::vector<std::string>
BuildEffectiveSplitDnsDomains(const types::netmap::NetworkConfig& network);

[[nodiscard]] std::string BuildDnsmasqSplitDnsConfig(const std::vector<std::string>& domains,
                                                     std::string_view dnsIp = "100.100.100.100");

[[nodiscard]] std::string BuildSystemdResolvedDropIn(const std::vector<std::string>& domains,
                                                     std::string_view dnsIp = "100.100.100.100");

// Manages split-DNS integration for dnsmasq or systemd-resolved, falling back to /etc/resolv.conf.
class SystemDnsBridge final
{
public:
    using ReloadCallback = std::function<void(DnsBridgeKind)>;

    struct Paths
    {
        std::string DnsmasqDir = "/etc/dnsmasq.d";
        std::string SystemdResolvedDir = "/run/systemd/resolved.conf.d";
        std::string SystemdResolvedDetectDir = "/run/systemd/resolve";
        std::string DropInFileName = "99-tailgate.conf";
    };

    SystemDnsBridge();
    explicit SystemDnsBridge(Paths paths, ReloadCallback reload = {});
    ~SystemDnsBridge();

    SystemDnsBridge(const SystemDnsBridge&) = delete;
    SystemDnsBridge& operator=(const SystemDnsBridge&) = delete;

    // Returns true if a native bridge handled configuration; false if caller should fall back to /etc/resolv.conf.
    [[nodiscard]] bool Apply(const std::vector<std::string>& domains,
                             std::string_view dnsIp = "100.100.100.100");
    void Cleanup() noexcept;

private:
    void NotifyReload(DnsBridgeKind kind) noexcept;

    Paths m_paths;
    ReloadCallback m_reload;
    std::string m_activePath;
    DnsBridgeKind m_activeKind = DnsBridgeKind::None;
};

} // namespace tailgate::linux_frontend
