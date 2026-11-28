#include "SystemDnsBridge.h"

#include <algorithm>
#include <cerrno>
#include <filesystem>
#include <format>
#include <fstream>
#include <iterator>
#include <system_error>

#include <fcntl.h>
#include <sys/wait.h>
#include <unistd.h>

#include <tailgate/base/Strings.h>

namespace tailgate::linux_frontend
{
namespace
{

enum class WriteOutcome
{
    Failed,
    Unchanged,
    Changed,
};

WriteOutcome WriteIfChanged(const std::filesystem::path& target, const std::string& content) noexcept
{
    std::error_code ec;
    if (std::filesystem::exists(target, ec))
    {
        std::ifstream existing(target, std::ios::binary);
        if (existing)
        {
            const std::string current{std::istreambuf_iterator<char>(existing),
                                      std::istreambuf_iterator<char>()};
            if (current == content)
            {
                return WriteOutcome::Unchanged;
            }
        }
    }
    std::ofstream out(target, std::ios::binary | std::ios::trunc);
    if (!out)
    {
        return WriteOutcome::Failed;
    }
    out.write(content.data(), static_cast<std::streamsize>(content.size()));
    return out ? WriteOutcome::Changed : WriteOutcome::Failed;
}

bool RunQuietCommand(const std::vector<std::string>& argv) noexcept
{
    if (argv.empty())
    {
        return false;
    }
    const pid_t pid = fork();
    if (pid < 0)
    {
        return false;
    }
    if (pid == 0)
    {
        const int devNull = open("/dev/null", O_RDWR);
        if (devNull >= 0)
        {
            (void)dup2(devNull, STDIN_FILENO);
            (void)dup2(devNull, STDOUT_FILENO);
            (void)dup2(devNull, STDERR_FILENO);
            close(devNull);
        }
        std::vector<char*> cArgs;
        cArgs.reserve(argv.size() + 1);
        for (const std::string& arg : argv)
        {
            cArgs.push_back(const_cast<char*>(arg.c_str()));
        }
        cArgs.push_back(nullptr);
        execvp(cArgs[0], cArgs.data());
        _exit(127);
    }
    int status = 0;
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR)
    {
    }
    return WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

void DefaultReloadBridge(DnsBridgeKind kind) noexcept
{
    if (kind == DnsBridgeKind::Dnsmasq)
    {
        // dnsmasq only scans /etc/dnsmasq.d at startup, not on SIGHUP.
        if (RunQuietCommand({"systemctl", "is-active", "--quiet", "dnsmasq"}))
        {
            (void)RunQuietCommand({"systemctl", "try-restart", "dnsmasq"});
            return;
        }
        if (access("/etc/init.d/dnsmasq", X_OK) == 0)
        {
            (void)RunQuietCommand({"/etc/init.d/dnsmasq", "restart"});
            return;
        }
        (void)RunQuietCommand({"service", "dnsmasq", "restart"});
    }
    else if (kind == DnsBridgeKind::SystemdResolved)
    {
        (void)RunQuietCommand({"systemctl", "try-reload-or-restart", "systemd-resolved"});
    }
}

std::string NormalizeDomain(std::string_view rawDomain)
{
    std::string domain = tailgate::base::ToLower(tailgate::base::Trim(rawDomain));
    while (!domain.empty() && (domain.front() == '.' || domain.back() == '.'))
    {
        if (domain.front() == '.')
        {
            domain.erase(domain.begin());
        }
        if (!domain.empty() && domain.back() == '.')
        {
            domain.pop_back();
        }
    }
    return domain;
}

} // namespace

std::vector<std::string>
BuildEffectiveSplitDnsDomains(const types::netmap::NetworkConfig& network)
{
    std::vector<std::string> result;
    const auto appendDomain = [&](std::string_view raw)
    {
        std::string normalized = NormalizeDomain(raw);
        if (!normalized.empty() &&
            std::find(result.begin(), result.end(), normalized) == result.end())
        {
            result.push_back(std::move(normalized));
        }
    };
    for (const std::string& domain : network.DnsDomains())
    {
        appendDomain(domain);
    }
    appendDomain(network.MagicDnsDomain());
    for (const auto& route : network.DnsRoutes())
    {
        appendDomain(route.Suffix);
    }
    return result;
}

std::string BuildDnsmasqSplitDnsConfig(const std::vector<std::string>& domains,
                                       std::string_view dnsIp)
{
    std::string config = "# Managed by tailgate; do not edit\n";
    for (const std::string& rawDomain : domains)
    {
        const std::string domain = NormalizeDomain(rawDomain);
        if (!domain.empty())
        {
            config += std::format("server=/{}/{}\n", domain, dnsIp);
        }
    }
    return config;
}

std::string BuildSystemdResolvedDropIn(const std::vector<std::string>& domains,
                                       std::string_view dnsIp)
{
    std::string domainList;
    for (const std::string& rawDomain : domains)
    {
        const std::string domain = NormalizeDomain(rawDomain);
        if (!domain.empty())
        {
            if (!domainList.empty())
            {
                domainList.push_back(' ');
            }
            domainList += "~" + domain;
        }
    }
    std::string config = "[Resolve]\n";
    config += std::format("DNS={}\n", dnsIp);
    if (!domainList.empty())
    {
        config += std::format("Domains={}\n", domainList);
    }
    return config;
}

SystemDnsBridge::SystemDnsBridge() : m_reload(DefaultReloadBridge)
{
}

SystemDnsBridge::SystemDnsBridge(Paths paths, ReloadCallback reload)
    : m_paths(std::move(paths)), m_reload(reload ? std::move(reload) : ReloadCallback(DefaultReloadBridge))
{
}

SystemDnsBridge::~SystemDnsBridge()
{
    Cleanup();
}

void SystemDnsBridge::NotifyReload(DnsBridgeKind kind) noexcept
{
    if (!m_reload || kind == DnsBridgeKind::None)
    {
        return;
    }
    try
    {
        m_reload(kind);
    }
    catch (...)
    {
    }
}

bool SystemDnsBridge::Apply(const std::vector<std::string>& domains, std::string_view dnsIp)
{
    std::error_code ec;
    const bool hasDnsmasq =
        !m_paths.DnsmasqDir.empty() && std::filesystem::is_directory(m_paths.DnsmasqDir, ec);
    const bool hasResolved = !m_paths.SystemdResolvedDir.empty() &&
                             !m_paths.SystemdResolvedDetectDir.empty() &&
                             std::filesystem::is_directory(m_paths.SystemdResolvedDetectDir, ec);

    if (domains.empty())
    {
        if (hasDnsmasq || hasResolved)
        {
            Cleanup();
            return true;
        }
        return false;
    }

    if (hasDnsmasq)
    {
        const auto target = std::filesystem::path(m_paths.DnsmasqDir) / m_paths.DropInFileName;
        const WriteOutcome outcome =
            WriteIfChanged(target, BuildDnsmasqSplitDnsConfig(domains, dnsIp));
        if (outcome != WriteOutcome::Failed)
        {
            m_activePath = target.string();
            m_activeKind = DnsBridgeKind::Dnsmasq;
            if (outcome == WriteOutcome::Changed)
            {
                NotifyReload(DnsBridgeKind::Dnsmasq);
            }
            return true;
        }
    }
    if (hasResolved)
    {
        std::filesystem::create_directories(m_paths.SystemdResolvedDir, ec);
        if (!ec)
        {
            const auto target =
                std::filesystem::path(m_paths.SystemdResolvedDir) / m_paths.DropInFileName;
            const WriteOutcome outcome =
                WriteIfChanged(target, BuildSystemdResolvedDropIn(domains, dnsIp));
            if (outcome != WriteOutcome::Failed)
            {
                m_activePath = target.string();
                m_activeKind = DnsBridgeKind::SystemdResolved;
                if (outcome == WriteOutcome::Changed)
                {
                    NotifyReload(DnsBridgeKind::SystemdResolved);
                }
                return true;
            }
        }
    }
    return false;
}

void SystemDnsBridge::Cleanup() noexcept
{
    if (!m_activePath.empty())
    {
        std::error_code ec;
        const bool removed = std::filesystem::remove(m_activePath, ec) && !ec;
        const DnsBridgeKind priorKind = m_activeKind;
        m_activePath.clear();
        m_activeKind = DnsBridgeKind::None;
        if (removed)
        {
            NotifyReload(priorKind);
        }
    }
}

} // namespace tailgate::linux_frontend
