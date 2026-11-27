#include "SystemDnsBridge.h"

#include <filesystem>
#include <format>
#include <fstream>
#include <iterator>
#include <system_error>

#include <tailgate/base/Strings.h>

namespace tailgate::linux_frontend
{
namespace
{

bool WriteIfChanged(const std::filesystem::path& target, const std::string& content) noexcept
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
                return true;
            }
        }
    }
    std::ofstream out(target, std::ios::binary | std::ios::trunc);
    if (!out)
    {
        return false;
    }
    out.write(content.data(), static_cast<std::streamsize>(content.size()));
    return static_cast<bool>(out);
}

std::string TrimTrailingDotDomain(std::string_view rawDomain)
{
    std::string domain(tailgate::base::Trim(rawDomain));
    while (!domain.empty() && domain.back() == '.')
    {
        domain.pop_back();
    }
    return domain;
}

} // namespace

std::string BuildDnsmasqSplitDnsConfig(const std::vector<std::string>& domains,
                                       std::string_view dnsIp)
{
    std::string config = "# Managed by tailgate; do not edit\n";
    for (const std::string& rawDomain : domains)
    {
        const std::string domain = TrimTrailingDotDomain(rawDomain);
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
        const std::string domain = TrimTrailingDotDomain(rawDomain);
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

SystemDnsBridge::~SystemDnsBridge()
{
    Cleanup();
}

bool SystemDnsBridge::Apply(const std::vector<std::string>& domains, std::string_view dnsIp)
{
    std::error_code ec;
    if (!m_paths.DnsmasqDir.empty() && std::filesystem::is_directory(m_paths.DnsmasqDir, ec))
    {
        const auto target = std::filesystem::path(m_paths.DnsmasqDir) / m_paths.DropInFileName;
        if (WriteIfChanged(target, BuildDnsmasqSplitDnsConfig(domains, dnsIp)))
        {
            m_activePath = target.string();
            return true;
        }
    }
    if (!m_paths.SystemdResolvedDir.empty() && !m_paths.SystemdResolvedDetectDir.empty() &&
        std::filesystem::is_directory(m_paths.SystemdResolvedDetectDir, ec))
    {
        std::filesystem::create_directories(m_paths.SystemdResolvedDir, ec);
        if (!ec)
        {
            const auto target =
                std::filesystem::path(m_paths.SystemdResolvedDir) / m_paths.DropInFileName;
            if (WriteIfChanged(target, BuildSystemdResolvedDropIn(domains, dnsIp)))
            {
                m_activePath = target.string();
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
        std::filesystem::remove(m_activePath, ec);
        m_activePath.clear();
    }
}

} // namespace tailgate::linux_frontend
