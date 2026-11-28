#include "GatewayForwarding.h"

#include <cerrno>
#include <cstring>
#include <format>
#include <fstream>
#include <string>
#include <vector>

#include <sys/wait.h>
#include <unistd.h>

#include <tailgate/base/Logger.h>

namespace tailgate::linux_frontend
{
namespace
{

bool RunProcess(const std::vector<std::string>& argv, std::string_view stdinPayload = {}) noexcept
{
    if (argv.empty())
    {
        return false;
    }
    int pipeFds[2]{-1, -1};
    if (!stdinPayload.empty() && pipe(pipeFds) != 0)
    {
        return false;
    }
    const pid_t pid = fork();
    if (pid < 0)
    {
        if (pipeFds[0] >= 0)
        {
            close(pipeFds[0]);
            close(pipeFds[1]);
        }
        return false;
    }
    if (pid == 0)
    {
        if (pipeFds[0] >= 0)
        {
            (void)dup2(pipeFds[0], STDIN_FILENO);
            close(pipeFds[0]);
            close(pipeFds[1]);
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
    if (pipeFds[0] >= 0)
    {
        close(pipeFds[0]);
        std::size_t offset = 0;
        while (offset < stdinPayload.size())
        {
            const ssize_t written =
                write(pipeFds[1], stdinPayload.data() + offset, stdinPayload.size() - offset);
            if (written < 0)
            {
                if (errno == EINTR)
                {
                    continue;
                }
                break;
            }
            offset += static_cast<std::size_t>(written);
        }
        close(pipeFds[1]);
    }
    int status = 0;
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR)
    {
    }
    return WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

void TryEnableIpForwarding() noexcept
{
    for (const char* path : {"/proc/sys/net/ipv4/ip_forward",
                             "/proc/sys/net/ipv6/conf/all/forwarding"})
    {
        std::ofstream stream(path, std::ios::binary | std::ios::trunc);
        if (stream)
        {
            stream << "1\n";
        }
    }
}

bool IsNonDefaultSubnet(std::string_view subnet) noexcept
{
    return !subnet.empty() && subnet != "0.0.0.0/0" && subnet != "::/0";
}

} // namespace

std::string BuildNftablesSnatScript(std::string_view tunInterface,
                                    bool snatSubnetRoutes,
                                    bool advertiseExitNode,
                                    std::span<const std::string> advertisedSubnets)
{
    std::string script;
    script += "add table inet tailgate\n";
    script += "flush table inet tailgate\n";
    if (!snatSubnetRoutes && !advertiseExitNode)
    {
        script += "delete table inet tailgate\n";
        return script;
    }
    script += "add chain inet tailgate forward { type filter hook forward priority filter; "
              "policy accept; }\n";
    script += "add chain inet tailgate postrouting { type nat hook postrouting priority srcnat; "
              "policy accept; }\n";
    if (!tunInterface.empty())
    {
        script += std::format("add rule inet tailgate forward iifname \"{}\" accept\n",
                              tunInterface);
        script += std::format(
            "add rule inet tailgate forward oifname \"{}\" ct state related,established accept\n",
            tunInterface);
        if (snatSubnetRoutes || advertiseExitNode)
        {
            if (!snatSubnetRoutes && advertiseExitNode)
            {
                // Preserve client source IPs on explicitly advertised subnets while still
                // masquerading outbound exit-node internet traffic.
                for (const std::string& subnet : advertisedSubnets)
                {
                    if (!IsNonDefaultSubnet(subnet))
                    {
                        continue;
                    }
                    const char* familyMatch =
                        subnet.find(':') != std::string::npos ? "ip6 daddr" : "ip daddr";
                    script += std::format(
                        "add rule inet tailgate postrouting iifname \"{}\" {} {} return\n",
                        tunInterface,
                        familyMatch,
                        subnet);
                }
            }
            // Subnet routes and exit traffic can egress any interface (LAN, WAN), so masquerade
            // everything leaving the tunnel instead of only the default-route underlay.
            script += std::format(
                "add rule inet tailgate postrouting iifname \"{}\" oifname != \"{}\" masquerade\n",
                tunInterface,
                tunInterface);
        }
    }
    return script;
}

std::vector<std::vector<std::string>>
BuildIptablesSnatCommands(std::string_view tunInterface,
                          bool snatSubnetRoutes,
                          bool advertiseExitNode,
                          std::span<const std::string> advertisedSubnets)
{
    std::vector<std::vector<std::string>> commands;
    if ((!snatSubnetRoutes && !advertiseExitNode) || tunInterface.empty())
    {
        return commands;
    }
    commands.push_back(
        {"iptables", "-C", "FORWARD", "-i", std::string(tunInterface), "-j", "ACCEPT"});
    commands.push_back(
        {"iptables", "-A", "FORWARD", "-i", std::string(tunInterface), "-j", "ACCEPT"});
    if (snatSubnetRoutes || advertiseExitNode)
    {
        if (!snatSubnetRoutes && advertiseExitNode)
        {
            for (const std::string& subnet : advertisedSubnets)
            {
                if (!IsNonDefaultSubnet(subnet))
                {
                    continue;
                }
                const char* tool =
                    subnet.find(':') != std::string::npos ? "ip6tables" : "iptables";
                commands.push_back({tool,
                                    "-t",
                                    "nat",
                                    "-C",
                                    "POSTROUTING",
                                    "-i",
                                    std::string(tunInterface),
                                    "-d",
                                    subnet,
                                    "-j",
                                    "RETURN"});
                commands.push_back({tool,
                                    "-t",
                                    "nat",
                                    "-A",
                                    "POSTROUTING",
                                    "-i",
                                    std::string(tunInterface),
                                    "-d",
                                    subnet,
                                    "-j",
                                    "RETURN"});
            }
        }
        for (const char* tool : {"iptables", "ip6tables"})
        {
            commands.push_back({tool,
                                "-t",
                                "nat",
                                "-C",
                                "POSTROUTING",
                                "-i",
                                std::string(tunInterface),
                                "!",
                                "-o",
                                std::string(tunInterface),
                                "-j",
                                "MASQUERADE"});
            commands.push_back({tool,
                                "-t",
                                "nat",
                                "-A",
                                "POSTROUTING",
                                "-i",
                                std::string(tunInterface),
                                "!",
                                "-o",
                                std::string(tunInterface),
                                "-j",
                                "MASQUERADE"});
        }
    }
    return commands;
}

std::vector<std::string> ExtractAdvertisedSubnets(std::span<const std::string> routableIps)
{
    std::vector<std::string> subnets;
    for (const std::string& ip : routableIps)
    {
        if (IsNonDefaultSubnet(ip))
        {
            subnets.push_back(ip);
        }
    }
    return subnets;
}

GatewayForwarding::~GatewayForwarding()
{
    Cleanup();
}

void GatewayForwarding::Apply(const std::string& tunInterface,
                              bool advertiseRoutes,
                              bool advertiseExitNode,
                              bool snatSubnetRoutes,
                              std::span<const std::string> advertisedSubnets)
{
    Cleanup();
    if (!advertiseRoutes && !advertiseExitNode)
    {
        return;
    }
    TryEnableIpForwarding();
    m_tunInterface = tunInterface;
    m_snatSubnetRoutes = snatSubnetRoutes;
    m_advertiseExitNode = advertiseExitNode;
    m_advertisedSubnets.assign(advertisedSubnets.begin(), advertisedSubnets.end());

    const std::string nftScript = BuildNftablesSnatScript(
        tunInterface, snatSubnetRoutes, advertiseExitNode, m_advertisedSubnets);
    if (RunProcess({"nft", "-f", "-"}, nftScript))
    {
        m_active = true;
        m_usedNft = true;
        return;
    }

    const auto commands = BuildIptablesSnatCommands(
        tunInterface, snatSubnetRoutes, advertiseExitNode, m_advertisedSubnets);
    for (std::size_t index = 0; index + 1 < commands.size(); index += 2)
    {
        if (!RunProcess(commands[index]))
        {
            (void)RunProcess(commands[index + 1]);
        }
    }
    m_active = !commands.empty();
    m_usedNft = false;
    if (m_active)
    {
        base::Logger("router").LogInfo("configured iptables gateway SNAT rules");
    }
}

void GatewayForwarding::Cleanup() noexcept
{
    if (!m_active)
    {
        return;
    }
    if (m_usedNft)
    {
        (void)RunProcess({"nft", "delete", "table", "inet", "tailgate"});
    }
    else if (!m_tunInterface.empty())
    {
        (void)RunProcess({"iptables", "-D", "FORWARD", "-i", m_tunInterface, "-j", "ACCEPT"});
        if (!m_snatSubnetRoutes && m_advertiseExitNode)
        {
            for (const std::string& subnet : m_advertisedSubnets)
            {
                if (!IsNonDefaultSubnet(subnet))
                {
                    continue;
                }
                const char* tool =
                    subnet.find(':') != std::string::npos ? "ip6tables" : "iptables";
                (void)RunProcess({tool,
                                  "-t",
                                  "nat",
                                  "-D",
                                  "POSTROUTING",
                                  "-i",
                                  m_tunInterface,
                                  "-d",
                                  subnet,
                                  "-j",
                                  "RETURN"});
            }
        }
        for (const char* tool : {"iptables", "ip6tables"})
        {
            (void)RunProcess({tool,
                              "-t",
                              "nat",
                              "-D",
                              "POSTROUTING",
                              "-i",
                              m_tunInterface,
                              "!",
                              "-o",
                              m_tunInterface,
                              "-j",
                              "MASQUERADE"});
        }
    }
    m_active = false;
    m_usedNft = false;
    m_snatSubnetRoutes = false;
    m_advertiseExitNode = false;
    m_advertisedSubnets.clear();
}

} // namespace tailgate::linux_frontend
