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

} // namespace

std::string BuildNftablesSnatScript(std::string_view tunInterface,
                                    std::string_view underlayInterface,
                                    bool snatSubnetRoutes,
                                    bool advertiseExitNode)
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
        if (!underlayInterface.empty() && snatSubnetRoutes)
        {
            script += std::format(
                "add rule inet tailgate postrouting iifname \"{}\" oifname \"{}\" masquerade\n",
                tunInterface,
                underlayInterface);
        }
    }
    return script;
}

std::vector<std::vector<std::string>>
BuildIptablesSnatCommands(std::string_view tunInterface,
                          std::string_view underlayInterface,
                          bool snatSubnetRoutes,
                          bool advertiseExitNode)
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
    if (!underlayInterface.empty() && snatSubnetRoutes)
    {
        for (const char* tool : {"iptables", "ip6tables"})
        {
            commands.push_back({tool,
                                "-t",
                                "nat",
                                "-C",
                                "POSTROUTING",
                                "-i",
                                std::string(tunInterface),
                                "-o",
                                std::string(underlayInterface),
                                "-j",
                                "MASQUERADE"});
            commands.push_back({tool,
                                "-t",
                                "nat",
                                "-A",
                                "POSTROUTING",
                                "-i",
                                std::string(tunInterface),
                                "-o",
                                std::string(underlayInterface),
                                "-j",
                                "MASQUERADE"});
        }
    }
    return commands;
}

GatewayForwarding::~GatewayForwarding()
{
    Cleanup();
}

void GatewayForwarding::Apply(const std::string& tunInterface,
                              const std::string& underlayInterface,
                              bool advertiseRoutes,
                              bool advertiseExitNode,
                              bool snatSubnetRoutes)
{
    Cleanup();
    if (!advertiseRoutes && !advertiseExitNode)
    {
        return;
    }
    TryEnableIpForwarding();
    m_tunInterface = tunInterface;
    m_underlayInterface = underlayInterface;

    const std::string nftScript =
        BuildNftablesSnatScript(tunInterface, underlayInterface, snatSubnetRoutes, advertiseExitNode);
    if (RunProcess({"nft", "-f", "-"}, nftScript))
    {
        m_active = true;
        m_usedNft = true;
        return;
    }

    const auto commands = BuildIptablesSnatCommands(
        tunInterface, underlayInterface, snatSubnetRoutes, advertiseExitNode);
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
        if (!m_underlayInterface.empty())
        {
            for (const char* tool : {"iptables", "ip6tables"})
            {
                (void)RunProcess({tool,
                                  "-t",
                                  "nat",
                                  "-D",
                                  "POSTROUTING",
                                  "-i",
                                  m_tunInterface,
                                  "-o",
                                  m_underlayInterface,
                                  "-j",
                                  "MASQUERADE"});
            }
        }
    }
    m_active = false;
    m_usedNft = false;
}

} // namespace tailgate::linux_frontend
