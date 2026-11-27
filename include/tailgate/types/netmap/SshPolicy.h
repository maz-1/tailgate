#pragma once

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace tailgate::types::netmap
{

class NetworkConfig;
class PeerConfig;

struct SshPrincipal
{
    std::string Node;
    std::string NodeIp;
    std::string UserLogin;
    std::string PubKey;
    bool Any = false;
};

struct SshAction
{
    bool Accept = false;
    bool Reject = false;
    std::string Message;
    std::int64_t SessionDurationSeconds = 0;
};

struct SshUserMapping
{
    std::string RequestedUser;
    std::string LocalUser;
};

struct SshRule
{
    std::vector<SshPrincipal> Principals;
    std::vector<SshUserMapping> SshUsers;
    SshAction Action;
};

struct SshPolicy
{
    std::vector<SshRule> Rules;

    [[nodiscard]] bool Empty() const noexcept
    {
        return Rules.empty();
    }
};

struct SshPolicyDecision
{
    bool Allowed = false;
    std::string LocalUser;
    std::string Message;
};

[[nodiscard]] SshPolicyDecision EvaluateSshPolicy(const SshPolicy& policy,
                                                  const NetworkConfig& network,
                                                  const PeerConfig& sourcePeer,
                                                  std::string_view requestedUser);

} // namespace tailgate::types::netmap
