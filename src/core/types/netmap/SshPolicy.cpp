#include "tailgate/types/netmap/SshPolicy.h"

#include <algorithm>
#include <optional>

#include <tailgate/net/IpAddress.h>
#include <tailgate/types/netmap/NetworkMap.h>

namespace tailgate::types::netmap
{
namespace
{

std::string OwnerLoginForPeer(const NetworkConfig& network, const PeerConfig& peer)
{
    if (peer.OwnerId() != 0)
    {
        for (const UserProfile& profile : network.UserProfiles())
        {
            if (profile.Id == peer.OwnerId() && !profile.LoginName.empty())
            {
                return profile.LoginName;
            }
        }
    }
    return peer.Owner();
}

bool PrincipalMatches(const SshPrincipal& principal,
                      const NetworkConfig& network,
                      const PeerConfig& peer)
{
    if (principal.Any)
    {
        return true;
    }
    if (!principal.PubKey.empty() && principal.PubKey == peer.Key())
    {
        return true;
    }
    if (!principal.Node.empty() && peer.MatchesTarget(principal.Node))
    {
        return true;
    }
    if (!principal.NodeIp.empty())
    {
        const std::optional<net::IpAddress> target = net::IpAddress::TryParse(principal.NodeIp);
        if (target)
        {
            if (net::IpAddress::TryParse(peer.Address()) == target)
            {
                return true;
            }
            for (const std::string& addr : peer.Addresses())
            {
                if (net::IpAddress::TryParse(addr) == target)
                {
                    return true;
                }
            }
        }
    }
    if (!principal.UserLogin.empty())
    {
        const std::string ownerLogin = OwnerLoginForPeer(network, peer);
        if (!ownerLogin.empty() && ownerLogin == principal.UserLogin)
        {
            return true;
        }
    }
    return false;
}

std::optional<std::string> ResolveLocalUser(const SshRule& rule, std::string_view requestedUser)
{
    std::optional<std::string> wildcardTarget;
    for (const SshUserMapping& entry : rule.SshUsers)
    {
        if (entry.RequestedUser == requestedUser)
        {
            return (entry.LocalUser == "=" || entry.LocalUser == "*")
                       ? std::string(requestedUser)
                       : entry.LocalUser;
        }
        if (entry.RequestedUser == "*")
        {
            wildcardTarget = (entry.LocalUser == "=" || entry.LocalUser == "*")
                                 ? std::string(requestedUser)
                                 : entry.LocalUser;
        }
    }
    return wildcardTarget;
}

} // namespace

SshPolicyDecision EvaluateSshPolicy(const SshPolicy& policy,
                                    const NetworkConfig& network,
                                    const PeerConfig& sourcePeer,
                                    std::string_view requestedUser)
{
    if (requestedUser.empty())
    {
        return {};
    }
    for (const SshRule& rule : policy.Rules)
    {
        const bool principalMatched =
            std::ranges::any_of(rule.Principals,
                                [&](const SshPrincipal& principal)
                                {
                                    return PrincipalMatches(principal, network, sourcePeer);
                                });
        if (!principalMatched)
        {
            continue;
        }
        const std::optional<std::string> localUser = ResolveLocalUser(rule, requestedUser);
        if (!localUser || localUser->empty())
        {
            continue;
        }
        if (rule.Action.Reject)
        {
            return SshPolicyDecision{
                .Allowed = false,
                .LocalUser = {},
                .Message = rule.Action.Message,
            };
        }
        if (rule.Action.Accept)
        {
            return SshPolicyDecision{
                .Allowed = true,
                .LocalUser = *localUser,
                .Message = rule.Action.Message,
            };
        }
    }
    return {};
}

} // namespace tailgate::types::netmap
