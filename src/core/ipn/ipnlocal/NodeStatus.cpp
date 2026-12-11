#include "tailgate/ipn/ipnlocal/NodeStatus.h"

#include <algorithm>
#include <chrono>
#include <format>
#include <utility>

#include <tailgate/crypto/PrefixedKey.h>

namespace tailgate::ipn::ipnlocal
{
namespace
{

[[nodiscard]] std::string FormatRfc3339(base::TimeProvider::TimePoint point)
{
    // Session timestamps use steady_clock; anchor them to wall-clock time at read time.
    const auto delta = point - base::TimeProvider::NativeClock::now();
    const auto wall = std::chrono::system_clock::now() + delta;
    return std::format("{:%Y-%m-%dT%H:%M:%SZ}",
                       std::chrono::floor<std::chrono::seconds>(wall));
}

[[nodiscard]] std::string
LookupUserOwner(const std::vector<types::netmap::UserProfile>& profiles, std::uint64_t ownerId)
{
    if (ownerId == 0)
    {
        return {};
    }
    for (const auto& profile : profiles)
    {
        if (profile.Id == ownerId)
        {
            return !profile.LoginName.empty() ? profile.LoginName : profile.DisplayName;
        }
    }
    return {};
}

} // namespace

NodeStatus::NodeStatus(Status& status) : m_status(status)
{
}

void NodeStatus::ApplyNetwork(const types::netmap::NetworkConfig& network)
{
    m_status.BackendState = "Running";
    m_status.Online = true;
    m_status.NodeId = network.SelfNodeId();
    m_status.Address = network.SelfAddress();
    m_status.Addresses = network.SelfAddresses();
    if (m_status.Addresses.empty() && !m_status.Address.empty())
    {
        m_status.Addresses.push_back(m_status.Address);
    }
    m_status.Domain =
        network.MagicDnsDomain().empty() ? network.Domain() : network.MagicDnsDomain();
    m_status.Hostname = network.DisplayName();
    m_status.DnsName = network.SelfName();
    m_status.Key = network.SelfKey();
    m_status.Owner =
        !network.AccountName().empty() ? network.AccountName() : network.AccountDisplayName();
    m_status.StunHost = network.StunHost();
    m_status.StunPort = network.StunPort();
    m_status.DerpHost = network.DerpHost();
    m_status.DerpCode = network.DerpCode();
    m_status.CertDomains = network.CertDomains();
    m_status.Error.clear();
    std::vector<PeerStatus> peers;
    for (const auto& peer : network.Peers())
    {
        if (peer.Name().empty())
        {
            continue;
        }
        const auto previous =
            std::ranges::find(m_status.Peers, peer.Address(), &PeerStatus::Address);
        // A reused Tailscale IP does not carry the previous node key's session.
        PeerStatus status = previous != m_status.Peers.end() && previous->Key == peer.Key()
                                ? *previous
                                : PeerStatus{};
        status.NodeId = peer.NodeId();
        status.Address = peer.Address();
        status.Addresses = peer.Addresses();
        if (status.Addresses.empty() && !status.Address.empty())
        {
            status.Addresses.push_back(status.Address);
        }
        status.Hostname = peer.DisplayName();
        status.DnsName = peer.Name();
        status.Key = peer.Key();
        status.Owner = !peer.Owner().empty()
                           ? peer.Owner()
                           : LookupUserOwner(network.UserProfiles(), peer.OwnerId());
        status.Capabilities = peer.Capabilities();
        status.OperatingSystem = peer.OperatingSystem();
        status.Relay =
            peer.DerpCode().empty() ? std::format("derp-{}", peer.DerpRegion()) : peer.DerpCode();
        status.Online = peer.Online();
        status.ExitNodeOption = peer.ExitNodeOption();
        if (!status.Online)
        {
            status.Active = false;
            status.Direct = false;
            status.Endpoint.clear();
            status.Protocol.clear();
            status.TxBytes = 0;
            status.RxBytes = 0;
        }
        peers.push_back(std::move(status));
    }
    m_status.Peers = std::move(peers);
}

void NodeStatus::UpdatePaths(const wgengine::SessionWaitResult& events,
                             const types::netmap::NetworkConfig& network)
{
    for (const auto& peer : network.Peers())
    {
        const auto key = crypto::PrefixedKey::TryParse(peer.Key(), "nodekey:");
        if (!key)
        {
            continue;
        }
        const auto status = std::ranges::find(m_status.Peers, peer.Address(), &PeerStatus::Address);
        if (status == m_status.Peers.end())
        {
            continue;
        }
        for (const auto& event : events.PathEvents)
        {
            if (event.Peer != *key)
            {
                continue;
            }
            status->Direct = event.DirectEndpoint.has_value();
            status->Endpoint =
                event.DirectEndpoint ? event.DirectEndpoint->ToString() : std::string{};
            if (event.DirectEndpoint)
            {
                status->Active = true;
                status->Online = true;
            }
        }
    }
}

void NodeStatus::UpdateStatistics(const wgengine::Session& session,
                                  const types::netmap::NetworkConfig& network)
{
    for (const auto& peer : network.Peers())
    {
        const auto key = crypto::PrefixedKey::TryParse(peer.Key(), "nodekey:");
        const auto stats = key ? session.PeerStats(*key) : std::nullopt;
        const auto status = std::ranges::find(m_status.Peers, peer.Address(), &PeerStatus::Address);
        if (status == m_status.Peers.end() || status->Key != peer.Key())
        {
            continue;
        }
        // Control's presence flag can lag direct traffic; only the keypair determines the mode.
        status->SetSessionProtocol(stats ? stats->SessionHybrid : std::nullopt);
        if (stats && peer.Online())
        {
            status->Active = stats->WireGuardSession;
            status->TxBytes = stats->TransmittedBytes;
            status->RxBytes = stats->ReceivedBytes;
            status->HandshakeAttempts = stats->HandshakeAttempts;
            status->LastHandshake =
                stats->LastHandshake ? FormatRfc3339(*stats->LastHandshake) : std::string{};
            status->Direct = stats->DirectEndpoint.has_value();
            status->Endpoint =
                stats->DirectEndpoint ? stats->DirectEndpoint->ToString() : std::string{};
        }
    }
}

} // namespace tailgate::ipn::ipnlocal
