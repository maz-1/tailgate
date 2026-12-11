#include "tailgate/wgengine/wireguard/Router.h"

#include <algorithm>
#include <deque>
#include <format>
#include <limits>
#include <set>
#include <span>
#include <stdexcept>
#include <string_view>
#include <utility>

#include <tailgate/base/Logging.h>
#include <tailgate/base/TaskPool.h>
#include <tailgate/net/Ipv4Address.h>
#include <tailgate/net/packet/Ip.h>
#include <tailgate/net/packet/Ipv4.h>
#include <tailgate/wgengine/wireguard/Tunnel.h>

namespace tailgate::wgengine::wireguard
{

using tailgate::base::Log;
using tailgate::base::LogLevel;
using tailgate::crypto::Bytes32;
using tailgate::crypto::HexToBytes;

namespace
{

constexpr std::string_view RejectionName(WireGuardTunnel::PacketRejection rejection) noexcept
{
    switch (rejection)
    {
    case WireGuardTunnel::PacketRejection::MissingKey:
        return "missing-key";
    case WireGuardTunnel::PacketRejection::Authentication:
        return "authentication";
    case WireGuardTunnel::PacketRejection::Replay:
        return "replay";
    case WireGuardTunnel::PacketRejection::InvalidPayload:
        return "invalid-payload";
    case WireGuardTunnel::PacketRejection::Other:
        return "invalid-frame";
    }
    return "unknown";
}

constexpr std::size_t MaximumPendingPacketsPerPeer = 1024;
constexpr std::size_t MaximumPendingBytesPerPeer = TAILGATE_MAX_PENDING_PEER_BYTES;

Bytes32 ParseNodeKey(const std::string& text)
{
    constexpr std::string_view Prefix = "nodekey:";
    if (text.rfind(Prefix, 0) != 0)
    {
        throw std::invalid_argument("Invalid node key prefix.");
    }
    const std::vector<std::uint8_t> bytes = HexToBytes(text.substr(Prefix.size()));
    if (bytes.size() != Bytes32{}.size())
    {
        throw std::invalid_argument("Invalid node key length.");
    }
    Bytes32 result{};
    std::copy(bytes.begin(), bytes.end(), result.begin());
    return result;
}

} // namespace

class WireGuardRouter::Impl
{
public:
    struct Peer
    {
        tailgate::types::netmap::PeerConfig Config;
        Bytes32 PublicKey{};
        WireGuardTunnel::PeerId TunnelPeer = 0;
        bool Active = true;
        std::deque<tailgate::types::nettype::PacketBuffer> Pending;
        std::size_t PendingBytes = 0;
    };

    Impl(const Bytes32& privateKey,
         const std::vector<tailgate::types::netmap::PeerConfig>& peers,
         std::string exitNode,
         std::size_t datapathWorkers)
        : Tunnel(privateKey),
          Workers(datapathWorkers),
          ExitNode(std::move(exitNode))
    {
        UpdatePeers(peers, ExitNode);
    }

    void UpdatePeers(const std::vector<tailgate::types::netmap::PeerConfig>& configs,
                     std::string exitNode)
    {
        ExitNode = std::move(exitNode);
        for (Peer& peer : Peers)
        {
            peer.Active = false;
        }
        Routes.clear();
        for (const tailgate::types::netmap::PeerConfig& config : configs)
        {
            Bytes32 publicKey{};
            try
            {
                publicKey = ParseNodeKey(config.Key());
            }
            catch (const std::exception&)
            {
                Log(LogLevel::Warning, "wireguard", "ignoring peer with invalid node key");
                continue;
            }
            auto found = std::find_if(Peers.begin(),
                                      Peers.end(),
                                      [&](const Peer& peer)
                                      {
                                          return peer.PublicKey == publicKey;
                                      });
            if (found == Peers.end())
            {
                Peer peer;
                peer.Config = config;
                peer.PublicKey = publicKey;
                peer.TunnelPeer = Tunnel.AddPeer(publicKey);
                Peers.push_back(std::move(peer));
                found = std::prev(Peers.end());
            }
            else
            {
                found->Config = config;
                found->Active = true;
            }
            // Configure both new and retained peers. This selects the next handshake;
            // existing traffic continues with the keys from the last completed handshake.
            Tunnel.SetPeerAllowed(found->TunnelPeer, true);
            Tunnel.SetHybridHandshake(found->TunnelPeer, config.UsesHybridHandshake());
            Routes.push_back(&*found);
        }
        for (Peer& peer : Peers)
        {
            if (!peer.Active)
            {
                // A removed slot is retained for stable handles but no longer owns secrets,
                // queued traffic, or permission to participate in an inbound handshake.
                Tunnel.SetPeerAllowed(peer.TunnelPeer, false);
                peer.Pending.clear();
                peer.PendingBytes = 0;
            }
        }
#if TAILGATE_EMBEDDED_FASTPATH
        RebuildRouteCache();
#endif
    }

#if TAILGATE_EMBEDDED_FASTPATH
    // The routing view only changes with the peer set, so rebuild it once per netmap update
    // instead of once per packet.
    void RebuildRouteCache()
    {
        std::vector<tailgate::types::netmap::PeerConfig> configs;
        configs.reserve(Routes.size());
        for (const Peer* peer : Routes)
        {
            configs.push_back(peer->Config);
        }
        CachedNetwork.Peers(std::move(configs));
        CachedExitRoute =
            ExitNode.empty() ? std::nullopt : CachedNetwork.FindExitNode(ExitNode, true);
    }
#endif

    Peer* FindRoute(std::span<const std::uint8_t> packet)
    {
        const std::optional<std::uint32_t> destination =
            tailgate::net::packet::Ipv4Packet::Destination(packet);
#if TAILGATE_EMBEDDED_FASTPATH
        // Rebuilding the routing view per packet copies every peer configuration, including its
        // strings; keep it in sync with the netmap instead.
        const tailgate::types::netmap::NetworkConfig& network = CachedNetwork;
        const std::optional<std::size_t> exit = CachedExitRoute;
#else
        std::vector<tailgate::types::netmap::PeerConfig> configs;
        configs.reserve(Routes.size());
        for (const Peer* peer : Routes)
        {
            configs.push_back(peer->Config);
        }
        tailgate::types::netmap::NetworkConfig network;
        network.Peers(std::move(configs));
        const std::optional<std::size_t> exit =
            ExitNode.empty() ? std::nullopt : network.FindExitNode(ExitNode, true);
#endif
        if (!destination)
        {
            const auto envelope = tailgate::net::packet::ParseIpEnvelope(packet);
            if (!envelope || envelope->Destination.Family() != tailgate::net::AddressFamily::Ipv6)
            {
                return nullptr;
            }
            const auto route = network.FindRoute(envelope->Destination, exit);
            return route ? Routes[*route] : nullptr;
        }
        const std::optional<std::size_t> route = network.FindRoute(*destination, exit);
        return route ? Routes[*route] : nullptr;
    }

    Peer* FindPeer(const Bytes32& key)
    {
        const auto found = std::find_if(Peers.begin(),
                                        Peers.end(),
                                        [&](const Peer& peer)
                                        {
                                            return peer.Active && peer.PublicKey == key;
                                        });
        return found == Peers.end() ? nullptr : &*found;
    }

    Peer* FindPeer(WireGuardTunnel::PeerId tunnelPeer)
    {
        const auto found = std::find_if(Peers.begin(),
                                        Peers.end(),
                                        [&](const Peer& peer)
                                        {
                                            return peer.Active && peer.TunnelPeer == tunnelPeer;
                                        });
        return found == Peers.end() ? nullptr : &*found;
    }

    void Queue(Peer& peer, std::span<const std::uint8_t> plaintext)
    {
        while (!peer.Pending.empty() &&
               (peer.Pending.size() >= MaximumPendingPacketsPerPeer ||
                peer.PendingBytes + plaintext.size() > MaximumPendingBytesPerPeer))
        {
            peer.PendingBytes -= peer.Pending.front().Size();
            peer.Pending.pop_front();
            Log(LogLevel::Warning,
                "wireguard",
                "pending plaintext queue limit reached peer=" + peer.Config.Name());
        }
        if (plaintext.size() <= MaximumPendingBytesPerPeer)
        {
            peer.PendingBytes += plaintext.size();
            peer.Pending.push_back(tailgate::types::nettype::PacketBuffer::CopyFrom(plaintext));
        }
    }

    TransportPacket Wrap(const Peer& peer,
                         tailgate::types::nettype::PacketBuffer payload,
                         bool control,
                         bool expectResponse = true,
                         bool handshake = false) const
    {
        return TransportPacket{
            .Peer = peer.PublicKey,
            .Payload = std::move(payload),
            .Control = control,
            .ExpectResponse = expectResponse,
            .Handshake = handshake,
        };
    }

    TransportPacket WrapFrame(const Peer& peer,
                              std::vector<std::uint8_t> payload,
                              bool control,
                              bool expectResponse = true,
                              bool handshake = false) const
    {
        return Wrap(peer,
                    tailgate::types::nettype::PacketBuffer::CopyFrom(payload),
                    control,
                    expectResponse,
                    handshake);
    }

    std::vector<TransportPacket> Flush(Peer& peer)
    {
        // Drain the queue first so a session-establishment burst is encrypted as one batch: the
        // counters are reserved up front, so worker threads cannot reorder the frames.
        std::vector<tailgate::types::nettype::PacketBuffer> plaintexts;
        plaintexts.reserve(peer.Pending.size());
        while (Tunnel.HasSession(peer.TunnelPeer) && !peer.Pending.empty())
        {
            tailgate::types::nettype::PacketBuffer plaintext = std::move(peer.Pending.front());
            peer.Pending.pop_front();
            peer.PendingBytes -= plaintext.Size();
            plaintexts.push_back(std::move(plaintext));
        }
        if (plaintexts.empty() || !Tunnel.HasSession(peer.TunnelPeer))
        {
            return {};
        }
        std::vector<tailgate::types::nettype::PacketBuffer> frames;
        Tunnel.EncryptBatch(peer.TunnelPeer, plaintexts, frames, &Workers);
        std::vector<TransportPacket> result;
        result.reserve(frames.size());
        for (tailgate::types::nettype::PacketBuffer& frame : frames)
        {
            result.push_back(Wrap(peer, std::move(frame), false));
        }
        return result;
    }

    void Send(Peer& peer, std::span<const std::uint8_t> plaintext, std::vector<TransportPacket>& out)
    {
        if (Tunnel.HasSession(peer.TunnelPeer))
        {
            tailgate::types::nettype::PacketBuffer frame;
            Tunnel.Encrypt(peer.TunnelPeer, plaintext, frame);
            out.push_back(Wrap(peer, std::move(frame), false));
            return;
        }
        Queue(peer, plaintext);
        std::vector<TransportPacket> started = Start(peer);
        out.insert(out.end(),
                   std::make_move_iterator(started.begin()),
                   std::make_move_iterator(started.end()));
    }

    std::vector<TransportPacket> Start(Peer& peer, bool forceInitiation = false)
    {
        // Netmap membership is not traffic demand. Enable retries only once this peer is
        // explicitly started or has queued traffic, without resetting the retry deadline.
        Tunnel.ActivatePeer(peer.TunnelPeer);
        if (forceInitiation)
        {
            Tunnel.RequestHandshake(peer.TunnelPeer);
        }
        if ((!forceInitiation && Tunnel.HasSession(peer.TunnelPeer)) ||
            Tunnel.UpdateTimers(peer.TunnelPeer) != WireGuardTunnel::TimerAction::SendHandshake)
        {
            return {};
        }
        return {WrapFrame(peer, Tunnel.CreateHandshake(peer.TunnelPeer), true, true, true)};
    }

    WireGuardRouter::ReceiveResult Receive(Peer& peer, WireGuardTunnel::ReceivedPacket received)
    {
        WireGuardRouter::ReceiveResult result{
            .Source = peer.PublicKey,
            .Outbound = {},
            .Plaintext = {},
            .SessionEstablished = received.SessionEstablished,
            .Accepted = received.Authenticated,
        };
        if (!received.Authenticated)
        {
            // A cookie (if any) must go back on this ingress, unlike a recovery handshake.
            result.StatelessReply = std::move(received.Reply);
            return result;
        }
        if (!received.Reply.empty())
        {
            result.Outbound.push_back(WrapFrame(peer, std::move(received.Reply), true, false));
        }
        if (received.SessionEstablished)
        {
            Log(LogLevel::Debug, "wireguard", "session established peer=" + peer.Config.Name());
        }
        // On a responder, sending the handshake response alone does not promote the new
        // keypair. The first authenticated transport (often an empty keepalive) does.
        if (!peer.Pending.empty() && Tunnel.HasSession(peer.TunnelPeer))
        {
            std::vector<TransportPacket> pending = Flush(peer);
            result.Outbound.insert(result.Outbound.end(),
                                   std::make_move_iterator(pending.begin()),
                                   std::make_move_iterator(pending.end()));
        }
        if (received.Plaintext.Valid())
        {
            result.Plaintext = std::move(received.Plaintext);
        }
        return result;
    }

    WireGuardTunnel Tunnel;
    tailgate::base::TaskPool Workers;
    std::deque<Peer> Peers;
    std::vector<Peer*> Routes;
#if TAILGATE_EMBEDDED_FASTPATH
    tailgate::types::netmap::NetworkConfig CachedNetwork;
    std::optional<std::size_t> CachedExitRoute;
#endif
    std::set<std::pair<unsigned, std::uint32_t>> ReportedUnroutableDestinations;
    std::string ExitNode;
};

WireGuardRouter::WireGuardRouter(const Bytes32& nodePrivateKey,
                                 const std::vector<tailgate::types::netmap::PeerConfig>& peers,
                                 std::string exitNode,
                                 std::size_t datapathWorkers)
    : m_impl(std::make_unique<Impl>(
          nodePrivateKey, peers, std::move(exitNode), datapathWorkers))
{
}

WireGuardRouter::~WireGuardRouter() = default;
WireGuardRouter::WireGuardRouter(WireGuardRouter&&) noexcept = default;
WireGuardRouter& WireGuardRouter::operator=(WireGuardRouter&&) noexcept = default;

void WireGuardRouter::UpdatePeers(const std::vector<tailgate::types::netmap::PeerConfig>& peers,
                                  std::string exitNode)
{
    m_impl->UpdatePeers(peers, std::move(exitNode));
}

void WireGuardRouter::SetUnderLoad(bool underLoad) noexcept
{
    m_impl->Tunnel.SetUnderLoad(underLoad);
}

std::vector<WireGuardRouter::TransportPacket>
WireGuardRouter::Send(std::span<const std::uint8_t> plaintext)
{
    std::vector<TransportPacket> outbound;
    Send(plaintext, outbound);
    return outbound;
}

void WireGuardRouter::Send(std::span<const std::uint8_t> plaintext,
                           std::vector<TransportPacket>& outbound)
{
    Impl::Peer* peer = m_impl->FindRoute(plaintext);
    if (peer == nullptr)
    {
        const std::optional<std::uint32_t> destination =
            tailgate::net::packet::Ipv4Packet::Destination(plaintext);
        const unsigned version = plaintext.empty() ? 0U : plaintext.front() >> 4U;
        if (m_impl->ReportedUnroutableDestinations.emplace(version, destination.value_or(0)).second)
        {
            Log(LogLevel::Warning,
                "wireguard",
                std::format("dropping plaintext packet without a peer route destination={} "
                            "version={} bytes={}",
                            destination
                                ? tailgate::net::Ipv4Address::FromHostOrder(*destination).ToString()
                                : "non-ipv4",
                            version,
                            plaintext.size()));
        }
        return;
    }
    m_impl->Send(*peer, plaintext, outbound);
}

std::vector<WireGuardRouter::TransportPacket>
WireGuardRouter::SendTo(const Bytes32& peer, std::span<const std::uint8_t> plaintext)
{
    std::vector<TransportPacket> outbound;
    Impl::Peer* found = m_impl->FindPeer(peer);
    if (found != nullptr)
    {
        m_impl->Send(*found, plaintext, outbound);
    }
    return outbound;
}

std::vector<WireGuardRouter::TransportPacket> WireGuardRouter::Start(const Bytes32& peer)
{
    Impl::Peer* found = m_impl->FindPeer(peer);
    return found == nullptr ? std::vector<TransportPacket>{} : m_impl->Start(*found);
}

std::vector<WireGuardRouter::TransportPacket> WireGuardRouter::StartHandshake(const Bytes32& peer)
{
    Impl::Peer* found = m_impl->FindPeer(peer);
    return found == nullptr ? std::vector<TransportPacket>{} : m_impl->Start(*found, true);
}

WireGuardRouter::ReceiveResult WireGuardRouter::Receive(const Bytes32& source,
                                                        std::span<const std::uint8_t> packet)
{
    return Receive(source, packet, {});
}

WireGuardRouter::ReceiveResult
WireGuardRouter::Receive(const Bytes32& source,
                         std::span<const std::uint8_t> packet,
                         std::span<const std::uint8_t> sourceEndpoint)
{
    Impl::Peer* peer = m_impl->FindPeer(source);
    if (peer == nullptr)
    {
        Log(LogLevel::Warning, "wireguard", "dropping transport packet from unknown peer");
        return {};
    }
    WireGuardTunnel::PacketRejection rejection = WireGuardTunnel::PacketRejection::Other;
    std::optional<WireGuardTunnel::ReceivedPacket> received =
        m_impl->Tunnel.ProcessPacket(peer->TunnelPeer, packet, sourceEndpoint, &rejection);
    if (!received)
    {
        if (tailgate::base::IsLogEnabled(LogLevel::Debug))
        {
            const unsigned type = packet.empty() ? 0U : packet.front();
            Log(LogLevel::Debug,
                "wireguard",
                std::format("rejected transport packet peer={} type={} bytes={} reason={}",
                            peer->Config.Name(), type, packet.size(), RejectionName(rejection)));
        }
        std::vector<TransportPacket> outbound;
        const bool isTransportData = packet.size() >= sizeof(std::uint32_t) && packet[0] == 4 &&
                                     packet[1] == 0 && packet[2] == 0 && packet[3] == 0;
        if (isTransportData &&
            (rejection == WireGuardTunnel::PacketRejection::MissingKey ||
             rejection == WireGuardTunnel::PacketRejection::Authentication))
        {
            // A session that cannot decrypt the peer's data is stale, which happens when the peer
            // restarts or rekeys without this node observing the new handshake. Ask for a fresh
            // handshake instead of blackholing that direction until the session expires; the
            // REKEY_TIMEOUT pacing in UpdateTimers keeps a flood of rejects to one handshake.
            outbound = m_impl->Start(*peer, m_impl->Tunnel.HasSession(peer->TunnelPeer));
        }
        return ReceiveResult{
            .Source = source,
            .Outbound = std::move(outbound),
            .Plaintext = {},
            .SessionEstablished = false,
            .Accepted = false,
        };
    }
    return m_impl->Receive(*peer, std::move(*received));
}

WireGuardRouter::ReceiveResult WireGuardRouter::Receive(std::span<const std::uint8_t> packet)
{
    return Receive(packet, {});
}

WireGuardRouter::ReceiveResult
WireGuardRouter::Receive(std::span<const std::uint8_t> packet,
                         std::span<const std::uint8_t> sourceEndpoint)
{
    std::optional<WireGuardTunnel::ReceivedPacket> received =
        m_impl->Tunnel.ProcessPacket(packet, sourceEndpoint);
    if (!received)
    {
        return {};
    }
    if (received->Peer == std::numeric_limits<WireGuardTunnel::PeerId>::max())
    {
        ReceiveResult result;
        if (!sourceEndpoint.empty())
        {
            result.StatelessReply = std::move(received->Reply);
        }
        return result;
    }
    Impl::Peer* peer = m_impl->FindPeer(received->Peer);
    return peer == nullptr ? ReceiveResult{} : m_impl->Receive(*peer, std::move(*received));
}

std::vector<WireGuardRouter::TransportPacket> WireGuardRouter::UpdateTimers()
{
    std::vector<TransportPacket> result;
    for (Impl::Peer* peer : m_impl->Routes)
    {
        const WireGuardTunnel::TimerAction action = m_impl->Tunnel.UpdateTimers(peer->TunnelPeer);
        if (action == WireGuardTunnel::TimerAction::SendHandshake)
        {
            result.push_back(m_impl->WrapFrame(
                *peer, m_impl->Tunnel.CreateHandshake(peer->TunnelPeer), true, true, true));
        }
        else if (action == WireGuardTunnel::TimerAction::SendKeepalive)
        {
            tailgate::types::nettype::PacketBuffer frame;
            m_impl->Tunnel.Encrypt(peer->TunnelPeer, {}, frame);
            result.push_back(m_impl->Wrap(*peer, std::move(frame), true, false));
        }
    }
    return result;
}

bool WireGuardRouter::HasSession(const Bytes32& peer) const
{
    Impl::Peer* found = m_impl->FindPeer(peer);
    return found != nullptr && m_impl->Tunnel.HasSession(found->TunnelPeer);
}

std::optional<bool> WireGuardRouter::SessionHybrid(const Bytes32& peer) const
{
    const Impl::Peer* found = m_impl->FindPeer(peer);
    return found ? m_impl->Tunnel.SessionHybrid(found->TunnelPeer) : std::nullopt;
}

} // namespace tailgate::wgengine::wireguard
