#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace tailgate
{

struct PeerStatus
{
    std::string Address;
    std::string Hostname;
    std::string OperatingSystem;
    std::string Relay;
    std::string Endpoint;
    bool Online = false;
    bool Active = false;
    bool Direct = false;
    bool ExitNodeOption = false;
    std::uint64_t TxBytes = 0;
    std::uint64_t RxBytes = 0;
    std::uint32_t HandshakeAttempts = 0;
    std::string LastHandshake;
    // Empty when no authenticated keypair is available (including older status snapshots).
    std::string Protocol{};
    std::uint64_t NodeId = 0;
    std::string DnsName;
    std::string Owner;
    std::string Key;
    std::vector<std::string> Addresses;
    std::vector<std::string> Capabilities;

    static constexpr const char* HybridProtocol = "wg-v1-ts-pqh-v1";
    void SetSessionProtocol(std::optional<bool> hybrid)
    {
        if (hybrid.has_value())
        {
            Protocol = *hybrid ? HybridProtocol : "wg-v1";
        }
        else
        {
            Protocol.clear();
        }
    }

    bool operator==(const PeerStatus&) const = default;
};

struct Status
{
    std::int64_t ProcessId = 0;
    std::string BackendState = "Stopped";
    bool Online = false;
    std::string Address;
    std::string Domain;
    std::string Hostname;
    std::string OperatingSystem;
    std::string OperatingSystemVersion;
    std::string ClientVersion;
    std::string AuthorizationUrl;
    std::string Error;
    std::string DesiredMode;
    std::string EffectiveMode;
    unsigned ModeTransition = 0;
    unsigned ModeFailure = 0;
    std::uint64_t ConfigurationRevision = 0;
    std::vector<PeerStatus> Peers;
    std::uint64_t NodeId = 0;
    std::string DnsName;
    std::string Key;
    std::string Owner;
    std::vector<std::string> Addresses;
    std::string StunHost;
    int StunPort = 3478;
    std::string DerpHost;
    std::string DerpCode;
    std::string Socks5Server;
    std::vector<std::string> CertDomains;
    bool ShieldsUp = false;

    bool operator==(const Status&) const = default;
};

} // namespace tailgate
