// Test-only stdio adapter for driving the real Tailgate WireGuard engine. Each command
// produces exactly one line; nothing in this helper implements WireGuard cryptography.
#include <algorithm>
#include <iostream>
#include <span>
#include <stdexcept>
#include <string>

#include <tailgate/crypto/Crypto.h>
#include <tailgate/wgengine/wireguard/Tunnel.h>

namespace
{
using Tunnel = tailgate::wgengine::wireguard::WireGuardTunnel;

Tunnel::Key ParseKey(const std::string& text)
{
    const auto bytes = tailgate::crypto::HexToBytes(text);
    Tunnel::Key key{};
    if (bytes.size() != key.size())
    {
        throw std::runtime_error("expected a 32-byte key");
    }
    std::copy(bytes.begin(), bytes.end(), key.begin());
    return key;
}

std::string Hex(std::span<const std::uint8_t> bytes)
{
    return bytes.empty() ? "-" : tailgate::crypto::BytesToHex(bytes.data(), bytes.size());
}
} // namespace

int main()
try
{
    std::string sk, pk, mode;
    if (!(std::cin >> sk >> pk >> mode) || (mode != "classic" && mode != "hybrid"))
    {
        throw std::runtime_error("expected local secret, peer public key, and mode");
    }
    Tunnel tunnel(ParseKey(sk));
    auto peer = tunnel.AddPeer(ParseKey(pk));
    tunnel.SetHybridHandshake(peer, mode == "hybrid");
    std::cout << "ready" << std::endl;

    for (std::string op; std::cin >> op;)
    {
        if (op == "initiate")
        {
            std::cout << Hex(tunnel.CreateHandshake(peer)) << std::endl;
        }
        else if (op == "mode")
        {
            const auto negotiated = tunnel.SessionHybrid(peer);
            std::cout << (!negotiated ? "none" : *negotiated ? "hybrid" : "classic") << std::endl;
        }
        else
        {
            std::string data;
            if (!(std::cin >> data))
            {
                throw std::runtime_error("missing packet");
            }
            const auto bytes = tailgate::crypto::HexToBytes(data);
            if (op == "encrypt")
            {
                std::cout << Hex(tunnel.Encrypt(peer, bytes)) << std::endl;
            }
            else if (op == "receive")
            {
                // UDP from a roaming endpoint: no peer identity is supplied out of band.
                const auto result = tunnel.ProcessPacket(bytes);
                if (!result || result->Peer != peer)
                {
                    std::cout << "rejected" << std::endl;
                    continue;
                }
                std::cout << Hex(result->Reply) << ' ' << Hex(result->Plaintext.Bytes()) << std::endl;
            }
            else
            {
                throw std::runtime_error("unknown command");
            }
        }
    }
    return 0;
}
catch (const std::exception& error)
{
    std::cerr << error.what() << '\n';
    return 1;
}
