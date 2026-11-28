#include "tailgate/disco/Disco.h"

#include <algorithm>
#include <cstring>

#include <sodium.h>

namespace tailgate::disco
{

using tailgate::crypto::Bytes32;
using tailgate::crypto::X25519PublicFromPrivate;

namespace
{

constexpr std::array<std::uint8_t, 6> Magic{0x54, 0x53, 0xf0, 0x9f, 0x92, 0xac};
constexpr std::size_t HeaderSize = Magic.size() + 32;
constexpr std::uint8_t PingType = 0x01;
constexpr std::uint8_t PongType = 0x02;
constexpr std::uint8_t CallMeMaybeType = 0x03;
constexpr std::uint8_t ProtocolVersion = 0;
constexpr std::size_t EndpointSize = 18;
constexpr std::size_t MessageHeaderSize = 2;

Bytes32 SharedKey(const Bytes32& privateKey, const Bytes32& publicKey)
{
    Bytes32 shared{};
    if (crypto_box_beforenm(shared.data(), publicKey.data(), privateKey.data()) != 0)
    {
        return {};
    }
    return shared;
}

} // namespace

Disco::Disco(const Bytes32& privateKey, const Bytes32& nodePublicKey)
    : Private(privateKey), Public(X25519PublicFromPrivate(privateKey)), NodePublic(nodePublicKey)
{
}

const Bytes32& Disco::PublicKey() const
{
    return Public;
}

Disco::TransactionId Disco::NewTransactionId() const
{
    TransactionId result{};
    randombytes_buf(result.data(), result.size());
    return result;
}

std::vector<std::uint8_t> Disco::BuildPing(const Bytes32& recipient,
                                           const TransactionId& transaction) const
{
    std::vector<std::uint8_t> message{PingType, ProtocolVersion};
    message.insert(message.end(), transaction.begin(), transaction.end());
    message.insert(message.end(), NodePublic.begin(), NodePublic.end());
    return Seal(recipient, message);
}

namespace
{

void AppendWireIp(std::vector<std::uint8_t>& message, const tailgate::net::IpAddress& address)
{
    const auto bytes = address.Bytes();
    if (address.Family() == tailgate::net::AddressFamily::Ipv6 && bytes.size() == 16)
    {
        message.insert(message.end(), bytes.begin(), bytes.end());
        return;
    }
    constexpr std::size_t MappedZeros = 10;
    message.insert(message.end(), MappedZeros, 0);
    message.push_back(0xff);
    message.push_back(0xff);
    message.insert(message.end(), bytes.begin(), bytes.end());
}

std::optional<tailgate::net::Endpoint> ParseWireEndpoint(const std::vector<std::uint8_t>& data,
                                                         std::size_t offset)
{
    constexpr std::size_t MappedZeroBytes = 10;
    constexpr std::size_t MappedMarkerOffset = 10;
    constexpr std::size_t Ipv4BytesOffset = 12;
    constexpr std::size_t PortBytesOffset = 16;

    const std::uint16_t port = static_cast<std::uint16_t>(
        (static_cast<std::uint16_t>(data[offset + PortBytesOffset]) << 8U) |
        data[offset + PortBytesOffset + 1]);
    const bool ipv4Mapped =
        std::all_of(data.begin() + static_cast<std::ptrdiff_t>(offset),
                    data.begin() + static_cast<std::ptrdiff_t>(offset + MappedZeroBytes),
                    [](std::uint8_t value)
                    {
                        return value == 0;
                    }) &&
        data[offset + MappedMarkerOffset] == 0xff && data[offset + MappedMarkerOffset + 1] == 0xff;
    if (ipv4Mapped)
    {
        return tailgate::net::Endpoint(
            tailgate::net::Ipv4Address::FromOctets(data[offset + Ipv4BytesOffset],
                                                   data[offset + Ipv4BytesOffset + 1],
                                                   data[offset + Ipv4BytesOffset + 2],
                                                   data[offset + Ipv4BytesOffset + 3]),
            port);
    }
    std::array<std::uint8_t, 16> raw{};
    std::copy_n(data.begin() + static_cast<std::ptrdiff_t>(offset), raw.size(), raw.begin());
    const tailgate::net::IpAddress ip = tailgate::net::IpAddress::FromIpv6(raw);
    if (ip.IsUnspecified())
    {
        return std::nullopt;
    }
    return tailgate::net::Endpoint(ip, port);
}

} // namespace

std::vector<std::uint8_t> Disco::BuildPong(const Bytes32& recipient,
                                           const TransactionId& transaction,
                                           const tailgate::net::IpAddress& sourceAddress,
                                           std::uint16_t sourcePort) const
{
    std::vector<std::uint8_t> message{PongType, ProtocolVersion};
    message.insert(message.end(), transaction.begin(), transaction.end());
    AppendWireIp(message, sourceAddress);
    message.push_back(static_cast<std::uint8_t>(sourcePort >> 8U));
    message.push_back(static_cast<std::uint8_t>(sourcePort));
    return Seal(recipient, message);
}

std::vector<std::uint8_t> Disco::BuildPong(const Bytes32& recipient,
                                           const TransactionId& transaction,
                                           tailgate::net::Ipv4Address sourceAddress,
                                           std::uint16_t sourcePort) const
{
    return BuildPong(recipient, transaction, tailgate::net::IpAddress(sourceAddress), sourcePort);
}

std::vector<std::uint8_t>
Disco::BuildCallMeMaybe(const Bytes32& recipient,
                        const std::vector<tailgate::net::Endpoint>& endpoints) const
{
    std::vector<std::uint8_t> message{CallMeMaybeType, ProtocolVersion};
    for (const tailgate::net::Endpoint& endpoint : endpoints)
    {
        AppendWireIp(message, endpoint.Ip());
        message.push_back(static_cast<std::uint8_t>(endpoint.Port() >> 8U));
        message.push_back(static_cast<std::uint8_t>(endpoint.Port()));
    }
    return Seal(recipient, message);
}

std::optional<Disco::Message> Disco::Parse(const std::vector<std::uint8_t>& packet) const
{
    constexpr std::size_t minimumPlaintextSize = MessageHeaderSize;
    if (!IsDiscoPacket(packet) || packet.size() < HeaderSize + crypto_box_NONCEBYTES +
                                                      crypto_box_MACBYTES + minimumPlaintextSize)
    {
        return std::nullopt;
    }
    Bytes32 sender{};
    std::copy_n(
        packet.begin() + static_cast<std::ptrdiff_t>(Magic.size()), sender.size(), sender.begin());
    const Bytes32 shared = SharedKey(Private, sender);
    const std::uint8_t* nonce = packet.data() + HeaderSize;
    const std::uint8_t* ciphertext = nonce + crypto_box_NONCEBYTES;
    const std::size_t ciphertextSize = packet.size() - HeaderSize - crypto_box_NONCEBYTES;
    std::vector<std::uint8_t> plaintext(ciphertextSize - crypto_box_MACBYTES);
    if (crypto_box_open_easy_afternm(
            plaintext.data(), ciphertext, ciphertextSize, nonce, shared.data()) != 0)
    {
        return std::nullopt;
    }
    if (plaintext[1] != ProtocolVersion)
    {
        return std::nullopt;
    }
    Message result;
    if (plaintext[0] == PingType || plaintext[0] == PongType)
    {
        if (plaintext.size() < MessageHeaderSize + result.Transaction.size())
        {
            return std::nullopt;
        }
        result.Type = plaintext[0] == PingType ? MessageType::Ping : MessageType::Pong;
        std::copy_n(plaintext.begin() + MessageHeaderSize,
                    result.Transaction.size(),
                    result.Transaction.begin());
        const std::size_t endpointOffset = MessageHeaderSize + result.Transaction.size();
        if (result.Type == MessageType::Pong && plaintext.size() >= endpointOffset + EndpointSize)
        {
            result.SourceEndpoint = ParseWireEndpoint(plaintext, endpointOffset);
        }
    }
    else if (plaintext[0] == CallMeMaybeType)
    {
        if ((plaintext.size() - MessageHeaderSize) % EndpointSize != 0)
        {
            return std::nullopt;
        }
        result.Type = MessageType::CallMeMaybe;
        for (std::size_t offset = MessageHeaderSize; offset < plaintext.size();
             offset += EndpointSize)
        {
            if (const auto endpoint = ParseWireEndpoint(plaintext, offset);
                endpoint && endpoint->Port() != 0)
            {
                result.Endpoints.push_back(*endpoint);
            }
        }
    }
    else
    {
        return std::nullopt;
    }
    result.Sender = sender;
    return result;
}

bool Disco::IsDiscoPacket(const std::vector<std::uint8_t>& packet)
{
    return packet.size() >= HeaderSize && std::equal(Magic.begin(), Magic.end(), packet.begin());
}

std::vector<std::uint8_t> Disco::Seal(const Bytes32& recipient,
                                      const std::vector<std::uint8_t>& message) const
{
    const Bytes32 shared = SharedKey(Private, recipient);
    std::vector<std::uint8_t> result;
    result.insert(result.end(), Magic.begin(), Magic.end());
    result.insert(result.end(), Public.begin(), Public.end());
    const std::size_t nonceOffset = result.size();
    result.resize(result.size() + crypto_box_NONCEBYTES);
    randombytes_buf(result.data() + nonceOffset, crypto_box_NONCEBYTES);
    const std::size_t cipherOffset = result.size();
    result.resize(result.size() + crypto_box_MACBYTES + message.size());
    crypto_box_easy_afternm(result.data() + cipherOffset,
                            message.data(),
                            message.size(),
                            result.data() + nonceOffset,
                            shared.data());
    return result;
}

} // namespace tailgate::disco
