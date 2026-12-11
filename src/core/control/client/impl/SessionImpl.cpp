#include "SessionImpl.h"

#include <algorithm>
#include <cctype>
#include <charconv>
#include <chrono>
#include <format>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <nlohmann/json.hpp>

#include <tailgate/base/Strings.h>
#include <tailgate/control/base/ControlHandshake.h>
#include <tailgate/control/base/ControlServerUrl.h>
#include <tailgate/crypto/PrefixedKey.h>
#include <tailgate/types/CapabilityVersion.h>

#include "ControlDialer.h"

namespace tailgate::control::client::impl
{
namespace
{

constexpr std::size_t MaxServerKeyResponseBytes = 65536;
constexpr std::size_t HttpReadChunkSize = 4096;

[[nodiscard]] std::string AsciiLower(std::string_view input)
{
    std::string out(input);
    for (char& ch : out)
    {
        ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
    }
    return out;
}

[[nodiscard]] std::string DecodeChunkedBody(std::string_view encoded)
{
    std::string decoded;
    std::size_t cursor = 0;
    while (cursor < encoded.size())
    {
        const std::size_t lineEnd = encoded.find("\r\n", cursor);
        if (lineEnd == std::string_view::npos)
        {
            throw std::runtime_error("Incomplete HTTP chunked response from control /key.");
        }
        std::string_view sizeToken = encoded.substr(cursor, lineEnd - cursor);
        const std::size_t semi = sizeToken.find(';');
        if (semi != std::string_view::npos)
        {
            sizeToken = sizeToken.substr(0, semi);
        }
        sizeToken = tailgate::base::Trim(sizeToken);
        std::size_t chunkSize = 0;
        const auto [ptr, ec] =
            std::from_chars(sizeToken.data(), sizeToken.data() + sizeToken.size(), chunkSize, 16);
        if (ec != std::errc() || ptr != sizeToken.data() + sizeToken.size())
        {
            throw std::runtime_error("Malformed HTTP chunk size from control /key.");
        }
        cursor = lineEnd + 2;
        if (chunkSize == 0)
        {
            return decoded;
        }
        if (cursor + chunkSize + 2 > encoded.size() ||
            encoded.substr(cursor + chunkSize, 2) != "\r\n")
        {
            throw std::runtime_error("Truncated HTTP chunk payload from control /key.");
        }
        decoded.append(encoded.substr(cursor, chunkSize));
        cursor += chunkSize + 2;
    }
    throw std::runtime_error("Missing terminating zero chunk in control /key response.");
}

[[nodiscard]] std::optional<std::size_t>
TryParseContentLength(std::string_view headersText) noexcept
{
    std::size_t cursor = 0;
    while (cursor < headersText.size())
    {
        const std::size_t next = headersText.find("\r\n", cursor);
        const std::string_view line =
            next == std::string_view::npos ? headersText.substr(cursor)
                                           : headersText.substr(cursor, next - cursor);
        const std::size_t colon = line.find(':');
        if (colon != std::string_view::npos)
        {
            if (AsciiLower(tailgate::base::Trim(line.substr(0, colon))) == "content-length")
            {
                const std::string_view val = tailgate::base::Trim(line.substr(colon + 1));
                std::size_t len = 0;
                const auto [ptr, ec] =
                    std::from_chars(val.data(), val.data() + val.size(), len, 10);
                if (ec == std::errc() && ptr == val.data() + val.size())
                {
                    return len;
                }
            }
        }
        if (next == std::string_view::npos)
        {
            break;
        }
        cursor = next + 2;
    }
    return std::nullopt;
}

[[nodiscard]] bool HasChunkedTransferEncoding(std::string_view headersText) noexcept
{
    return AsciiLower(headersText).find("transfer-encoding:") != std::string::npos &&
           AsciiLower(headersText).find("chunked") != std::string::npos;
}

[[nodiscard]] tailgate::crypto::Bytes32
FetchServerPublicKey(const tailgate::control::base::ControlServerUrl& server,
                     const tailgate::control::client::SessionOptions& options,
                     tailgate::types::nettype::TcpSocketFactory& socketFactory)
{
    std::optional<std::string> networkInterface;
    if (!options.NetworkInterface.empty())
    {
        networkInterface = options.NetworkInterface;
    }
    std::unique_ptr<tailgate::types::nettype::TcpSocket> socket = socketFactory.OpenTcpSocket(
        tailgate::types::nettype::TcpSocketOptions{
            .ConnectAddress = server.Host(),
            .Service = server.Service(),
            .NetworkInterface = std::move(networkInterface),
            .TlsServerName = server.UseTls() ? std::optional<std::string>(server.Host())
                                             : std::nullopt,
            .TlsAlpnProtocol = std::nullopt,
            .IoTimeout = options.IoTimeout,
            .ConnectTimeout = std::optional<std::chrono::seconds>(options.PlaintextConnectTimeout),
            .ReadinessToken = options.ReadinessToken,
            .AllowTls13 = true,
            .NonBlockingAfterConnect = false,
            .Cancellation = options.Cancellation,
            .ReadinessEvents = options.ReadinessEvents,
        });

    const std::string request = std::format(
        "GET /key?v={} HTTP/1.1\r\nHost: {}\r\nAccept: application/json\r\nConnection: "
        "close\r\n\r\n",
        types::CurrentCapabilityVersion,
        server.HostHeader());
    socket->WriteAll(std::vector<std::uint8_t>(request.begin(), request.end()));

    std::string raw;
    std::size_t headerEnd = std::string::npos;
    std::optional<std::size_t> contentLength;
    bool chunked = false;
    while (raw.size() < MaxServerKeyResponseBytes)
    {
        const std::vector<std::uint8_t> chunk = socket->ReadSome(HttpReadChunkSize);
        if (chunk.empty())
        {
            break;
        }
        raw.append(reinterpret_cast<const char*>(chunk.data()), chunk.size());
        if (headerEnd == std::string::npos)
        {
            headerEnd = raw.find("\r\n\r\n");
            if (headerEnd != std::string::npos)
            {
                const std::string_view headersText(raw.data(), headerEnd);
                chunked = HasChunkedTransferEncoding(headersText);
                if (!chunked)
                {
                    contentLength = TryParseContentLength(headersText);
                }
            }
        }
        if (headerEnd != std::string::npos)
        {
            const std::size_t bodyOffset = headerEnd + 4;
            if (contentLength && raw.size() - bodyOffset >= *contentLength)
            {
                break;
            }
            if (chunked && raw.find("\r\n0\r\n\r\n", bodyOffset) != std::string::npos)
            {
                break;
            }
        }
    }

    if (headerEnd == std::string::npos)
    {
        throw std::runtime_error("Control server /key returned malformed HTTP headers.");
    }
    const std::string_view headers(raw.data(), headerEnd);
    const std::size_t firstCrLf = headers.find("\r\n");
    const std::string_view statusLine =
        firstCrLf == std::string_view::npos ? headers : headers.substr(0, firstCrLf);
    if (statusLine.find(" 200") == std::string_view::npos)
    {
        throw std::runtime_error(
            std::format("Control server /key failed: {}.", statusLine));
    }

    std::string body = raw.substr(headerEnd + 4);
    if (chunked)
    {
        body = DecodeChunkedBody(body);
    }
    else if (contentLength && body.size() > *contentLength)
    {
        body.resize(*contentLength);
    }

    const std::string_view trimmed = tailgate::base::Trim(body);
    std::string keyText;
    if (!trimmed.empty() && trimmed.front() == '{')
    {
        const nlohmann::json parsed = nlohmann::json::parse(trimmed, nullptr, false);
        if (parsed.is_discarded() || !parsed.is_object() ||
            !parsed.contains("publicKey") || !parsed["publicKey"].is_string())
        {
            throw std::runtime_error("Control server /key JSON lacks publicKey.");
        }
        keyText = parsed["publicKey"].get<std::string>();
    }
    else
    {
        keyText = std::string(trimmed);
    }
    const std::optional<tailgate::crypto::Bytes32> decoded =
        tailgate::crypto::PrefixedKey::TryParse(tailgate::base::Trim(keyText), "mkey:");
    if (!decoded)
    {
        throw std::runtime_error(
            "Control server /key returned an invalid Noise public key.");
    }
    return *decoded;
}

class SessionControlDialer final : public ControlDialer
{
public:
    SessionControlDialer(const tailgate::control::client::SessionOptions& options,
                         tailgate::types::nettype::TcpSocketFactory& socketFactory,
                         tailgate::control::client::ControlServerConfig serverConfig)
        : m_options(options),
          m_socketFactory(socketFactory),
          m_serverConfig(std::move(serverConfig))
    {
    }

    std::unique_ptr<tailgate::types::nettype::TcpSocket> Open(bool tls) override
    {
        std::optional<std::string> networkInterface;
        if (!m_options.NetworkInterface.empty())
        {
            networkInterface = m_options.NetworkInterface;
        }
        return m_socketFactory.OpenTcpSocket(tailgate::types::nettype::TcpSocketOptions{
            .ConnectAddress = tailgate::control::base::ControlHandshake::DefaultHost,
            .Service = tls ? tailgate::control::base::ControlHandshake::TlsService
                           : tailgate::control::base::ControlHandshake::PlaintextService,
            .NetworkInterface = std::move(networkInterface),
            .TlsServerName = tls ? std::optional<std::string>(
                                       tailgate::control::base::ControlHandshake::DefaultHost)
                                 : std::nullopt,
            .TlsAlpnProtocol = std::nullopt,
            .IoTimeout = m_options.IoTimeout,
            .ConnectTimeout =
                tls ? std::nullopt
                    : std::optional<std::chrono::seconds>(m_options.PlaintextConnectTimeout),
            .ReadinessToken = m_options.ReadinessToken,
            .AllowTls13 = true,
            .NonBlockingAfterConnect = false,
            .Cancellation = m_options.Cancellation,
            .ReadinessEvents = m_options.ReadinessEvents,
        });
    }

    std::unique_ptr<tailgate::control::client::ControlClient>
    Establish(tailgate::base::ByteStream& stream) override
    {
        return m_options.ExternalNodePublicKey
                   ? std::make_unique<tailgate::control::client::ControlClient>(
                         stream,
                         m_options.MachinePrivateKey,
                         tailgate::control::client::ExternalNodePublicKey{
                             .Value = *m_options.ExternalNodePublicKey},
                         m_options.Host,
                         m_serverConfig)
                   : std::make_unique<tailgate::control::client::ControlClient>(
                         stream,
                         m_options.MachinePrivateKey,
                         m_options.NodePrivateKey,
                         m_options.Host,
                         m_serverConfig);
    }

private:
    const tailgate::control::client::SessionOptions& m_options;
    tailgate::types::nettype::TcpSocketFactory& m_socketFactory;
    tailgate::control::client::ControlServerConfig m_serverConfig;
};

} // namespace

SessionImpl::SessionImpl(std::unique_ptr<tailgate::types::nettype::TcpSocket> socket,
                         std::unique_ptr<tailgate::control::client::ControlClient> client)
    : m_socket(std::move(socket)), m_client(std::move(client))
{
}

SessionImpl::~SessionImpl()
{
    Close();
}

tailgate::control::client::RegistrationResult
SessionImpl::RegisterUntilAuthorized(const std::string& authKey,
                                     const tailgate::control::client::RegistrationOptions& options)
{
    return Client().RegisterUntilAuthorized(authKey, options);
}

tailgate::types::netmap::NetworkConfig SessionImpl::RequestNetworkMap()
{
    return Client().RequestNetworkMap();
}

tailgate::control::client::FeatureEnablement SessionImpl::QueryFeature(const std::string& feature)
{
    return Client().QueryFeature(feature);
}

void SessionImpl::SetDnsTxt(const std::string& name, const std::string& value)
{
    Client().SetDnsTxt(name, value);
}

void SessionImpl::UpdateHostInfo(int preferredDerp)
{
    Client().UpdateHostInfo(preferredDerp);
}

void SessionImpl::SetDiscoPrivateKey(const tailgate::crypto::Bytes32& privateKey)
{
    Client().SetDiscoPrivateKey(privateKey);
}

void SessionImpl::SetEndpoints(std::vector<tailgate::control::client::MapEndpoint> endpoints)
{
    Client().SetEndpoints(std::move(endpoints));
}

void SessionImpl::SetPreferredDerp(int region)
{
    Client().SetPreferredDerp(region);
}

std::optional<tailgate::types::netmap::NetworkConfig> SessionImpl::PollNetworkMap()
{
    return Client().PollNetworkMap();
}

tailgate::types::netmap::NetworkConfig SessionImpl::WaitForNetworkMap()
{
    return Client().WaitForNetworkMap();
}

void SessionImpl::SetReadTimeout(std::optional<std::chrono::seconds> timeout)
{
    if (!m_closed && m_socket)
    {
        m_socket->SetReadTimeout(timeout);
    }
}

void SessionImpl::SetWriteInterest(bool enabled)
{
    if (!m_closed && m_socket)
    {
        m_socket->SetWriteInterest(enabled);
    }
}

void SessionImpl::SetNonBlocking(bool enabled)
{
    if (!m_closed && m_socket)
    {
        m_socket->SetNonBlocking(enabled);
    }
}

bool SessionImpl::ReadNeedsWrite() const
{
    return !m_closed && m_socket && m_socket->ReadNeedsWrite();
}

bool SessionImpl::HasPendingOutput() const
{
    return !m_closed && m_client && m_client->HasPendingOutput();
}

void SessionImpl::Close() noexcept
{
    if (m_closed.exchange(true))
    {
        return;
    }
    // WaitForNetworkMap may still be using the client and its stream on the maintenance
    // thread. Closing cancels its I/O; destruction belongs after the owner joins that thread.
    if (m_socket)
    {
        m_socket->Close();
    }
}

void SessionImpl::Logout()
{
    Client().Logout();
}

const tailgate::crypto::Bytes32& SessionImpl::NodePublicKey() const
{
    return Client().NodePublicKey();
}

const tailgate::crypto::Bytes32& SessionImpl::DiscoPrivateKey() const
{
    return Client().DiscoPrivateKey();
}

tailgate::control::client::ControlClient& SessionImpl::Client()
{
    if (m_closed || !m_client)
    {
        throw std::logic_error("The control session is unavailable.");
    }
    return *m_client;
}

const tailgate::control::client::ControlClient& SessionImpl::Client() const
{
    if (m_closed || !m_client)
    {
        throw std::logic_error("The control session is unavailable.");
    }
    return *m_client;
}

std::unique_ptr<tailgate::control::client::Session>
SessionFactoryImpl::CreateSession(tailgate::control::client::SessionOptions options,
                                  tailgate::types::nettype::TcpSocketFactory& socketFactory)
{
    tailgate::control::client::HostInfo host = m_hostInfoProvider.GetHostInfo();
    host.ApplySessionConfig(std::move(options.Host));
    options.Host = std::move(host);

    const tailgate::control::base::ControlServerUrl server =
        tailgate::control::base::ControlServerUrl::Parse(options.ControlUrl);
    if (!server.IsDefault())
    {
        const tailgate::crypto::Bytes32 serverPublicKey =
            FetchServerPublicKey(server, options, socketFactory);
        std::optional<std::string> networkInterface;
        if (!options.NetworkInterface.empty())
        {
            networkInterface = options.NetworkInterface;
        }
        std::unique_ptr<tailgate::types::nettype::TcpSocket> stream = socketFactory.OpenTcpSocket(
            tailgate::types::nettype::TcpSocketOptions{
                .ConnectAddress = server.Host(),
                .Service = server.Service(),
                .NetworkInterface = std::move(networkInterface),
                .TlsServerName = server.UseTls() ? std::optional<std::string>(server.Host())
                                                 : std::nullopt,
                .TlsAlpnProtocol = std::nullopt,
                .IoTimeout = options.IoTimeout,
                .ConnectTimeout =
                    server.UseTls()
                        ? std::nullopt
                        : std::optional<std::chrono::seconds>(options.PlaintextConnectTimeout),
                .ReadinessToken = options.ReadinessToken,
                .AllowTls13 = true,
                .NonBlockingAfterConnect = false,
                .Cancellation = options.Cancellation,
                .ReadinessEvents = options.ReadinessEvents,
            });
        tailgate::control::client::ControlServerConfig serverConfig{
            .Url = server.NormalizedUrl(),
            .Authority = server.HostHeader(),
            .ServerPublicKey = serverPublicKey,
        };
        std::unique_ptr<tailgate::control::client::ControlClient> client =
            options.ExternalNodePublicKey
                ? std::make_unique<tailgate::control::client::ControlClient>(
                      *stream,
                      options.MachinePrivateKey,
                      tailgate::control::client::ExternalNodePublicKey{
                          .Value = *options.ExternalNodePublicKey},
                      options.Host,
                      std::move(serverConfig))
                : std::make_unique<tailgate::control::client::ControlClient>(
                      *stream,
                      options.MachinePrivateKey,
                      options.NodePrivateKey,
                      options.Host,
                      std::move(serverConfig));
        m_logger.LogInfo("connected server={} tls={}",
                         server.NormalizedUrl(),
                         server.UseTls() ? 1 : 0);
        return std::make_unique<SessionImpl>(std::move(stream), std::move(client));
    }

    SessionControlDialer dialer(options, socketFactory, {});
    ControlDialOutcome outcome = dialer.Dial();
    m_logger.LogInfo("connected tls={}", outcome.UsedTls ? 1 : 0);
    return std::make_unique<SessionImpl>(std::move(outcome.Stream), std::move(outcome.Client));
}

} // namespace tailgate::control::client::impl
