#include "TcpSocketFactory.h"

#include <array>
#include <cerrno>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <limits>
#include <memory>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <unordered_set>
#include <utility>
#include <vector>

#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/socket.h>

#include <tailgate/base/ByteStream.h>
#include <tailgate/net/tls/TlsStream.h>

#include "CaBundle.h"
#include "CancellableWait.h"
#include "SocketIo.h"
#include "TcpResolver.h"
#include "TcpSocketBinder.h"
#include "TcpStream.h"

namespace tailgate::linux_frontend::impl
{
namespace
{

constexpr std::size_t MaxTls12OnlyHosts = 64;

std::mutex& Tls12HostMutex()
{
    static std::mutex mutex;
    return mutex;
}

std::unordered_set<std::string>& Tls12OnlyHosts()
{
    static std::unordered_set<std::string> hosts;
    return hosts;
}

bool ShouldUseTls12Only(std::string_view serverName)
{
    if (serverName.empty())
    {
        return false;
    }
    const std::lock_guard lock(Tls12HostMutex());
    return Tls12OnlyHosts().contains(std::string(serverName));
}

void RememberTls12OnlyHost(std::string_view serverName)
{
    if (serverName.empty())
    {
        return;
    }
    const std::lock_guard lock(Tls12HostMutex());
    auto& hosts = Tls12OnlyHosts();
    if (hosts.size() < MaxTls12OnlyHosts)
    {
        hosts.emplace(serverName);
    }
}

bool IsUnknownX509OidError(const std::runtime_error& error) noexcept
{
    return std::string_view(error.what()).find("X509 - Requested OID is unknown") !=
           std::string_view::npos;
}

std::unique_ptr<TcpStream> OpenConnectedTcpStream(const tailgate::types::nettype::TcpSocketOptions& options,
                                                  TcpResolver& resolver,
                                                  TcpSocketBinder& binder)
{
    if (options.UserTimeout &&
        (options.UserTimeout->count() <= 0 ||
         options.UserTimeout->count() > std::numeric_limits<int>::max()))
    {
        throw std::invalid_argument("TCP user timeout must be positive and fit in an int");
    }
    auto stream = std::make_unique<TcpStream>(
        resolver,
        binder,
        options.ConnectAddress,
        options.Service,
        options.NetworkInterface.value_or(std::string{}),
        static_cast<int>(options.IoTimeout.count()),
        static_cast<int>(options.ConnectTimeout.value_or(std::chrono::seconds{}).count()),
        options.Cancellation);
    if (options.UserTimeout)
    {
        const int timeoutMs = static_cast<int>(options.UserTimeout->count());
        if (setsockopt(stream->NativeHandle(),
                       IPPROTO_TCP,
                       TCP_USER_TIMEOUT,
                       &timeoutMs,
                       sizeof(timeoutMs)) != 0)
        {
            throw std::system_error(errno, std::generic_category(), "setting TCP_USER_TIMEOUT");
        }
    }
    return stream;
}

class TcpSocket final : public tailgate::types::nettype::TcpSocket
{
public:
    TcpSocket(const tailgate::types::nettype::TcpSocketOptions& options,
              std::shared_ptr<tailgate::linux_frontend::event::EventRegistry> eventRegistry,
              TcpResolver& resolver,
              TcpSocketBinder& binder)
        : m_transport(OpenConnectedTcpStream(options, resolver, binder)),
          m_eventRegistry(std::move(eventRegistry)),
          m_readinessToken(options.ReadinessToken),
          m_ioTimeout(options.IoTimeout),
          m_cancellation(options.Cancellation),
          m_nonBlocking(options.NonBlockingAfterConnect)
    {
        if (options.TlsServerName)
        {
            const std::vector<std::uint8_t> caPem = LoadCaBundle();
            const bool allowTls13 = options.AllowTls13 && !ShouldUseTls12Only(*options.TlsServerName);
            try
            {
                m_tls = std::make_unique<tailgate::net::tls::TlsStream>(
                    *m_transport,
                    *options.TlsServerName,
                    caPem,
                    allowTls13,
                    options.TlsAlpnProtocol.value_or(std::string{}));
            }
            catch (const std::runtime_error& error)
            {
                // MbedTLS 4.1.0 TLS 1.3 fails on trailing unknown-OID metacerts (e.g. DERP
                // Ed25519 keys) when extensions_len == 0; retry with TLS 1.2 on a fresh socket.
                if (!allowTls13 || !IsUnknownX509OidError(error))
                {
                    throw;
                }
                m_tls.reset();
                m_transport = OpenConnectedTcpStream(options, resolver, binder);
                m_tls = std::make_unique<tailgate::net::tls::TlsStream>(
                    *m_transport,
                    *options.TlsServerName,
                    caPem,
                    false,
                    options.TlsAlpnProtocol.value_or(std::string{}));
                RememberTls12OnlyHost(*options.TlsServerName);
            }
        }
        if (options.NonBlockingAfterConnect)
        {
            m_transport->SetNonBlocking(true);
        }
        if (m_nonBlocking)
        {
            RegisterForEvents();
        }
    }

    ~TcpSocket() override
    {
        Close();
    }

    std::optional<std::size_t> TryWriteSome(const std::uint8_t* data, std::size_t size) override
    {
        return detail::CompleteSocketIo<std::size_t>(
            m_nonBlocking,
            [&]()
            {
                return ActiveStream().TryWriteSome(data, size);
            },
            [&]()
            {
                WaitFor(ActiveStream().WriteNeedsRead() ? POLLIN : POLLOUT);
            });
    }

    std::optional<std::vector<std::uint8_t>> TryReadSome(std::size_t maximumSize) override
    {
        return detail::CompleteSocketIo<std::vector<std::uint8_t>>(
            m_nonBlocking,
            [&]()
            {
                return ActiveStream().TryReadSome(maximumSize);
            },
            [&]()
            {
                WaitFor(ActiveStream().ReadNeedsWrite() ? POLLOUT : POLLIN);
            });
    }

    bool HasBufferedInput() const override
    {
        return ActiveStream().HasBufferedInput();
    }

    bool ReadNeedsWrite() const override
    {
        return ActiveStream().ReadNeedsWrite();
    }

    bool WriteNeedsRead() const override
    {
        return ActiveStream().WriteNeedsRead();
    }

    void SetReadTimeout(std::optional<std::chrono::seconds> timeout) override
    {
        m_transport->SetReadTimeout(timeout);
    }

    void SetWriteInterest(bool enabled) override
    {
        if (m_readinessToken.Value == 0 || m_writeInterest == enabled)
        {
            return;
        }
        m_writeInterest = enabled;
        if (m_eventRegistered)
        {
            m_eventHandle.Modify(EventInterest());
        }
    }

    void SetNonBlocking(bool enabled) override
    {
        m_transport->SetNonBlocking(enabled);
        m_nonBlocking = enabled;
        if (enabled)
        {
            RegisterForEvents();
        }
        else
        {
            m_eventHandle.Reset();
            m_eventRegistered = false;
        }
    }

    void Close() noexcept override
    {
        m_eventHandle.Reset();
        m_eventRegistered = false;
        m_tls.reset();
        m_transport.reset();
    }

private:
    [[nodiscard]] tailgate::linux_frontend::event::EventInterest EventInterest() const noexcept
    {
        using tailgate::linux_frontend::event::EventInterest;
        return m_writeInterest ? EventInterest::Readable | EventInterest::Writable
                               : EventInterest::Readable;
    }

    void RegisterForEvents()
    {
        if (m_eventRegistered || m_readinessToken.Value == 0)
        {
            return;
        }
        m_eventHandle = m_eventRegistry->Register(
            m_transport->NativeHandle(), EventInterest(), m_readinessToken);
        m_eventRegistered = true;
    }

    void WaitFor(short events)
    {
        WaitForSocket(m_transport->NativeHandle(), events, m_ioTimeout, m_cancellation);
    }

    [[nodiscard]] tailgate::base::ByteStream& ActiveStream()
    {
        return m_tls ? static_cast<tailgate::base::ByteStream&>(*m_tls)
                     : static_cast<tailgate::base::ByteStream&>(*m_transport);
    }

    [[nodiscard]] const tailgate::base::ByteStream& ActiveStream() const
    {
        return m_tls ? static_cast<const tailgate::base::ByteStream&>(*m_tls)
                     : static_cast<const tailgate::base::ByteStream&>(*m_transport);
    }

    std::unique_ptr<TcpStream> m_transport;
    std::unique_ptr<tailgate::net::tls::TlsStream> m_tls;
    std::shared_ptr<tailgate::linux_frontend::event::EventRegistry> m_eventRegistry;
    tailgate::linux_frontend::event::EventHandle m_eventHandle;
    tailgate::base::EventToken m_readinessToken;
    std::chrono::seconds m_ioTimeout;
    std::stop_token m_cancellation;
    bool m_nonBlocking = false;
    bool m_writeInterest = false;
    bool m_eventRegistered = false;
};

} // namespace

TcpSocketFactory::TcpSocketFactory(
    std::shared_ptr<tailgate::linux_frontend::event::EventRegistry> eventRegistry,
    TcpResolver& resolver,
    TcpSocketBinder& binder)
    : m_eventRegistry(std::move(eventRegistry)), m_resolver(resolver), m_binder(binder)
{
}

std::unique_ptr<tailgate::types::nettype::TcpSocket>
TcpSocketFactory::OpenTcpSocket(const tailgate::types::nettype::TcpSocketOptions& options)
{
    return std::make_unique<TcpSocket>(options, m_eventRegistry, m_resolver, m_binder);
}

} // namespace tailgate::linux_frontend::impl
