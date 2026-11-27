#include "DohClient.h"

#include <algorithm>
#include <chrono>
#include <exception>

#include <poll.h>

#include <tailgate/net/dns/Doh.h>
#include <tailgate/net/tls/TlsStream.h>

#include "impl/CaBundle.h"
#include "impl/TcpResolver.h"
#include "impl/TcpSocketBinder.h"
#include "impl/TcpStream.h"

namespace tailgate::linux_frontend
{

std::optional<std::vector<std::uint8_t>> ExecuteDohQuery(const std::string& dohUrl,
                                                         const std::vector<std::uint8_t>& wireQuery,
                                                         const std::string& networkInterface,
                                                         int timeoutMs)
{
    try
    {
        const auto endpoint = net::dns::ParseDohUrl(dohUrl);
        if (!endpoint)
        {
            return std::nullopt;
        }
        const int timeoutSec = std::max(1, (timeoutMs + 999) / 1000);
        impl::TcpResolver resolver;
        impl::TcpSocketBinder binder;
        impl::TcpStream tcp(
            resolver, binder, endpoint->Host, endpoint->Port, networkInterface, timeoutSec, timeoutSec);
        tcp.SetNonBlocking(true);

        const std::vector<std::uint8_t> caPem = impl::LoadCaBundle();
        net::tls::TlsStream tls(tcp, endpoint->Host, caPem, true);
        const auto deadline =
            std::chrono::steady_clock::now() + std::chrono::milliseconds(timeoutMs);

        const auto waitReady = [&](bool wantWrite) -> bool
        {
            const auto now = std::chrono::steady_clock::now();
            if (now >= deadline)
            {
                return false;
            }
            const int remMs = std::max(
                1,
                static_cast<int>(
                    std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count()));
            pollfd pfd{};
            pfd.fd = tcp.NativeHandle();
            pfd.events = static_cast<short>(POLLIN | (wantWrite ? POLLOUT : 0));
            return poll(&pfd, 1, remMs) > 0;
        };

        while (!tls.HandshakeComplete() && std::chrono::steady_clock::now() < deadline)
        {
            (void)tls.TryWriteSome(nullptr, 0);
            if (tls.HandshakeComplete())
            {
                break;
            }
            if (!waitReady(tls.WriteNeedsRead() || !tls.ReadNeedsWrite()))
            {
                break;
            }
        }
        if (!tls.HandshakeComplete())
        {
            return std::nullopt;
        }

        const std::vector<std::uint8_t> request =
            net::dns::BuildDohPostRequest(*endpoint, wireQuery);
        std::size_t written = 0;
        while (written < request.size() && std::chrono::steady_clock::now() < deadline)
        {
            const auto n = tls.TryWriteSome(request.data() + written, request.size() - written);
            if (n)
            {
                written += *n;
                continue;
            }
            if (!waitReady(!tls.WriteNeedsRead()))
            {
                break;
            }
        }
        if (written < request.size())
        {
            return std::nullopt;
        }

        std::vector<std::uint8_t> rawResponse;
        while (std::chrono::steady_clock::now() < deadline)
        {
            const auto chunk = tls.TryReadSome(4096);
            if (chunk)
            {
                if (chunk->empty())
                {
                    break;
                }
                rawResponse.insert(rawResponse.end(), chunk->begin(), chunk->end());
                if (const auto parsed = net::dns::ParseDohHttpResponse(rawResponse))
                {
                    return parsed;
                }
                continue;
            }
            if (!waitReady(tls.ReadNeedsWrite()))
            {
                break;
            }
        }
        return net::dns::ParseDohHttpResponse(rawResponse);
    }
    catch (const std::exception&)
    {
        return std::nullopt;
    }
}

} // namespace tailgate::linux_frontend
