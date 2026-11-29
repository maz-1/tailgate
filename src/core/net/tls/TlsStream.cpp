#include "tailgate/net/tls/TlsStream.h"

#include <algorithm>
#include <array>
#include <format>
#include <memory>
#include <mutex>
#include <stdexcept>

#include <mbedtls/error.h>
#include <mbedtls/net_sockets.h>
#include <mbedtls/ssl.h>
#include <mbedtls/x509_crt.h>

#include "crypto/PsaCryptoContext.h"

#include "TlsWriteProgress.h"

namespace tailgate::net::tls
{

using tailgate::base::ByteStream;
using tailgate::base::StreamWouldBlock;

namespace
{

std::runtime_error TlsError(const std::string& operation, int error)
{
    std::vector<char> message(256);
    mbedtls_strerror(error, message.data(), message.size());
    return std::runtime_error(std::format("{}: {}.", operation, message.data()));
}

struct ParsedCaChain final
{
    mbedtls_x509_crt Chain{};

    ParsedCaChain()
    {
        mbedtls_x509_crt_init(&Chain);
    }

    ~ParsedCaChain()
    {
        mbedtls_x509_crt_free(&Chain);
    }

    ParsedCaChain(const ParsedCaChain&) = delete;
    ParsedCaChain& operator=(const ParsedCaChain&) = delete;
};

struct CaChainCacheEntry
{
    std::vector<std::uint8_t> TerminatedPem;
    std::shared_ptr<const ParsedCaChain> Parsed;
};

std::shared_ptr<const ParsedCaChain> ParseOrLookupCaChain(const std::vector<std::uint8_t>& caPem)
{
    std::vector<std::uint8_t> terminatedCa = caPem;
    if (terminatedCa.empty() || terminatedCa.back() != 0)
    {
        terminatedCa.push_back(0);
    }

    constexpr std::size_t MaxCacheEntries = 4;
    static std::mutex cacheMutex;
    static std::vector<CaChainCacheEntry> cache;

    const std::lock_guard lock(cacheMutex);
    for (auto it = cache.begin(); it != cache.end(); ++it)
    {
        if (it->TerminatedPem.size() == terminatedCa.size() && it->TerminatedPem == terminatedCa)
        {
            std::shared_ptr<const ParsedCaChain> matched = it->Parsed;
            if (it != cache.begin())
            {
                std::rotate(cache.begin(), it, it + 1);
            }
            return matched;
        }
    }

    auto parsed = std::make_shared<ParsedCaChain>();
    const int result = mbedtls_x509_crt_parse(
        const_cast<mbedtls_x509_crt*>(&parsed->Chain), terminatedCa.data(), terminatedCa.size());
    if (result < 0)
    {
        throw TlsError("TLS CA parsing failed", result);
    }

    if (cache.size() >= MaxCacheEntries)
    {
        cache.pop_back();
    }
    cache.insert(cache.begin(),
                 CaChainCacheEntry{
                     .TerminatedPem = std::move(terminatedCa),
                     .Parsed = parsed,
                 });
    return parsed;
}

} // namespace

class TlsStream::Impl
{
public:
    Impl(ByteStream& transport,
         const std::string& hostname,
         const std::vector<std::uint8_t>& caPem,
         bool allowTls13,
         std::string_view alpnProtocol)
        : Impl(transport)
    {
        CaChain = ParseOrLookupCaChain(caPem);
        int result = mbedtls_ssl_config_defaults(&Config,
                                             MBEDTLS_SSL_IS_CLIENT,
                                             MBEDTLS_SSL_TRANSPORT_STREAM,
                                             MBEDTLS_SSL_PRESET_DEFAULT);
        if (result != 0)
        {
            throw TlsError("TLS configuration failed", result);
        }
        mbedtls_ssl_conf_authmode(&Config, MBEDTLS_SSL_VERIFY_REQUIRED);
        mbedtls_ssl_conf_ca_chain(
            &Config, const_cast<mbedtls_x509_crt*>(&CaChain->Chain), nullptr);
        mbedtls_ssl_conf_min_tls_version(&Config, MBEDTLS_SSL_VERSION_TLS1_2);
        if (!allowTls13)
        {
            mbedtls_ssl_conf_max_tls_version(&Config, MBEDTLS_SSL_VERSION_TLS1_2);
        }
        if (!alpnProtocol.empty())
        {
            // mbedtls stores the protocol pointer list, so the strings must outlive the config.
            AlpnProtocol = std::string(alpnProtocol);
            const char* protocols[] = {AlpnProtocol.c_str(), nullptr};
            result = mbedtls_ssl_conf_alpn_protocols(&Config, protocols);
            if (result != 0)
            {
                throw TlsError("TLS ALPN configuration failed", result);
            }
        }
        result = mbedtls_ssl_setup(&Ssl, &Config);
        if (result != 0)
        {
            throw TlsError("TLS setup failed", result);
        }
        result = mbedtls_ssl_set_hostname(&Ssl, hostname.c_str());
        if (result != 0)
        {
            throw TlsError("TLS hostname setup failed", result);
        }
        mbedtls_ssl_set_bio(&Ssl, this, Send, Receive, nullptr);
        AdvanceHandshake();
    }

    bool AdvanceHandshake()
    {
        if (HandshakeFinished)
        {
            return true;
        }
        const int result = mbedtls_ssl_handshake(&Ssl);
        HandshakeWantsRead = result == MBEDTLS_ERR_SSL_WANT_READ;
        HandshakeWantsWrite = result == MBEDTLS_ERR_SSL_WANT_WRITE;
        if (HandshakeWantsRead || HandshakeWantsWrite)
        {
            return false;
        }
        if (result != 0)
        {
            throw TlsError("TLS handshake failed", result);
        }
        if (mbedtls_ssl_get_verify_result(&Ssl) != 0)
        {
            throw std::runtime_error("TLS certificate verification failed.");
        }
        HandshakeFinished = true;
        return true;
    }

    ~Impl()
    {
        if (HandshakeFinished)
        {
            mbedtls_ssl_close_notify(&Ssl);
        }
        mbedtls_ssl_free(&Ssl);
        mbedtls_ssl_config_free(&Config);
        CaChain.reset();
    }

    static int Send(void* context, const unsigned char* data, std::size_t size)
    {
        auto& self = *static_cast<Impl*>(context);
        try
        {
            const std::optional<std::size_t> written = self.Transport.TryWriteSome(data, size);
            return written ? static_cast<int>(*written) : MBEDTLS_ERR_SSL_WANT_WRITE;
        }
        catch (...)
        {
            return MBEDTLS_ERR_NET_SEND_FAILED;
        }
    }

    static int Receive(void* context, unsigned char* data, std::size_t size)
    {
        auto& self = *static_cast<Impl*>(context);
        try
        {
            std::vector<std::uint8_t> received = self.Transport.ReadSome(size);
            if (received.empty())
            {
                return MBEDTLS_ERR_SSL_CONN_EOF;
            }
            ++self.TransportReadGeneration;
            std::copy(received.begin(), received.end(), data);
            return static_cast<int>(received.size());
        }
        catch (const StreamWouldBlock&)
        {
            return MBEDTLS_ERR_SSL_WANT_READ;
        }
        catch (...)
        {
            return MBEDTLS_ERR_NET_RECV_FAILED;
        }
    }

    tailgate::crypto::detail::PsaCryptoContext CryptoContext;
    ByteStream& Transport;
    std::shared_ptr<const ParsedCaChain> CaChain;
    mbedtls_ssl_context Ssl{};
    mbedtls_ssl_config Config{};
    std::string AlpnProtocol;
    bool ReadWantsWrite = false;
    bool WriteWantsRead = false;
    bool HandshakeFinished = false;
    bool HandshakeWantsRead = false;
    bool HandshakeWantsWrite = false;
    std::uint64_t TransportReadGeneration = 0;
    std::vector<std::uint8_t> ReadBuffer;

private:
    // Completing the delegated constructor ensures cleanup also runs when parsing,
    // configuration, or the initial handshake throws.
    explicit Impl(ByteStream& transport) : Transport(transport)
    {
        mbedtls_ssl_init(&Ssl);
        mbedtls_ssl_config_init(&Config);
    }
};

TlsStream::TlsStream(ByteStream& transport,
                     const std::string& hostname,
                     const std::vector<std::uint8_t>& caPem,
                     bool allowTls13,
                     std::string_view alpnProtocol)
    : Implementation(
          std::make_unique<Impl>(transport, hostname, caPem, allowTls13, alpnProtocol))
{
}

TlsStream::~TlsStream() = default;

std::optional<std::size_t> TlsStream::TryWriteSome(const std::uint8_t* data, std::size_t size)
{
    if (!Implementation->AdvanceHandshake())
    {
        return std::nullopt;
    }
    const int result = detail::WriteWithReadProgress(
        [&]()
        {
            return mbedtls_ssl_write(&Implementation->Ssl, data, size);
        },
        MBEDTLS_ERR_SSL_WANT_READ,
        Implementation->TransportReadGeneration);
    Implementation->WriteWantsRead = result == MBEDTLS_ERR_SSL_WANT_READ;
    if (result == MBEDTLS_ERR_SSL_WANT_READ || result == MBEDTLS_ERR_SSL_WANT_WRITE)
    {
        return std::nullopt;
    }
    if (result < 0)
    {
        throw TlsError("TLS write failed", result);
    }
    return static_cast<std::size_t>(result);
}

std::optional<std::vector<std::uint8_t>> TlsStream::TryReadSome(std::size_t maxBytes)
{
    if (!Implementation->AdvanceHandshake())
    {
        return std::nullopt;
    }
    const int maximumRecordPayload = mbedtls_ssl_get_max_in_record_payload(&Implementation->Ssl);
    if (maximumRecordPayload < 0)
    {
        throw TlsError("TLS incoming record size query failed", maximumRecordPayload);
    }
    const std::size_t readSize = std::min(maxBytes, static_cast<std::size_t>(maximumRecordPayload));
    // Use a fixed read-buffer. This matters a lot in Debug mode with sanitizers to avoid absurd
    // overhead caused by per-element std::vector construction and destruction.
    if (Implementation->ReadBuffer.size() < readSize)
    {
        Implementation->ReadBuffer.resize(readSize);
    }
    int result = 0;
    do
    {
        result =
            mbedtls_ssl_read(&Implementation->Ssl, Implementation->ReadBuffer.data(), readSize);
    } while (result == MBEDTLS_ERR_SSL_RECEIVED_NEW_SESSION_TICKET);
    Implementation->ReadWantsWrite = result == MBEDTLS_ERR_SSL_WANT_WRITE;
    if (result == MBEDTLS_ERR_SSL_WANT_READ || result == MBEDTLS_ERR_SSL_WANT_WRITE)
    {
        return std::nullopt;
    }
    if (result == 0 || result == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY)
    {
        return std::vector<std::uint8_t>{};
    }
    if (result < 0)
    {
        throw TlsError("TLS read failed", result);
    }
    return std::vector<std::uint8_t>(Implementation->ReadBuffer.begin(),
                                     Implementation->ReadBuffer.begin() +
                                         static_cast<std::ptrdiff_t>(result));
}

bool TlsStream::HasBufferedInput() const
{
    return mbedtls_ssl_check_pending(&Implementation->Ssl) != 0;
}

bool TlsStream::ReadNeedsWrite() const
{
    return Implementation->HandshakeWantsWrite || Implementation->ReadWantsWrite;
}

bool TlsStream::WriteNeedsRead() const
{
    return Implementation->HandshakeWantsRead || Implementation->WriteWantsRead;
}

bool TlsStream::HandshakeComplete() const noexcept
{
    return Implementation->HandshakeFinished;
}

} // namespace tailgate::net::tls
