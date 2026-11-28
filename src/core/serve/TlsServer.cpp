#include <tailgate/serve/TlsServer.h>

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <format>
#include <optional>
#include <stdexcept>
#include <thread>
#include <vector>

#include <mbedtls/error.h>
#include <mbedtls/net_sockets.h>
#include <mbedtls/pk.h>
#include <mbedtls/ssl.h>
#include <mbedtls/x509_crt.h>

#include "crypto/PsaCryptoContext.h"

namespace tailgate::serve
{
namespace
{

constexpr auto TlsRetryPollDelay = std::chrono::milliseconds(1);

[[nodiscard]] std::runtime_error TlsError(const char* prefix, int code)
{
    char message[128]{};
    mbedtls_strerror(code, message, sizeof(message));
    return std::runtime_error(std::format("{}: {} ({})", prefix, message, code));
}

int TlsSend(void* context, const unsigned char* data, std::size_t size)
{
    try
    {
        auto* stream = static_cast<tailgate::base::ByteStream*>(context);
        const std::optional<std::size_t> written = stream->TryWriteSome(data, size);
        return written ? static_cast<int>(*written) : MBEDTLS_ERR_SSL_WANT_WRITE;
    }
    catch (...)
    {
        return MBEDTLS_ERR_NET_SEND_FAILED;
    }
}

int TlsReceive(void* context, unsigned char* data, std::size_t size)
{
    try
    {
        auto* stream = static_cast<tailgate::base::ByteStream*>(context);
        const std::optional<std::vector<std::uint8_t>> chunk = stream->TryReadSome(size);
        if (!chunk)
        {
            return MBEDTLS_ERR_SSL_WANT_READ;
        }
        if (chunk->empty())
        {
            return 0;
        }
        std::copy(chunk->begin(), chunk->end(), data);
        return static_cast<int>(chunk->size());
    }
    catch (...)
    {
        return MBEDTLS_ERR_NET_RECV_FAILED;
    }
}

} // namespace

struct TlsServerContext::Impl
{
    Impl(const std::string& certificatePem, const std::string& privateKeyPem)
    {
        if (certificatePem.empty() || privateKeyPem.empty())
        {
            throw std::runtime_error("TLS server certificate or private key is empty.");
        }
        mbedtls_pk_init(&Key);
        mbedtls_x509_crt_init(&Certificate);
        mbedtls_ssl_config_init(&Config);

        int result = mbedtls_x509_crt_parse(
            &Certificate,
            reinterpret_cast<const unsigned char*>(certificatePem.c_str()),
            certificatePem.size() + 1U);
        if (result != 0)
        {
            mbedtls_ssl_config_free(&Config);
            mbedtls_x509_crt_free(&Certificate);
            mbedtls_pk_free(&Key);
            throw TlsError("TLS certificate parse failed", result);
        }
        result = mbedtls_pk_parse_key(
            &Key,
            reinterpret_cast<const unsigned char*>(privateKeyPem.c_str()),
            privateKeyPem.size() + 1U,
            nullptr,
            0);
        if (result != 0)
        {
            mbedtls_ssl_config_free(&Config);
            mbedtls_x509_crt_free(&Certificate);
            mbedtls_pk_free(&Key);
            throw TlsError("TLS private key parse failed", result);
        }
        result = mbedtls_ssl_config_defaults(&Config,
                                             MBEDTLS_SSL_IS_SERVER,
                                             MBEDTLS_SSL_TRANSPORT_STREAM,
                                             MBEDTLS_SSL_PRESET_DEFAULT);
        if (result != 0)
        {
            mbedtls_ssl_config_free(&Config);
            mbedtls_x509_crt_free(&Certificate);
            mbedtls_pk_free(&Key);
            throw TlsError("TLS server configuration failed", result);
        }
        result = mbedtls_ssl_conf_own_cert(&Config, &Certificate, &Key);
        if (result != 0)
        {
            mbedtls_ssl_config_free(&Config);
            mbedtls_x509_crt_free(&Certificate);
            mbedtls_pk_free(&Key);
            throw TlsError("TLS own certificate setup failed", result);
        }
        mbedtls_ssl_conf_authmode(&Config, MBEDTLS_SSL_VERIFY_NONE);
        mbedtls_ssl_conf_min_tls_version(&Config, MBEDTLS_SSL_VERSION_TLS1_2);
    }

    ~Impl()
    {
        mbedtls_ssl_config_free(&Config);
        mbedtls_x509_crt_free(&Certificate);
        mbedtls_pk_free(&Key);
    }

    tailgate::crypto::detail::PsaCryptoContext CryptoContext;
    mbedtls_pk_context Key{};
    mbedtls_x509_crt Certificate{};
    mbedtls_ssl_config Config{};
};

struct TlsServerSession::Impl
{
    Impl(TlsServerContext::Impl& ctx, tailgate::base::ByteStream& transport) : Transport(transport)
    {
        mbedtls_ssl_init(&Ssl);
        const int result = mbedtls_ssl_setup(&Ssl, &ctx.Config);
        if (result != 0)
        {
            mbedtls_ssl_free(&Ssl);
            throw TlsError("TLS session setup failed", result);
        }
        mbedtls_ssl_set_bio(&Ssl, &Transport, TlsSend, TlsReceive, nullptr);
    }

    ~Impl()
    {
        mbedtls_ssl_free(&Ssl);
    }

    tailgate::base::ByteStream& Transport;
    mbedtls_ssl_context Ssl{};
};

TlsServerContext::TlsServerContext(const std::string& certificatePem,
                                   const std::string& privateKeyPem)
    : m_impl(std::make_unique<Impl>(certificatePem, privateKeyPem))
{
}

TlsServerContext::~TlsServerContext() = default;

TlsServerSession::TlsServerSession(TlsServerContext& context, tailgate::base::ByteStream& transport)
    : m_impl(std::make_unique<Impl>(context.Native(), transport))
{
}

TlsServerSession::~TlsServerSession() = default;

bool TlsServerSession::Handshake()
{
    while (true)
    {
        const int result = mbedtls_ssl_handshake(&m_impl->Ssl);
        if (result == 0)
        {
            return true;
        }
        if (result == MBEDTLS_ERR_SSL_WANT_READ || result == MBEDTLS_ERR_SSL_WANT_WRITE)
        {
            std::this_thread::sleep_for(TlsRetryPollDelay);
            continue;
        }
        return false;
    }
}

std::size_t TlsServerSession::Read(std::span<std::uint8_t> buffer)
{
    while (!buffer.empty())
    {
        const int result = mbedtls_ssl_read(&m_impl->Ssl, buffer.data(), buffer.size());
        if (result > 0)
        {
            return static_cast<std::size_t>(result);
        }
        if (result == 0 || result == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY)
        {
            return 0;
        }
        if (result == MBEDTLS_ERR_SSL_WANT_READ || result == MBEDTLS_ERR_SSL_WANT_WRITE)
        {
            std::this_thread::sleep_for(TlsRetryPollDelay);
            continue;
        }
        return 0;
    }
    return 0;
}

bool TlsServerSession::WriteAll(std::span<const std::uint8_t> buffer)
{
    std::size_t written = 0;
    while (written < buffer.size())
    {
        const int result = mbedtls_ssl_write(
            &m_impl->Ssl, buffer.data() + written, buffer.size() - written);
        if (result > 0)
        {
            written += static_cast<std::size_t>(result);
            continue;
        }
        if (result == MBEDTLS_ERR_SSL_WANT_READ || result == MBEDTLS_ERR_SSL_WANT_WRITE)
        {
            std::this_thread::sleep_for(TlsRetryPollDelay);
            continue;
        }
        return false;
    }
    return true;
}

bool TlsServerSession::HasBufferedBytes() const noexcept
{
    return mbedtls_ssl_get_bytes_avail(&m_impl->Ssl) != 0 ||
           mbedtls_ssl_check_pending(&m_impl->Ssl) != 0;
}

void TlsServerSession::CloseNotify() noexcept
{
    (void)mbedtls_ssl_close_notify(&m_impl->Ssl);
}

} // namespace tailgate::serve
