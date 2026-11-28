#pragma once

#include <cstdint>
#include <memory>
#include <span>
#include <string>

#include <tailgate/base/ByteStream.h>

namespace tailgate::serve
{

class TlsServerContext final
{
public:
    TlsServerContext(const std::string& certificatePem, const std::string& privateKeyPem);
    ~TlsServerContext();

    TlsServerContext(const TlsServerContext&) = delete;
    TlsServerContext& operator=(const TlsServerContext&) = delete;

    struct Impl;
    [[nodiscard]] Impl& Native() noexcept
    {
        return *m_impl;
    }

private:
    std::unique_ptr<Impl> m_impl;
};

class TlsServerSession final
{
public:
    TlsServerSession(TlsServerContext& context, tailgate::base::ByteStream& transport);
    ~TlsServerSession();

    TlsServerSession(const TlsServerSession&) = delete;
    TlsServerSession& operator=(const TlsServerSession&) = delete;

    [[nodiscard]] bool Handshake();
    [[nodiscard]] std::size_t Read(std::span<std::uint8_t> buffer);
    [[nodiscard]] bool WriteAll(std::span<const std::uint8_t> buffer);
    [[nodiscard]] bool HasBufferedBytes() const noexcept;
    void CloseNotify() noexcept;

private:
    struct Impl;
    std::unique_ptr<Impl> m_impl;
};

} // namespace tailgate::serve
