#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace tailgate::ssh
{

class SshWriter final
{
public:
    void WriteU8(std::uint8_t value);
    void WriteBool(bool value);
    void WriteU32(std::uint32_t value);
    void WriteString(std::string_view value);
    void WriteString(std::span<const std::uint8_t> value);
    void WriteMpint(std::span<const std::uint8_t> unsignedBigEndian);
    void WriteNameList(std::span<const std::string_view> names);

    [[nodiscard]] const std::vector<std::uint8_t>& Data() const noexcept
    {
        return m_bytes;
    }

    [[nodiscard]] std::vector<std::uint8_t> Take() && noexcept
    {
        return std::move(m_bytes);
    }

private:
    std::vector<std::uint8_t> m_bytes;
};

class SshReader final
{
public:
    explicit SshReader(std::span<const std::uint8_t> data) noexcept : m_data(data)
    {
    }

    [[nodiscard]] bool ReadU8(std::uint8_t& out) noexcept;
    [[nodiscard]] bool ReadBool(bool& out) noexcept;
    [[nodiscard]] bool ReadU32(std::uint32_t& out) noexcept;
    [[nodiscard]] bool ReadString(std::string& out);
    [[nodiscard]] bool ReadBytes(std::vector<std::uint8_t>& out);
    [[nodiscard]] bool ReadNameList(std::vector<std::string>& out);

    [[nodiscard]] std::size_t Remaining() const noexcept
    {
        return m_data.size() - m_offset;
    }

private:
    std::span<const std::uint8_t> m_data;
    std::size_t m_offset = 0;
};

class Ed25519HostKey final
{
public:
    using SeedBytes = std::array<std::uint8_t, 32>;
    using PublicBytes = std::array<std::uint8_t, 32>;
    using SecretBytes = std::array<std::uint8_t, 64>;

    [[nodiscard]] static Ed25519HostKey Generate();
    [[nodiscard]] static Ed25519HostKey FromSeed(const SeedBytes& seed);

    [[nodiscard]] const SeedBytes& Seed() const noexcept
    {
        return m_seed;
    }
    [[nodiscard]] const PublicBytes& PublicKey() const noexcept
    {
        return m_publicKey;
    }
    [[nodiscard]] std::vector<std::uint8_t> PublicKeyBlob() const;
    [[nodiscard]] std::string AuthorizedKeyLine() const;
    [[nodiscard]] std::vector<std::uint8_t> SignSshBlob(std::span<const std::uint8_t> message) const;
    [[nodiscard]] static bool VerifySshBlob(std::span<const std::uint8_t> publicKeyBlob,
                                            std::span<const std::uint8_t> message,
                                            std::span<const std::uint8_t> signatureBlob);

private:
    SeedBytes m_seed{};
    PublicBytes m_publicKey{};
    SecretBytes m_secretKey{};
};

[[nodiscard]] std::array<std::uint8_t, 32> Sha256(std::span<const std::uint8_t> input);

struct Curve25519KexPair
{
    std::array<std::uint8_t, 32> PrivateKey{};
    std::array<std::uint8_t, 32> PublicKey{};
};

[[nodiscard]] Curve25519KexPair GenerateCurve25519KexPair();
[[nodiscard]] std::optional<std::array<std::uint8_t, 32>>
ComputeCurve25519Shared(const std::array<std::uint8_t, 32>& privateKey,
                        std::span<const std::uint8_t> peerPublicKey);

[[nodiscard]] std::array<std::uint8_t, 32>
ComputeSshExchangeHash(std::string_view clientBanner,
                       std::string_view serverBanner,
                       std::span<const std::uint8_t> clientKexInit,
                       std::span<const std::uint8_t> serverKexInit,
                       std::span<const std::uint8_t> serverHostKeyBlob,
                       std::span<const std::uint8_t> clientEphemeralPub,
                       std::span<const std::uint8_t> serverEphemeralPub,
                       std::span<const std::uint8_t> sharedSecret);

[[nodiscard]] std::vector<std::uint8_t>
DeriveSshKey(std::span<const std::uint8_t> sharedSecret,
             std::span<const std::uint8_t> exchangeHash,
             char letter,
             std::span<const std::uint8_t> sessionId,
             std::size_t keyLength);

// Implements OpenSSH chacha20-poly1305@openssh.com per-direction packet cipher.
class OpenSshChaCha20Poly1305Cipher final
{
public:
    void ResetKeys(std::span<const std::uint8_t> key64, std::uint32_t initialSequence = 0);
    [[nodiscard]] bool Active() const noexcept
    {
        return m_active;
    }

    [[nodiscard]] std::vector<std::uint8_t>
    SealPacket(std::span<const std::uint8_t> payload);

    enum class OpenStatus
    {
        Complete,
        NeedsMore,
        InvalidMac,
        InvalidPacket,
    };

    struct OpenResult
    {
        OpenStatus Status = OpenStatus::NeedsMore;
        std::vector<std::uint8_t> Payload;
        std::size_t ConsumedBytes = 0;
    };

    [[nodiscard]] OpenResult OpenPacket(std::span<const std::uint8_t> ciphertext);

private:
    bool m_active = false;
    std::array<std::uint8_t, 32> m_mainKey{};
    std::array<std::uint8_t, 32> m_headerKey{};
    std::uint32_t m_sequence = 0;
};

} // namespace tailgate::ssh
