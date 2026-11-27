#include "tailgate/ssh/SshCrypto.h"

#include <algorithm>
#include <cstring>
#include <stdexcept>

#include <sodium.h>

#include <tailgate/crypto/Base64.h>

namespace tailgate::ssh
{
namespace
{

void EnsureSodium()
{
    static const bool ok = []()
    {
        if (sodium_init() < 0)
        {
            throw std::runtime_error("libsodium init failed");
        }
        return true;
    }();
    (void)ok;
}

void WriteBe32(std::uint8_t* dst, std::uint32_t value) noexcept
{
    dst[0] = static_cast<std::uint8_t>((value >> 24U) & 0xFFU);
    dst[1] = static_cast<std::uint8_t>((value >> 16U) & 0xFFU);
    dst[2] = static_cast<std::uint8_t>((value >> 8U) & 0xFFU);
    dst[3] = static_cast<std::uint8_t>(value & 0xFFU);
}

std::uint32_t ReadBe32(const std::uint8_t* src) noexcept
{
    return (static_cast<std::uint32_t>(src[0]) << 24U) |
           (static_cast<std::uint32_t>(src[1]) << 16U) |
           (static_cast<std::uint32_t>(src[2]) << 8U) | src[3];
}

std::array<std::uint8_t, 8> SeqNonce64(std::uint32_t sequence) noexcept
{
    std::array<std::uint8_t, 8> nonce{};
    WriteBe32(nonce.data() + 4, sequence);
    return nonce;
}

} // namespace

void SshWriter::WriteU8(std::uint8_t value)
{
    m_bytes.push_back(value);
}

void SshWriter::WriteBool(bool value)
{
    m_bytes.push_back(value ? 1U : 0U);
}

void SshWriter::WriteU32(std::uint32_t value)
{
    std::array<std::uint8_t, 4> buf{};
    WriteBe32(buf.data(), value);
    m_bytes.insert(m_bytes.end(), buf.begin(), buf.end());
}

void SshWriter::WriteString(std::string_view value)
{
    WriteU32(static_cast<std::uint32_t>(value.size()));
    m_bytes.insert(m_bytes.end(), value.begin(), value.end());
}

void SshWriter::WriteString(std::span<const std::uint8_t> value)
{
    WriteU32(static_cast<std::uint32_t>(value.size()));
    m_bytes.insert(m_bytes.end(), value.begin(), value.end());
}

void SshWriter::WriteMpint(std::span<const std::uint8_t> unsignedBigEndian)
{
    std::size_t firstNonZero = 0;
    while (firstNonZero < unsignedBigEndian.size() && unsignedBigEndian[firstNonZero] == 0)
    {
        ++firstNonZero;
    }
    if (firstNonZero == unsignedBigEndian.size())
    {
        WriteU32(0);
        return;
    }
    const auto trimmed = unsignedBigEndian.subspan(firstNonZero);
    const bool needsLeadingZero = (trimmed[0] & 0x80U) != 0;
    WriteU32(static_cast<std::uint32_t>(trimmed.size() + (needsLeadingZero ? 1U : 0U)));
    if (needsLeadingZero)
    {
        m_bytes.push_back(0x00);
    }
    m_bytes.insert(m_bytes.end(), trimmed.begin(), trimmed.end());
}

void SshWriter::WriteNameList(std::span<const std::string_view> names)
{
    std::string joined;
    for (std::size_t index = 0; index < names.size(); ++index)
    {
        if (index > 0)
        {
            joined.push_back(',');
        }
        joined.append(names[index]);
    }
    WriteString(joined);
}

bool SshReader::ReadU8(std::uint8_t& out) noexcept
{
    if (Remaining() < 1)
    {
        return false;
    }
    out = m_data[m_offset++];
    return true;
}

bool SshReader::ReadBool(bool& out) noexcept
{
    std::uint8_t value = 0;
    if (!ReadU8(value))
    {
        return false;
    }
    out = value != 0;
    return true;
}

bool SshReader::ReadU32(std::uint32_t& out) noexcept
{
    if (Remaining() < 4)
    {
        return false;
    }
    out = ReadBe32(m_data.data() + m_offset);
    m_offset += 4;
    return true;
}

bool SshReader::ReadString(std::string& out)
{
    std::uint32_t len = 0;
    if (!ReadU32(len) || Remaining() < len)
    {
        return false;
    }
    out.assign(reinterpret_cast<const char*>(m_data.data() + m_offset), len);
    m_offset += len;
    return true;
}

bool SshReader::ReadBytes(std::vector<std::uint8_t>& out)
{
    std::uint32_t len = 0;
    if (!ReadU32(len) || Remaining() < len)
    {
        return false;
    }
    out.assign(m_data.begin() + static_cast<std::ptrdiff_t>(m_offset),
               m_data.begin() + static_cast<std::ptrdiff_t>(m_offset + len));
    m_offset += len;
    return true;
}

bool SshReader::ReadNameList(std::vector<std::string>& out)
{
    std::string raw;
    if (!ReadString(raw))
    {
        return false;
    }
    out.clear();
    std::size_t cursor = 0;
    while (cursor < raw.size())
    {
        const std::size_t comma = raw.find(',', cursor);
        if (comma == std::string::npos)
        {
            out.push_back(raw.substr(cursor));
            break;
        }
        out.push_back(raw.substr(cursor, comma - cursor));
        cursor = comma + 1;
    }
    return true;
}

Ed25519HostKey Ed25519HostKey::Generate()
{
    EnsureSodium();
    SeedBytes seed{};
    randombytes_buf(seed.data(), seed.size());
    return FromSeed(seed);
}

Ed25519HostKey Ed25519HostKey::FromSeed(const SeedBytes& seed)
{
    EnsureSodium();
    Ed25519HostKey key;
    key.m_seed = seed;
    if (crypto_sign_ed25519_seed_keypair(
            key.m_publicKey.data(), key.m_secretKey.data(), key.m_seed.data()) != 0)
    {
        throw std::runtime_error("failed to derive ed25519 host key");
    }
    return key;
}

std::vector<std::uint8_t> Ed25519HostKey::PublicKeyBlob() const
{
    SshWriter writer;
    writer.WriteString("ssh-ed25519");
    writer.WriteString(m_publicKey);
    return std::move(writer).Take();
}

std::string Ed25519HostKey::AuthorizedKeyLine() const
{
    return "ssh-ed25519 " + tailgate::crypto::Base64Encode(PublicKeyBlob());
}

std::vector<std::uint8_t>
Ed25519HostKey::SignSshBlob(std::span<const std::uint8_t> message) const
{
    EnsureSodium();
    std::array<std::uint8_t, crypto_sign_ed25519_BYTES> sig{};
    unsigned long long sigLen = 0;
    if (crypto_sign_ed25519_detached(
            sig.data(), &sigLen, message.data(), message.size(), m_secretKey.data()) != 0 ||
        sigLen != sig.size())
    {
        throw std::runtime_error("ed25519 signing failed");
    }
    SshWriter writer;
    writer.WriteString("ssh-ed25519");
    writer.WriteString(sig);
    return std::move(writer).Take();
}

bool Ed25519HostKey::VerifySshBlob(std::span<const std::uint8_t> publicKeyBlob,
                                   std::span<const std::uint8_t> message,
                                   std::span<const std::uint8_t> signatureBlob)
{
    EnsureSodium();
    SshReader pubReader(publicKeyBlob);
    std::string alg;
    std::vector<std::uint8_t> pk;
    if (!pubReader.ReadString(alg) || !pubReader.ReadBytes(pk) || alg != "ssh-ed25519" ||
        pk.size() != crypto_sign_ed25519_PUBLICKEYBYTES)
    {
        return false;
    }
    SshReader sigReader(signatureBlob);
    std::string sigAlg;
    std::vector<std::uint8_t> sig;
    if (!sigReader.ReadString(sigAlg) || !sigReader.ReadBytes(sig) || sigAlg != "ssh-ed25519" ||
        sig.size() != crypto_sign_ed25519_BYTES)
    {
        return false;
    }
    return crypto_sign_ed25519_verify_detached(
               sig.data(), message.data(), message.size(), pk.data()) == 0;
}

std::array<std::uint8_t, 32> Sha256(std::span<const std::uint8_t> input)
{
    EnsureSodium();
    std::array<std::uint8_t, crypto_hash_sha256_BYTES> digest{};
    crypto_hash_sha256(digest.data(), input.data(), input.size());
    return digest;
}

Curve25519KexPair GenerateCurve25519KexPair()
{
    EnsureSodium();
    Curve25519KexPair pair;
    randombytes_buf(pair.PrivateKey.data(), pair.PrivateKey.size());
    if (crypto_scalarmult_curve25519_base(pair.PublicKey.data(), pair.PrivateKey.data()) != 0)
    {
        throw std::runtime_error("curve25519 base multiplication failed");
    }
    return pair;
}

std::optional<std::array<std::uint8_t, 32>>
ComputeCurve25519Shared(const std::array<std::uint8_t, 32>& privateKey,
                        std::span<const std::uint8_t> peerPublicKey)
{
    EnsureSodium();
    if (peerPublicKey.size() != 32)
    {
        return std::nullopt;
    }
    std::array<std::uint8_t, 32> shared{};
    if (crypto_scalarmult_curve25519(
            shared.data(), privateKey.data(), peerPublicKey.data()) != 0 ||
        sodium_is_zero(shared.data(), shared.size()) != 0)
    {
        return std::nullopt;
    }
    return shared;
}

std::array<std::uint8_t, 32>
ComputeSshExchangeHash(std::string_view clientBanner,
                       std::string_view serverBanner,
                       std::span<const std::uint8_t> clientKexInit,
                       std::span<const std::uint8_t> serverKexInit,
                       std::span<const std::uint8_t> serverHostKeyBlob,
                       std::span<const std::uint8_t> clientEphemeralPub,
                       std::span<const std::uint8_t> serverEphemeralPub,
                       std::span<const std::uint8_t> sharedSecret)
{
    SshWriter writer;
    writer.WriteString(clientBanner);
    writer.WriteString(serverBanner);
    writer.WriteString(clientKexInit);
    writer.WriteString(serverKexInit);
    writer.WriteString(serverHostKeyBlob);
    writer.WriteString(clientEphemeralPub);
    writer.WriteString(serverEphemeralPub);
    writer.WriteMpint(sharedSecret);
    return Sha256(writer.Data());
}

std::vector<std::uint8_t> DeriveSshKey(std::span<const std::uint8_t> sharedSecret,
                                       std::span<const std::uint8_t> exchangeHash,
                                       char letter,
                                       std::span<const std::uint8_t> sessionId,
                                       std::size_t keyLength)
{
    SshWriter prefixWriter;
    prefixWriter.WriteMpint(sharedSecret);
    const std::vector<std::uint8_t> encodedK = std::move(prefixWriter).Take();

    std::vector<std::uint8_t> derived;
    while (derived.size() < keyLength)
    {
        std::vector<std::uint8_t> input = encodedK;
        input.insert(input.end(), exchangeHash.begin(), exchangeHash.end());
        if (derived.empty())
        {
            input.push_back(static_cast<std::uint8_t>(letter));
            input.insert(input.end(), sessionId.begin(), sessionId.end());
        }
        else
        {
            input.insert(input.end(), derived.begin(), derived.end());
        }
        const auto block = Sha256(input);
        derived.insert(derived.end(), block.begin(), block.end());
    }
    derived.resize(keyLength);
    return derived;
}

void OpenSshChaCha20Poly1305Cipher::ResetKeys(std::span<const std::uint8_t> key64,
                                              std::uint32_t initialSequence)
{
    if (key64.size() != 64)
    {
        throw std::invalid_argument("chacha20-poly1305 requires 64-byte key material");
    }
    EnsureSodium();
    std::copy_n(key64.begin(), 32, m_mainKey.begin());
    std::copy_n(key64.begin() + 32, 32, m_headerKey.begin());
    m_sequence = initialSequence;
    m_active = true;
}

std::vector<std::uint8_t>
OpenSshChaCha20Poly1305Cipher::SealPacket(std::span<const std::uint8_t> payload)
{
    EnsureSodium();
    if (!m_active)
    {
        throw std::logic_error("cipher keys are not initialized");
    }
    // RFC 4253 / PROTOCOL.chacha20poly1305: (1 + payload.size() + pad) multiple of 8, pad >= 4.
    std::size_t padLen = 8U - ((1U + payload.size()) % 8U);
    if (padLen < 4U)
    {
        padLen += 8U;
    }
    const std::uint32_t packetLen = static_cast<std::uint32_t>(1U + payload.size() + padLen);
    std::vector<std::uint8_t> plainBody(packetLen, 0);
    plainBody[0] = static_cast<std::uint8_t>(padLen);
    std::copy(payload.begin(), payload.end(), plainBody.begin() + 1);
    randombytes_buf(plainBody.data() + 1 + payload.size(), padLen);

    std::array<std::uint8_t, 4> plainLen{};
    WriteBe32(plainLen.data(), packetLen);

    const auto nonce = SeqNonce64(m_sequence++);
    std::array<std::uint8_t, 64> polyBlock{};
    crypto_stream_chacha20_xor_ic(
        polyBlock.data(), polyBlock.data(), polyBlock.size(), nonce.data(), 0, m_mainKey.data());

    std::vector<std::uint8_t> out(4U + packetLen + crypto_onetimeauth_poly1305_BYTES, 0);
    crypto_stream_chacha20_xor_ic(
        out.data(), plainLen.data(), plainLen.size(), nonce.data(), 0, m_headerKey.data());
    crypto_stream_chacha20_xor_ic(
        out.data() + 4, plainBody.data(), plainBody.size(), nonce.data(), 1, m_mainKey.data());

    crypto_onetimeauth_poly1305(
        out.data() + 4 + packetLen, out.data(), 4U + packetLen, polyBlock.data());
    sodium_memzero(polyBlock.data(), polyBlock.size());
    return out;
}

OpenSshChaCha20Poly1305Cipher::OpenResult
OpenSshChaCha20Poly1305Cipher::OpenPacket(std::span<const std::uint8_t> ciphertext)
{
    EnsureSodium();
    if (!m_active)
    {
        throw std::logic_error("cipher keys are not initialized");
    }
    if (ciphertext.size() < 4U)
    {
        return OpenResult{.Status = OpenStatus::NeedsMore, .Payload = {}, .ConsumedBytes = 0};
    }
    const auto nonce = SeqNonce64(m_sequence);
    std::array<std::uint8_t, 4> plainLenBytes{};
    crypto_stream_chacha20_xor_ic(plainLenBytes.data(),
                                  ciphertext.data(),
                                  plainLenBytes.size(),
                                  nonce.data(),
                                  0,
                                  m_headerKey.data());
    const std::uint32_t packetLen = ReadBe32(plainLenBytes.data());
    constexpr std::uint32_t MaxSshPacketLen = 256U * 1024U;
    if (packetLen < 4U || packetLen > MaxSshPacketLen)
    {
        return OpenResult{.Status = OpenStatus::InvalidPacket, .Payload = {}, .ConsumedBytes = 0};
    }
    const std::size_t totalBytes = 4U + packetLen + crypto_onetimeauth_poly1305_BYTES;
    if (ciphertext.size() < totalBytes)
    {
        return OpenResult{.Status = OpenStatus::NeedsMore, .Payload = {}, .ConsumedBytes = 0};
    }

    std::array<std::uint8_t, 64> polyBlock{};
    crypto_stream_chacha20_xor_ic(
        polyBlock.data(), polyBlock.data(), polyBlock.size(), nonce.data(), 0, m_mainKey.data());

    std::array<std::uint8_t, crypto_onetimeauth_poly1305_BYTES> expectedTag{};
    crypto_onetimeauth_poly1305(
        expectedTag.data(), ciphertext.data(), 4U + packetLen, polyBlock.data());
    sodium_memzero(polyBlock.data(), polyBlock.size());
    if (sodium_memcmp(expectedTag.data(),
                      ciphertext.data() + 4U + packetLen,
                      crypto_onetimeauth_poly1305_BYTES) != 0)
    {
        return OpenResult{.Status = OpenStatus::InvalidMac, .Payload = {}, .ConsumedBytes = 0};
    }

    std::vector<std::uint8_t> plainBody(packetLen, 0);
    crypto_stream_chacha20_xor_ic(plainBody.data(),
                                  ciphertext.data() + 4U,
                                  plainBody.size(),
                                  nonce.data(),
                                  1,
                                  m_mainKey.data());
    ++m_sequence;
    const std::size_t padLen = plainBody[0];
    if (padLen < 4U || padLen >= packetLen)
    {
        return OpenResult{.Status = OpenStatus::InvalidPacket, .Payload = {}, .ConsumedBytes = 0};
    }
    const std::size_t payloadLen = packetLen - 1U - padLen;
    return OpenResult{
        .Status = OpenStatus::Complete,
        .Payload = std::vector<std::uint8_t>(plainBody.begin() + 1,
                                             plainBody.begin() + 1 + payloadLen),
        .ConsumedBytes = totalBytes,
    };
}

} // namespace tailgate::ssh
