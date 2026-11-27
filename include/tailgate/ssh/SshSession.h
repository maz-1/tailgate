#pragma once

#include <cstdint>
#include <functional>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include <tailgate/ssh/SshCrypto.h>

namespace tailgate::ssh
{

struct SshPtySpec
{
    std::string Term = "xterm-256color";
    std::uint32_t Columns = 80;
    std::uint32_t Rows = 24;
    std::uint32_t PixelWidth = 0;
    std::uint32_t PixelHeight = 0;
};

struct SshSessionRequest
{
    bool IsExec = false;
    std::string Command;
    std::optional<SshPtySpec> Pty;
    std::vector<std::pair<std::string, std::string>> Env;
};

struct SshAuthDecision
{
    bool Allowed = false;
    std::string BannerMessage;
};

struct SshServerCallbacks
{
    std::function<SshAuthDecision(std::string_view username)> AuthorizeUser;
    std::function<bool(const SshSessionRequest& request)> StartSession;
    std::function<void(std::span<const std::uint8_t> data)> OnChannelInput;
    std::function<void(std::uint32_t cols, std::uint32_t rows)> OnWindowChange;
    std::function<void()> OnChannelEof;
};

// Pure byte-stream SSHv2 server state machine (Curve25519 + Ed25519 + chacha20-poly1305@openssh.com).
class SshServerSession final
{
public:
    static inline constexpr std::string_view ServerBanner = "SSH-2.0-Tailgate_1.0";

    SshServerSession(const Ed25519HostKey& hostKey, SshServerCallbacks callbacks);

    [[nodiscard]] std::vector<std::uint8_t> InitialBanner();
    [[nodiscard]] bool Feed(std::span<const std::uint8_t> bytes);
    [[nodiscard]] std::vector<std::uint8_t> TakeOutput();

    void SendChannelData(std::span<const std::uint8_t> data);
    void SendExitStatus(std::uint32_t exitCode);
    void SendChannelEofAndClose();
    void SendDisconnect(std::uint32_t reasonCode, std::string_view description);

    [[nodiscard]] bool Closed() const noexcept
    {
        return m_closed;
    }
    [[nodiscard]] bool ChannelOpen() const noexcept
    {
        return m_channelOpen;
    }
    [[nodiscard]] const std::string& AuthenticatedUser() const noexcept
    {
        return m_authenticatedUser;
    }
    [[nodiscard]] const std::optional<SshPtySpec>& Pty() const noexcept
    {
        return m_pendingSession.Pty;
    }

private:
    enum class State
    {
        AwaitClientBanner,
        AwaitKexInit,
        AwaitEcdhInit,
        AwaitNewKeys,
        Encrypted,
    };

    void QueueUnencryptedPacket(std::span<const std::uint8_t> payload);
    void QueueEncryptedPacket(std::span<const std::uint8_t> payload);
    void QueuePacket(std::span<const std::uint8_t> payload);
    void QueueServerKexInit();
    void HandlePacket(std::span<const std::uint8_t> payload);
    void HandleEncryptedMessage(std::uint8_t msgType, SshReader& reader);

    const Ed25519HostKey& m_hostKey;
    SshServerCallbacks m_callbacks;
    State m_state = State::AwaitClientBanner;
    std::vector<std::uint8_t> m_inBuf;
    std::vector<std::uint8_t> m_outBuf;

    std::string m_clientBanner;
    std::vector<std::uint8_t> m_clientKexInit;
    std::vector<std::uint8_t> m_serverKexInit;
    std::array<std::uint8_t, 32> m_sessionId{};
    bool m_hasSessionId = false;

    std::vector<std::uint8_t> m_pendingC2sKey;
    std::vector<std::uint8_t> m_pendingS2cKey;
    OpenSshChaCha20Poly1305Cipher m_c2sCipher;
    OpenSshChaCha20Poly1305Cipher m_s2cCipher;
    std::uint32_t m_rxSeq = 0;
    std::uint32_t m_txSeq = 0;

    bool m_userauthServiceAccepted = false;
    bool m_authenticated = false;
    std::string m_authenticatedUser;
    bool m_channelOpen = false;
    bool m_sessionStarted = false;
    bool m_closed = false;
    std::uint32_t m_clientChannelId = 0;
    std::uint32_t m_serverChannelId = 0;
    SshSessionRequest m_pendingSession;
};

} // namespace tailgate::ssh
