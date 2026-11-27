#include "tailgate/ssh/SshSession.h"

#include <algorithm>
#include <array>
#include <cstring>

#include <sodium.h>

namespace tailgate::ssh
{
namespace
{

constexpr std::uint8_t MsgDisconnect = 1;
constexpr std::uint8_t MsgIgnore = 2;
constexpr std::uint8_t MsgUnimplemented = 3;
constexpr std::uint8_t MsgDebug = 4;
constexpr std::uint8_t MsgServiceRequest = 5;
constexpr std::uint8_t MsgServiceAccept = 6;
constexpr std::uint8_t MsgKexInit = 20;
constexpr std::uint8_t MsgNewKeys = 21;
constexpr std::uint8_t MsgKexEcdhInit = 30;
constexpr std::uint8_t MsgKexEcdhReply = 31;
constexpr std::uint8_t MsgUserauthRequest = 50;
constexpr std::uint8_t MsgUserauthFailure = 51;
constexpr std::uint8_t MsgUserauthSuccess = 52;
constexpr std::uint8_t MsgUserauthBanner = 53;
constexpr std::uint8_t MsgChannelOpen = 90;
constexpr std::uint8_t MsgChannelOpenConfirm = 91;
constexpr std::uint8_t MsgChannelOpenFailure = 92;
constexpr std::uint8_t MsgChannelWindowAdjust = 93;
constexpr std::uint8_t MsgChannelData = 94;
constexpr std::uint8_t MsgChannelEof = 96;
constexpr std::uint8_t MsgChannelClose = 97;
constexpr std::uint8_t MsgChannelRequest = 98;
constexpr std::uint8_t MsgChannelSuccess = 99;
constexpr std::uint8_t MsgChannelFailure = 100;

constexpr std::uint32_t InitialWindowSize = 2U * 1024U * 1024U;
constexpr std::uint32_t MaxChannelPacketSize = 32768U;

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

} // namespace

SshServerSession::SshServerSession(const Ed25519HostKey& hostKey, SshServerCallbacks callbacks)
    : m_hostKey(hostKey), m_callbacks(std::move(callbacks))
{
}

std::vector<std::uint8_t> SshServerSession::InitialBanner()
{
    const std::string banner = std::string(ServerBanner) + "\r\n";
    QueueServerKexInit();
    std::vector<std::uint8_t> result(banner.begin(), banner.end());
    result.insert(result.end(), m_outBuf.begin(), m_outBuf.end());
    m_outBuf.clear();
    return result;
}

std::vector<std::uint8_t> SshServerSession::TakeOutput()
{
    std::vector<std::uint8_t> out = std::move(m_outBuf);
    m_outBuf.clear();
    return out;
}

void SshServerSession::QueueUnencryptedPacket(std::span<const std::uint8_t> payload)
{
    std::size_t padLen = 8U - ((4U + 1U + payload.size()) % 8U);
    if (padLen < 4U)
    {
        padLen += 8U;
    }
    const std::uint32_t packetLen = static_cast<std::uint32_t>(1U + payload.size() + padLen);
    std::vector<std::uint8_t> packet(4U + packetLen, 0);
    WriteBe32(packet.data(), packetLen);
    packet[4] = static_cast<std::uint8_t>(padLen);
    std::copy(payload.begin(), payload.end(), packet.begin() + 5);
    randombytes_buf(packet.data() + 5 + payload.size(), padLen);
    m_outBuf.insert(m_outBuf.end(), packet.begin(), packet.end());
    ++m_txSeq;
}

void SshServerSession::QueueEncryptedPacket(std::span<const std::uint8_t> payload)
{
    const std::vector<std::uint8_t> sealed = m_s2cCipher.SealPacket(payload);
    m_outBuf.insert(m_outBuf.end(), sealed.begin(), sealed.end());
    ++m_txSeq;
}

void SshServerSession::QueuePacket(std::span<const std::uint8_t> payload)
{
    if (m_s2cCipher.Active())
    {
        QueueEncryptedPacket(payload);
    }
    else
    {
        QueueUnencryptedPacket(payload);
    }
}

void SshServerSession::QueueServerKexInit()
{
    SshWriter writer;
    writer.WriteU8(MsgKexInit);
    std::array<std::uint8_t, 16> cookie{};
    randombytes_buf(cookie.data(), cookie.size());
    for (std::uint8_t b : cookie)
    {
        writer.WriteU8(b);
    }
    const std::array<std::string_view, 2> kex{"curve25519-sha256", "curve25519-sha256@libssh.org"};
    const std::array<std::string_view, 1> hostKeyAlgs{"ssh-ed25519"};
    const std::array<std::string_view, 1> ciphers{"chacha20-poly1305@openssh.com"};
    const std::array<std::string_view, 1> macs{"hmac-sha2-256"};
    const std::array<std::string_view, 1> comp{"none"};
    const std::array<std::string_view, 0> langs{};
    writer.WriteNameList(kex);
    writer.WriteNameList(hostKeyAlgs);
    writer.WriteNameList(ciphers);
    writer.WriteNameList(ciphers);
    writer.WriteNameList(macs);
    writer.WriteNameList(macs);
    writer.WriteNameList(comp);
    writer.WriteNameList(comp);
    writer.WriteNameList(langs);
    writer.WriteNameList(langs);
    writer.WriteBool(false);
    writer.WriteU32(0);
    m_serverKexInit = std::move(writer).Take();
    QueueUnencryptedPacket(m_serverKexInit);
}

bool SshServerSession::Feed(std::span<const std::uint8_t> bytes)
{
    if (m_closed)
    {
        return false;
    }
    m_inBuf.insert(m_inBuf.end(), bytes.begin(), bytes.end());

    while (!m_closed)
    {
        if (m_state == State::AwaitClientBanner)
        {
            const std::string_view view(reinterpret_cast<const char*>(m_inBuf.data()),
                                        m_inBuf.size());
            const std::size_t lf = view.find('\n');
            if (lf == std::string_view::npos)
            {
                if (m_inBuf.size() > 512)
                {
                    m_closed = true;
                    return false;
                }
                break;
            }
            std::string_view line = view.substr(0, lf);
            if (!line.empty() && line.back() == '\r')
            {
                line.remove_suffix(1);
            }
            if (!line.starts_with("SSH-2.0-"))
            {
                m_closed = true;
                return false;
            }
            m_clientBanner = std::string(line);
            m_inBuf.erase(m_inBuf.begin(), m_inBuf.begin() + static_cast<std::ptrdiff_t>(lf + 1));
            m_state = State::AwaitKexInit;
            continue;
        }

        if (m_c2sCipher.Active())
        {
            const auto opened = m_c2sCipher.OpenPacket(m_inBuf);
            if (opened.Status == OpenSshChaCha20Poly1305Cipher::OpenStatus::NeedsMore)
            {
                break;
            }
            if (opened.Status != OpenSshChaCha20Poly1305Cipher::OpenStatus::Complete)
            {
                SendDisconnect(2, "protocol error");
                m_closed = true;
                return false;
            }
            ++m_rxSeq;
            m_inBuf.erase(m_inBuf.begin(),
                          m_inBuf.begin() + static_cast<std::ptrdiff_t>(opened.ConsumedBytes));
            HandlePacket(opened.Payload);
            continue;
        }

        if (m_inBuf.size() < 5U)
        {
            break;
        }
        const std::uint32_t packetLen = ReadBe32(m_inBuf.data());
        constexpr std::uint32_t MaxUnencPacketLen = 65536U;
        if (packetLen < 2U || packetLen > MaxUnencPacketLen)
        {
            m_closed = true;
            return false;
        }
        if (m_inBuf.size() < 4U + packetLen)
        {
            break;
        }
        const std::size_t padLen = m_inBuf[4];
        if (padLen < 4U || 1U + padLen > packetLen)
        {
            m_closed = true;
            return false;
        }
        const std::size_t payloadLen = packetLen - 1U - padLen;
        std::vector<std::uint8_t> payload(
            m_inBuf.begin() + 5, m_inBuf.begin() + static_cast<std::ptrdiff_t>(5 + payloadLen));
        ++m_rxSeq;
        m_inBuf.erase(m_inBuf.begin(),
                      m_inBuf.begin() + static_cast<std::ptrdiff_t>(4U + packetLen));
        HandlePacket(payload);
    }
    return !m_closed;
}

void SshServerSession::HandlePacket(std::span<const std::uint8_t> payload)
{
    if (payload.empty())
    {
        return;
    }
    const std::uint8_t msgType = payload[0];
    if (msgType == MsgIgnore || msgType == MsgDebug)
    {
        return;
    }
    if (msgType == MsgDisconnect)
    {
        m_closed = true;
        return;
    }

    if (m_state == State::AwaitKexInit)
    {
        if (msgType != MsgKexInit)
        {
            m_closed = true;
            return;
        }
        m_clientKexInit.assign(payload.begin(), payload.end());
        m_state = State::AwaitEcdhInit;
        return;
    }

    if (m_state == State::AwaitEcdhInit)
    {
        if (msgType != MsgKexEcdhInit)
        {
            m_closed = true;
            return;
        }
        SshReader reader(payload.subspan(1));
        std::vector<std::uint8_t> clientPub;
        if (!reader.ReadBytes(clientPub))
        {
            m_closed = true;
            return;
        }
        const Curve25519KexPair serverKex = GenerateCurve25519KexPair();
        const auto shared = ComputeCurve25519Shared(serverKex.PrivateKey, clientPub);
        if (!shared)
        {
            m_closed = true;
            return;
        }
        const std::vector<std::uint8_t> hostKeyBlob = m_hostKey.PublicKeyBlob();
        const auto exchangeHash = ComputeSshExchangeHash(m_clientBanner,
                                                         ServerBanner,
                                                         m_clientKexInit,
                                                         m_serverKexInit,
                                                         hostKeyBlob,
                                                         clientPub,
                                                         serverKex.PublicKey,
                                                         *shared);
        if (!m_hasSessionId)
        {
            m_sessionId = exchangeHash;
            m_hasSessionId = true;
        }
        const std::vector<std::uint8_t> signature = m_hostKey.SignSshBlob(exchangeHash);

        SshWriter reply;
        reply.WriteU8(MsgKexEcdhReply);
        reply.WriteString(hostKeyBlob);
        reply.WriteString(serverKex.PublicKey);
        reply.WriteString(signature);
        QueueUnencryptedPacket(reply.Data());

        m_pendingC2sKey = DeriveSshKey(*shared, exchangeHash, 'C', m_sessionId, 64);
        m_pendingS2cKey = DeriveSshKey(*shared, exchangeHash, 'D', m_sessionId, 64);

        const std::array<std::uint8_t, 1> newKeys{MsgNewKeys};
        QueueUnencryptedPacket(newKeys);
        m_s2cCipher.ResetKeys(m_pendingS2cKey, m_txSeq);
        m_state = State::AwaitNewKeys;
        return;
    }

    if (m_state == State::AwaitNewKeys)
    {
        if (msgType != MsgNewKeys)
        {
            m_closed = true;
            return;
        }
        m_c2sCipher.ResetKeys(m_pendingC2sKey, m_rxSeq);
        m_pendingC2sKey.clear();
        m_pendingS2cKey.clear();
        m_state = State::Encrypted;
        return;
    }

    SshReader reader(payload.subspan(1));
    HandleEncryptedMessage(msgType, reader);
}

void SshServerSession::HandleEncryptedMessage(std::uint8_t msgType, SshReader& reader)
{
    if (msgType == MsgServiceRequest)
    {
        std::string service;
        if (!reader.ReadString(service) || service != "ssh-userauth")
        {
            SendDisconnect(7, "unsupported service");
            m_closed = true;
            return;
        }
        m_userauthServiceAccepted = true;
        SshWriter accept;
        accept.WriteU8(MsgServiceAccept);
        accept.WriteString("ssh-userauth");
        QueuePacket(accept.Data());
        return;
    }

    if (msgType == MsgUserauthRequest)
    {
        if (!m_userauthServiceAccepted)
        {
            m_closed = true;
            return;
        }
        std::string user, service, method;
        if (!reader.ReadString(user) || !reader.ReadString(service) || !reader.ReadString(method) ||
            service != "ssh-connection")
        {
            m_closed = true;
            return;
        }
        if (method == "none" || method == "publickey")
        {
            const SshAuthDecision decision =
                m_callbacks.AuthorizeUser ? m_callbacks.AuthorizeUser(user) : SshAuthDecision{};
            if (!decision.BannerMessage.empty())
            {
                SshWriter banner;
                banner.WriteU8(MsgUserauthBanner);
                banner.WriteString(decision.BannerMessage + "\r\n");
                banner.WriteString("en");
                QueuePacket(banner.Data());
            }
            if (decision.Allowed)
            {
                m_authenticated = true;
                m_authenticatedUser = user;
                const std::array<std::uint8_t, 1> success{MsgUserauthSuccess};
                QueuePacket(success);
                return;
            }
        }
        SshWriter failure;
        failure.WriteU8(MsgUserauthFailure);
        const std::array<std::string_view, 1> methods{"none"};
        failure.WriteNameList(methods);
        failure.WriteBool(false);
        QueuePacket(failure.Data());
        return;
    }

    if (!m_authenticated)
    {
        SendDisconnect(2, "unauthenticated");
        m_closed = true;
        return;
    }

    if (msgType == MsgChannelOpen)
    {
        std::string channelType;
        std::uint32_t senderChannel = 0;
        std::uint32_t initialWindow = 0;
        std::uint32_t maxPacket = 0;
        if (!reader.ReadString(channelType) || !reader.ReadU32(senderChannel) ||
            !reader.ReadU32(initialWindow) || !reader.ReadU32(maxPacket))
        {
            m_closed = true;
            return;
        }
        (void)initialWindow;
        (void)maxPacket;
        if (m_channelOpen || channelType != "session")
        {
            SshWriter failure;
            failure.WriteU8(MsgChannelOpenFailure);
            failure.WriteU32(senderChannel);
            failure.WriteU32(1);
            failure.WriteString("only single session channel supported");
            failure.WriteString("en");
            QueuePacket(failure.Data());
            return;
        }
        m_channelOpen = true;
        m_clientChannelId = senderChannel;
        m_serverChannelId = 0;
        SshWriter confirm;
        confirm.WriteU8(MsgChannelOpenConfirm);
        confirm.WriteU32(m_clientChannelId);
        confirm.WriteU32(m_serverChannelId);
        confirm.WriteU32(InitialWindowSize);
        confirm.WriteU32(MaxChannelPacketSize);
        QueuePacket(confirm.Data());
        return;
    }

    if (msgType == MsgChannelWindowAdjust)
    {
        return;
    }

    if (msgType == MsgChannelData)
    {
        std::uint32_t channel = 0;
        std::vector<std::uint8_t> data;
        if (!reader.ReadU32(channel) || !reader.ReadBytes(data))
        {
            m_closed = true;
            return;
        }
        if (m_callbacks.OnChannelInput && !data.empty())
        {
            m_callbacks.OnChannelInput(data);
        }
        return;
    }

    if (msgType == MsgChannelEof)
    {
        if (m_callbacks.OnChannelEof)
        {
            m_callbacks.OnChannelEof();
        }
        return;
    }

    if (msgType == MsgChannelClose)
    {
        m_closed = true;
        return;
    }

    if (msgType == MsgChannelRequest)
    {
        std::uint32_t channel = 0;
        std::string reqType;
        bool wantReply = false;
        if (!reader.ReadU32(channel) || !reader.ReadString(reqType) || !reader.ReadBool(wantReply))
        {
            m_closed = true;
            return;
        }
        bool ok = false;
        if (reqType == "pty-req" && !m_sessionStarted)
        {
            SshPtySpec pty;
            std::string modes;
            if (reader.ReadString(pty.Term) && reader.ReadU32(pty.Columns) &&
                reader.ReadU32(pty.Rows) && reader.ReadU32(pty.PixelWidth) &&
                reader.ReadU32(pty.PixelHeight) && reader.ReadString(modes))
            {
                m_pendingSession.Pty = std::move(pty);
                ok = true;
            }
        }
        else if (reqType == "window-change")
        {
            std::uint32_t cols = 0;
            std::uint32_t rows = 0;
            std::uint32_t pw = 0;
            std::uint32_t ph = 0;
            if (reader.ReadU32(cols) && reader.ReadU32(rows) && reader.ReadU32(pw) &&
                reader.ReadU32(ph))
            {
                if (m_pendingSession.Pty)
                {
                    m_pendingSession.Pty->Columns = cols;
                    m_pendingSession.Pty->Rows = rows;
                }
                if (m_callbacks.OnWindowChange)
                {
                    m_callbacks.OnWindowChange(cols, rows);
                }
                ok = true;
            }
        }
        else if (reqType == "env" && !m_sessionStarted)
        {
            std::string name, val;
            if (reader.ReadString(name) && reader.ReadString(val))
            {
                m_pendingSession.Env.emplace_back(std::move(name), std::move(val));
                ok = true;
            }
        }
        else if (reqType == "shell" && !m_sessionStarted)
        {
            m_pendingSession.IsExec = false;
            m_pendingSession.Command.clear();
            m_sessionStarted = true;
            ok = m_callbacks.StartSession ? m_callbacks.StartSession(m_pendingSession) : true;
        }
        else if (reqType == "exec" && !m_sessionStarted)
        {
            std::string command;
            if (reader.ReadString(command))
            {
                m_pendingSession.IsExec = true;
                m_pendingSession.Command = std::move(command);
                m_sessionStarted = true;
                ok = m_callbacks.StartSession ? m_callbacks.StartSession(m_pendingSession) : true;
            }
        }
        if (wantReply)
        {
            SshWriter resp;
            resp.WriteU8(ok ? MsgChannelSuccess : MsgChannelFailure);
            resp.WriteU32(m_clientChannelId);
            QueuePacket(resp.Data());
        }
        return;
    }

    SshWriter unimpl;
    unimpl.WriteU8(MsgUnimplemented);
    unimpl.WriteU32(m_rxSeq - 1U);
    QueuePacket(unimpl.Data());
}

void SshServerSession::SendChannelData(std::span<const std::uint8_t> data)
{
    if (!m_channelOpen || m_closed || data.empty())
    {
        return;
    }
    std::size_t offset = 0;
    while (offset < data.size())
    {
        const std::size_t chunk = std::min<std::size_t>(data.size() - offset, MaxChannelPacketSize);
        SshWriter writer;
        writer.WriteU8(MsgChannelData);
        writer.WriteU32(m_clientChannelId);
        writer.WriteString(data.subspan(offset, chunk));
        QueuePacket(writer.Data());
        offset += chunk;
    }
}

void SshServerSession::SendExitStatus(std::uint32_t exitCode)
{
    if (!m_channelOpen || m_closed)
    {
        return;
    }
    SshWriter writer;
    writer.WriteU8(MsgChannelRequest);
    writer.WriteU32(m_clientChannelId);
    writer.WriteString("exit-status");
    writer.WriteBool(false);
    writer.WriteU32(exitCode);
    QueuePacket(writer.Data());
}

void SshServerSession::SendChannelEofAndClose()
{
    if (!m_channelOpen || m_closed)
    {
        return;
    }
    SshWriter eof;
    eof.WriteU8(MsgChannelEof);
    eof.WriteU32(m_clientChannelId);
    QueuePacket(eof.Data());

    SshWriter closeMsg;
    closeMsg.WriteU8(MsgChannelClose);
    closeMsg.WriteU32(m_clientChannelId);
    QueuePacket(closeMsg.Data());
    m_closed = true;
}

void SshServerSession::SendDisconnect(std::uint32_t reasonCode, std::string_view description)
{
    if (m_closed)
    {
        return;
    }
    SshWriter disc;
    disc.WriteU8(MsgDisconnect);
    disc.WriteU32(reasonCode);
    disc.WriteString(description);
    disc.WriteString("en");
    QueuePacket(disc.Data());
    m_closed = true;
}

} // namespace tailgate::ssh
