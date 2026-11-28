#include <algorithm>
#include <array>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <gtest/gtest.h>

#include <tailgate/ssh/SshCrypto.h>
#include <tailgate/ssh/SshSession.h>

#include "SshClient.h"
#include "SshServer.h"
#include "UniqueFd.h"

using namespace tailgate::ssh;
using tailgate::linux_frontend::SshServer;
using tailgate::linux_frontend::UniqueFd;

namespace
{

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

std::vector<std::uint8_t> BuildUnencryptedPacket(std::span<const std::uint8_t> payload)
{
    std::size_t padLen = 8U - ((4U + 1U + payload.size()) % 8U);
    if (padLen < 4U)
    {
        padLen += 8U;
    }
    const std::uint32_t pktLen = static_cast<std::uint32_t>(1U + payload.size() + padLen);
    std::vector<std::uint8_t> out(4U + pktLen, 0);
    WriteBe32(out.data(), pktLen);
    out[4] = static_cast<std::uint8_t>(padLen);
    std::copy(payload.begin(), payload.end(), out.begin() + 5);
    return out;
}

bool SendAll(int fd, std::span<const std::uint8_t> bytes)
{
    std::size_t off = 0;
    while (off < bytes.size())
    {
        const ssize_t n = send(fd, bytes.data() + off, bytes.size() - off, MSG_NOSIGNAL);
        if (n <= 0)
        {
            return false;
        }
        off += static_cast<std::size_t>(n);
    }
    return true;
}

bool RecvChunk(int fd, std::vector<std::uint8_t>& buf)
{
    std::array<std::uint8_t, 4096> tmp{};
    const ssize_t n = recv(fd, tmp.data(), tmp.size(), 0);
    if (n <= 0)
    {
        return false;
    }
    buf.insert(buf.end(), tmp.data(), tmp.data() + n);
    return true;
}

std::optional<std::vector<std::uint8_t>> PopUnencryptedPacket(std::vector<std::uint8_t>& buf)
{
    if (buf.size() < 5)
    {
        return std::nullopt;
    }
    const std::uint32_t pktLen = ReadBe32(buf.data());
    if (buf.size() < 4U + pktLen)
    {
        return std::nullopt;
    }
    const std::uint8_t padLen = buf[4];
    const std::size_t payloadLen = pktLen - 1U - padLen;
    std::vector<std::uint8_t> payload(buf.begin() + 5, buf.begin() + 5 + payloadLen);
    buf.erase(buf.begin(), buf.begin() + 4 + pktLen);
    return payload;
}

std::vector<std::uint8_t> BuildClientKexInit()
{
    SshWriter w;
    w.WriteU8(20);
    for (int i = 0; i < 16; ++i)
    {
        w.WriteU8(static_cast<std::uint8_t>(i + 1));
    }
    const std::array<std::string_view, 1> kex{"curve25519-sha256"};
    const std::array<std::string_view, 1> hostKey{"ssh-ed25519"};
    const std::array<std::string_view, 1> cipher{"chacha20-poly1305@openssh.com"};
    const std::array<std::string_view, 1> mac{"none"};
    const std::array<std::string_view, 1> comp{"none"};
    const std::array<std::string_view, 0> lang{};
    w.WriteNameList(kex);
    w.WriteNameList(hostKey);
    w.WriteNameList(cipher);
    w.WriteNameList(cipher);
    w.WriteNameList(mac);
    w.WriteNameList(mac);
    w.WriteNameList(comp);
    w.WriteNameList(comp);
    w.WriteNameList(lang);
    w.WriteNameList(lang);
    w.WriteBool(false);
    w.WriteU32(0);
    return std::move(w).Take();
}

} // namespace

TEST(Given_SshServer, When_AuthenticatingAndRunningExec_Then_PtyOutputIsReturnedOverEncryptedSsh)
{
    const auto hostKey = Ed25519HostKey::Generate();
    SshServer server("127.0.0.1",
                     0,
                     hostKey,
                     [](const std::string&, const std::string& requestedUser) -> SshAuthDecision
                     {
                         if (requestedUser == "root")
                         {
                             return {.Allowed = true, .BannerMessage = ""};
                         }
                         return {.Allowed = false, .BannerMessage = "denied"};
                     });
    ASSERT_NE(server.Port(), 0);

    UniqueFd fd(socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0));
    ASSERT_GE(fd.Fd, 0);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(server.Port());
    ASSERT_EQ(connect(fd.Fd, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)), 0);

    std::vector<std::uint8_t> rx;
    std::string serverBanner;
    while (true)
    {
        auto nl = std::find(rx.begin(), rx.end(), static_cast<std::uint8_t>('\n'));
        if (nl != rx.end())
        {
            serverBanner.assign(rx.begin(), nl + 1);
            rx.erase(rx.begin(), nl + 1);
            while (!serverBanner.empty() &&
                   (serverBanner.back() == '\n' || serverBanner.back() == '\r'))
            {
                serverBanner.pop_back();
            }
            break;
        }
        ASSERT_TRUE(RecvChunk(fd.Fd, rx));
    }
    EXPECT_EQ(serverBanner, SshServerSession::ServerBanner);

    const std::string clientBanner = "SSH-2.0-TailgateTestClient";
    const std::string bannerWire = clientBanner + "\r\n";
    ASSERT_TRUE(SendAll(
        fd.Fd, {reinterpret_cast<const std::uint8_t*>(bannerWire.data()), bannerWire.size()}));

    std::vector<std::uint8_t> serverKexInit;
    while (true)
    {
        if (auto pkt = PopUnencryptedPacket(rx))
        {
            serverKexInit = std::move(*pkt);
            break;
        }
        ASSERT_TRUE(RecvChunk(fd.Fd, rx));
    }
    ASSERT_FALSE(serverKexInit.empty());
    EXPECT_EQ(serverKexInit[0], 20);

    const auto clientKexInit = BuildClientKexInit();
    std::uint32_t txSeq = 0;
    std::uint32_t rxSeq = 1; // Server KEXINIT was seq 0
    ASSERT_TRUE(SendAll(fd.Fd, BuildUnencryptedPacket(clientKexInit)));
    ++txSeq;

    const auto clientKex = GenerateCurve25519KexPair();
    SshWriter ecdhInit;
    ecdhInit.WriteU8(30);
    ecdhInit.WriteString(clientKex.PublicKey);
    ASSERT_TRUE(SendAll(fd.Fd, BuildUnencryptedPacket(ecdhInit.Data())));
    ++txSeq;

    std::vector<std::uint8_t> ecdhReply;
    while (true)
    {
        if (auto pkt = PopUnencryptedPacket(rx))
        {
            ecdhReply = std::move(*pkt);
            ++rxSeq;
            break;
        }
        ASSERT_TRUE(RecvChunk(fd.Fd, rx));
    }
    ASSERT_FALSE(ecdhReply.empty());
    EXPECT_EQ(ecdhReply[0], 31);

    SshReader replyReader(std::span<const std::uint8_t>(ecdhReply).subspan(1));
    std::vector<std::uint8_t> hostKeyBlob;
    std::vector<std::uint8_t> serverEphemeralPub;
    std::vector<std::uint8_t> signatureBlob;
    ASSERT_TRUE(replyReader.ReadBytes(hostKeyBlob));
    ASSERT_TRUE(replyReader.ReadBytes(serverEphemeralPub));
    ASSERT_TRUE(replyReader.ReadBytes(signatureBlob));
    const auto shared = ComputeCurve25519Shared(clientKex.PrivateKey, serverEphemeralPub);
    ASSERT_TRUE(shared.has_value());
    const auto exchangeHash = ComputeSshExchangeHash(clientBanner,
                                                     serverBanner,
                                                     clientKexInit,
                                                     serverKexInit,
                                                     hostKeyBlob,
                                                     clientKex.PublicKey,
                                                     serverEphemeralPub,
                                                     *shared);
    EXPECT_TRUE(Ed25519HostKey::VerifySshBlob(hostKeyBlob, exchangeHash, signatureBlob));

    // Read server NEWKEYS
    std::vector<std::uint8_t> srvNewKeys;
    while (true)
    {
        if (auto pkt = PopUnencryptedPacket(rx))
        {
            srvNewKeys = std::move(*pkt);
            ++rxSeq;
            break;
        }
        ASSERT_TRUE(RecvChunk(fd.Fd, rx));
    }
    ASSERT_EQ(srvNewKeys.size(), 1U);
    EXPECT_EQ(srvNewKeys[0], 21);

    // Send client NEWKEYS and activate ChaCha20-Poly1305 ciphers
    const std::array<std::uint8_t, 1> cliNewKeys{21};
    ASSERT_TRUE(SendAll(fd.Fd, BuildUnencryptedPacket(cliNewKeys)));
    ++txSeq;

    const auto c2sKey = DeriveSshKey(*shared, exchangeHash, 'C', exchangeHash, 64);
    const auto s2cKey = DeriveSshKey(*shared, exchangeHash, 'D', exchangeHash, 64);
    OpenSshChaCha20Poly1305Cipher txCipher;
    OpenSshChaCha20Poly1305Cipher rxCipher;
    txCipher.ResetKeys(c2sKey, txSeq);
    rxCipher.ResetKeys(s2cKey, rxSeq);

    const auto readEncrypted = [&]() -> std::vector<std::uint8_t>
    {
        while (true)
        {
            const auto opened = rxCipher.OpenPacket(rx);
            if (opened.Status == OpenSshChaCha20Poly1305Cipher::OpenStatus::Complete)
            {
                rx.erase(rx.begin(), rx.begin() + static_cast<std::ptrdiff_t>(opened.ConsumedBytes));
                return opened.Payload;
            }
            if (opened.Status != OpenSshChaCha20Poly1305Cipher::OpenStatus::NeedsMore)
            {
                return {};
            }
            if (!RecvChunk(fd.Fd, rx))
            {
                return {};
            }
        }
    };

    // Service request + userauth
    SshWriter svcReq;
    svcReq.WriteU8(5);
    svcReq.WriteString("ssh-userauth");
    ASSERT_TRUE(SendAll(fd.Fd, txCipher.SealPacket(svcReq.Data())));
    const auto svcAcc = readEncrypted();
    ASSERT_FALSE(svcAcc.empty());
    EXPECT_EQ(svcAcc[0], 6);

    SshWriter authReq;
    authReq.WriteU8(50);
    authReq.WriteString("root");
    authReq.WriteString("ssh-connection");
    authReq.WriteString("none");
    ASSERT_TRUE(SendAll(fd.Fd, txCipher.SealPacket(authReq.Data())));
    const auto authOk = readEncrypted();
    ASSERT_FALSE(authOk.empty());
    EXPECT_EQ(authOk[0], 52);

    // Channel open
    SshWriter chOpen;
    chOpen.WriteU8(90);
    chOpen.WriteString("session");
    chOpen.WriteU32(0);
    chOpen.WriteU32(65536);
    chOpen.WriteU32(32768);
    ASSERT_TRUE(SendAll(fd.Fd, txCipher.SealPacket(chOpen.Data())));
    const auto chConf = readEncrypted();
    ASSERT_FALSE(chConf.empty());
    EXPECT_EQ(chConf[0], 91);

    // Exec command
    SshWriter chExec;
    chExec.WriteU8(98);
    chExec.WriteU32(0);
    chExec.WriteString("exec");
    chExec.WriteBool(true);
    chExec.WriteString("echo ssh-ok");
    ASSERT_TRUE(SendAll(fd.Fd, txCipher.SealPacket(chExec.Data())));

    std::string stdoutData;
    bool sawExitZero = false;
    bool sawEof = false;
    while (!sawEof)
    {
        const auto pkt = readEncrypted();
        if (pkt.empty())
        {
            break;
        }
        const std::uint8_t msg = pkt[0];
        if (msg == 99)
        {
            continue;
        }
        if (msg == 94)
        {
            SshReader r(std::span<const std::uint8_t>(pkt).subspan(1));
            std::uint32_t ch = 0;
            std::string chunk;
            ASSERT_TRUE(r.ReadU32(ch));
            ASSERT_TRUE(r.ReadString(chunk));
            stdoutData += chunk;
        }
        else if (msg == 98)
        {
            SshReader r(std::span<const std::uint8_t>(pkt).subspan(1));
            std::uint32_t ch = 0;
            std::string reqType;
            bool wantReply = false;
            std::uint32_t exitCode = 99;
            if (r.ReadU32(ch) && r.ReadString(reqType) && r.ReadBool(wantReply) &&
                reqType == "exit-status" && r.ReadU32(exitCode))
            {
                sawExitZero = (exitCode == 0);
            }
        }
        else if (msg == 96 || msg == 97)
        {
            sawEof = true;
        }
    }

    EXPECT_NE(stdoutData.find("ssh-ok"), std::string::npos);
    EXPECT_TRUE(sawExitZero);
    server.Stop();
}

TEST(Given_SshServer, When_UsingSshClientOverLoopbackTcp_Then_ExecOutputAndExitCodeRoundTrip)
{
    tailgate::linux_frontend::SshServer server(
        "127.0.0.1",
        0,
        tailgate::ssh::Ed25519HostKey::Generate(),
        [](const std::string&, const std::string& user) -> SshAuthDecision
        {
            if (user == "ops")
            {
                return {.Allowed = true, .BannerMessage = ""};
            }
            return {.Allowed = false, .BannerMessage = "unauthorized"};
        });
    ASSERT_NE(server.Port(), 0);

    const auto runExec = [&](const std::string& user, const std::string& cmd, std::string& out) -> int
    {
        UniqueFd sock(socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0));
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = htons(server.Port());
        if (connect(sock.Fd, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) != 0)
        {
            return -1;
        }
        int inPipe[2]{-1, -1};
        int outPipe[2]{-1, -1};
        int errPipe[2]{-1, -1};
        if (pipe(inPipe) != 0 || pipe(outPipe) != 0 || pipe(errPipe) != 0)
        {
            return -1;
        }
        UniqueFd inR(inPipe[0]), inW(inPipe[1]);
        UniqueFd outR(outPipe[0]), outW(outPipe[1]);
        UniqueFd errR(errPipe[0]), errW(errPipe[1]);
        inW.Reset();

        const int code = tailgate::linux_frontend::RunSshClientOnFd(
            sock.Fd,
            inR.Fd,
            outW.Fd,
            errW.Fd,
            tailgate::ssh::SshClientOptions{
                .Username = user,
                .Command = cmd,
                .Pty = std::nullopt,
                .VerifyHostKey = {},
            });
        outW.Reset();
        errW.Reset();
        char buf[512];
        ssize_t n = 0;
        while ((n = read(outR.Fd, buf, sizeof(buf))) > 0)
        {
            out.append(buf, static_cast<std::size_t>(n));
        }
        return code;
    };

    std::string stdoutText;
    EXPECT_EQ(runExec("ops", "printf client-ok && exit 7", stdoutText), 7);
    EXPECT_EQ(stdoutText, "client-ok");

    std::string deniedText;
    EXPECT_THROW((void)runExec("mallory", "id", deniedText), std::runtime_error);
    server.Stop();
}
