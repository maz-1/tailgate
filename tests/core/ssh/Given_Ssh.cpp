#include <algorithm>
#include <array>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include <gtest/gtest.h>

#include <tailgate/control/client/NetworkMapParser.h>
#include <tailgate/ssh/SshCrypto.h>
#include <tailgate/ssh/SshSession.h>
#include <tailgate/types/netmap/SshPolicy.h>

using namespace tailgate::ssh;
using namespace tailgate::types::netmap;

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

std::vector<std::uint8_t> PackUnencrypted(std::span<const std::uint8_t> payload)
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

std::optional<std::vector<std::uint8_t>> PopUnencrypted(std::vector<std::uint8_t>& buf)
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

std::vector<std::uint8_t> BuildKexInit()
{
    SshWriter w;
    w.WriteU8(20);
    for (int i = 0; i < 16; ++i)
    {
        w.WriteU8(static_cast<std::uint8_t>(i + 10));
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

TEST(Given_Ssh, When_ParsingAndEvaluatingNetmapSshPolicy_Then_PrincipalsAndUserMappingsEnforceAccess)
{
    const std::string netmapJson = R"({
        "Node": {
            "Name": "device.tailnet.ts.net.",
            "Addresses": ["100.64.0.10/32"]
        },
        "UserProfiles": [
            {"ID": 1001, "LoginName": "alice@example.com", "DisplayName": "Alice"},
            {"ID": 1002, "LoginName": "bob@example.com", "DisplayName": "Bob"}
        ],
        "Peers": [
            {
                "ID": 1,
                "Key": "nodekey:1111",
                "Name": "laptop.tailnet.ts.net.",
                "Addresses": ["100.64.0.2/32"],
                "AllowedIPs": ["100.100.100.100/32"],
                "DERP": "127.3.3.40:1",
                "User": 1001
            },
            {
                "ID": 2,
                "Key": "nodekey:2222",
                "Name": "guest.tailnet.ts.net.",
                "Addresses": ["100.64.0.3/32"],
                "AllowedIPs": ["100.64.0.3/32"],
                "DERP": "127.3.3.40:1",
                "User": 1002
            }
        ],
        "DNSConfig": {"Domains": [], "Routes": {"example.": [{"Addr": "100.100.100.100"}]}},
        "DERPMap": {
            "Regions": {
                "1": {
                    "RegionCode": "test",
                    "Nodes": [{"HostName": "derp.example.com", "STUNOnly": false, "STUNPort": -1}]
                }
            }
        },
        "SSHPolicy": {
            "rules": [
                {
                    "principals": [{"userLogin": "alice@example.com"}],
                    "sshUsers": {"ubuntu": "pi", "root": "="},
                    "action": {"accept": true}
                },
                {
                    "principals": [{"nodeIP": "100.64.0.3"}],
                    "sshUsers": {"*": "nobody"},
                    "action": {"reject": true, "message": "guest access disabled"}
                }
            ]
        }
    })";

    const NetworkConfig network = tailgate::control::client::NetworkMapParser::Parse(netmapJson);
    ASSERT_EQ(network.Peers().size(), 2U);
    ASSERT_FALSE(network.GetSshPolicy().Empty());

    const auto& alicePeer = network.Peers()[0];
    const auto& bobPeer = network.Peers()[1];

    const auto mapped = EvaluateSshPolicy(network.GetSshPolicy(), network, alicePeer, "ubuntu");
    EXPECT_TRUE(mapped.Allowed);
    EXPECT_EQ(mapped.LocalUser, "pi");

    const auto passthrough = EvaluateSshPolicy(network.GetSshPolicy(), network, alicePeer, "root");
    EXPECT_TRUE(passthrough.Allowed);
    EXPECT_EQ(passthrough.LocalUser, "root");

    const auto unmappedUser =
        EvaluateSshPolicy(network.GetSshPolicy(), network, alicePeer, "admin");
    EXPECT_FALSE(unmappedUser.Allowed);

    const auto rejected = EvaluateSshPolicy(network.GetSshPolicy(), network, bobPeer, "nobody");
    EXPECT_FALSE(rejected.Allowed);
    EXPECT_EQ(rejected.Message, "guest access disabled");
}

TEST(Given_Ssh, When_UsingHostKeyAndChaChaCipher_Then_SignaturesAndPacketsRoundTripAndDetectTampering)
{
    const auto generated = Ed25519HostKey::Generate();
    const auto reloaded = Ed25519HostKey::FromSeed(generated.Seed());
    EXPECT_EQ(generated.PublicKey(), reloaded.PublicKey());
    EXPECT_NE(generated.AuthorizedKeyLine().find("ssh-ed25519 "), std::string::npos);

    const std::vector<std::uint8_t> msg{1, 2, 3, 4, 5, 6};
    const auto sig = generated.SignSshBlob(msg);
    EXPECT_TRUE(Ed25519HostKey::VerifySshBlob(generated.PublicKeyBlob(), msg, sig));

    auto tamperedMsg = msg;
    tamperedMsg[0] ^= 0xFFU;
    EXPECT_FALSE(Ed25519HostKey::VerifySshBlob(generated.PublicKeyBlob(), tamperedMsg, sig));

    std::vector<std::uint8_t> key64(64);
    for (std::size_t i = 0; i < key64.size(); ++i)
    {
        key64[i] = static_cast<std::uint8_t>(i + 1);
    }

    OpenSshChaCha20Poly1305Cipher tx;
    OpenSshChaCha20Poly1305Cipher rx;
    tx.ResetKeys(key64, 3);
    rx.ResetKeys(key64, 3);

    const std::vector<std::uint8_t> p1{5, 0, 0, 0, 12, 's', 's', 'h', '-', 'u', 's', 'e', 'r'};
    const std::vector<std::uint8_t> p2{52};
    auto wire1 = tx.SealPacket(p1);
    auto wire2 = tx.SealPacket(p2);

    const auto res1 = rx.OpenPacket(wire1);
    EXPECT_EQ(res1.Status, OpenSshChaCha20Poly1305Cipher::OpenStatus::Complete);
    EXPECT_EQ(res1.Payload, p1);
    EXPECT_EQ(res1.ConsumedBytes, wire1.size());

    auto badWire2 = wire2;
    ASSERT_FALSE(badWire2.empty());
    badWire2.back() ^= 0x01U;
    const auto resBad = rx.OpenPacket(badWire2);
    EXPECT_EQ(resBad.Status, OpenSshChaCha20Poly1305Cipher::OpenStatus::InvalidMac);

    const auto res2 = rx.OpenPacket(wire2);
    EXPECT_EQ(res2.Status, OpenSshChaCha20Poly1305Cipher::OpenStatus::Complete);
    EXPECT_EQ(res2.Payload, p2);
}

TEST(Given_Ssh, When_RunningSshServerSessionStateMachine_Then_HandshakeAuthAndExecSucceed)
{
    const auto hostKey = Ed25519HostKey::Generate();
    std::string executedCommand;
    std::string inputReceived;
    bool eofSeen = false;

    SshServerSession server(
        hostKey,
        SshServerCallbacks{
            .AuthorizeUser =
                [](std::string_view user) -> SshAuthDecision
            {
                return {.Allowed = (user == "ops"), .BannerMessage = ""};
            },
            .StartSession =
                [&](const SshSessionRequest& req)
            {
                executedCommand = req.Command;
                return req.IsExec && req.Pty.has_value();
            },
            .OnChannelInput =
                [&](std::span<const std::uint8_t> data)
            {
                inputReceived.append(reinterpret_cast<const char*>(data.data()), data.size());
            },
            .OnWindowChange = [](std::uint32_t, std::uint32_t) {},
            .OnChannelEof = [&]() { eofSeen = true; },
        });

    std::vector<std::uint8_t> serverOut = server.InitialBanner();
    auto nl = std::find(serverOut.begin(), serverOut.end(), static_cast<std::uint8_t>('\n'));
    ASSERT_NE(nl, serverOut.end());
    std::string serverBanner(serverOut.begin(), nl + 1);
    serverOut.erase(serverOut.begin(), nl + 1);
    while (!serverBanner.empty() && (serverBanner.back() == '\r' || serverBanner.back() == '\n'))
    {
        serverBanner.pop_back();
    }
    EXPECT_EQ(serverBanner, SshServerSession::ServerBanner);

    auto serverKexInit = PopUnencrypted(serverOut);
    ASSERT_TRUE(serverKexInit.has_value());

    const std::string clientBanner = "SSH-2.0-UnitTestClient";
    const auto clientKexInit = BuildKexInit();
    const auto clientKex = GenerateCurve25519KexPair();

    std::vector<std::uint8_t> clientWire;
    const std::string bannerLine = clientBanner + "\r\n";
    clientWire.insert(clientWire.end(), bannerLine.begin(), bannerLine.end());
    auto appendPkt = [&](std::vector<std::uint8_t>& dst, std::vector<std::uint8_t> pkt)
    {
        dst.insert(dst.end(), pkt.begin(), pkt.end());
    };
    appendPkt(clientWire, PackUnencrypted(clientKexInit));
    SshWriter ecdhInit;
    ecdhInit.WriteU8(30);
    ecdhInit.WriteString(clientKex.PublicKey);
    appendPkt(clientWire, PackUnencrypted(ecdhInit.Data()));

    ASSERT_TRUE(server.Feed(clientWire));
    std::vector<std::uint8_t> kexResp = server.TakeOutput();
    auto ecdhReply = PopUnencrypted(kexResp);
    auto srvNewKeys = PopUnencrypted(kexResp);
    ASSERT_TRUE(ecdhReply.has_value());
    ASSERT_TRUE(srvNewKeys.has_value());
    EXPECT_EQ((*ecdhReply)[0], 31);
    EXPECT_EQ((*srvNewKeys)[0], 21);

    SshReader replyReader(std::span<const std::uint8_t>(*ecdhReply).subspan(1));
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
                                                     *serverKexInit,
                                                     hostKeyBlob,
                                                     clientKex.PublicKey,
                                                     serverEphemeralPub,
                                                     *shared);
    ASSERT_TRUE(Ed25519HostKey::VerifySshBlob(hostKeyBlob, exchangeHash, signatureBlob));

    const std::array<std::uint8_t, 1> cliNewKeys{21};
    ASSERT_TRUE(server.Feed(PackUnencrypted(cliNewKeys)));

    const auto c2sKey = DeriveSshKey(*shared, exchangeHash, 'C', exchangeHash, 64);
    const auto s2cKey = DeriveSshKey(*shared, exchangeHash, 'D', exchangeHash, 64);
    OpenSshChaCha20Poly1305Cipher tx;
    OpenSshChaCha20Poly1305Cipher rx;
    tx.ResetKeys(c2sKey, 3);
    rx.ResetKeys(s2cKey, 3);

    // Service + rejected user -> accepted user "ops" -> channel -> pty-req -> exec -> input -> EOF
    SshWriter svcReq;
    svcReq.WriteU8(5);
    svcReq.WriteString("ssh-userauth");
    ASSERT_TRUE(server.Feed(tx.SealPacket(svcReq.Data())));
    auto out1 = server.TakeOutput();
    const auto svcAcc = rx.OpenPacket(out1);
    ASSERT_EQ(svcAcc.Status, OpenSshChaCha20Poly1305Cipher::OpenStatus::Complete);
    EXPECT_EQ(svcAcc.Payload[0], 6);

    SshWriter badAuth;
    badAuth.WriteU8(50);
    badAuth.WriteString("mallory");
    badAuth.WriteString("ssh-connection");
    badAuth.WriteString("none");
    ASSERT_TRUE(server.Feed(tx.SealPacket(badAuth.Data())));
    auto outBad = server.TakeOutput();
    const auto authFail = rx.OpenPacket(outBad);
    ASSERT_EQ(authFail.Status, OpenSshChaCha20Poly1305Cipher::OpenStatus::Complete);
    EXPECT_EQ(authFail.Payload[0], 51);

    SshWriter okAuth;
    okAuth.WriteU8(50);
    okAuth.WriteString("ops");
    okAuth.WriteString("ssh-connection");
    okAuth.WriteString("none");
    ASSERT_TRUE(server.Feed(tx.SealPacket(okAuth.Data())));
    auto outOk = server.TakeOutput();
    const auto authSuccess = rx.OpenPacket(outOk);
    ASSERT_EQ(authSuccess.Status, OpenSshChaCha20Poly1305Cipher::OpenStatus::Complete);
    EXPECT_EQ(authSuccess.Payload[0], 52);
    EXPECT_EQ(server.AuthenticatedUser(), "ops");

    SshWriter chOpen;
    chOpen.WriteU8(90);
    chOpen.WriteString("session");
    chOpen.WriteU32(7);
    chOpen.WriteU32(65536);
    chOpen.WriteU32(32768);
    ASSERT_TRUE(server.Feed(tx.SealPacket(chOpen.Data())));
    auto outCh = server.TakeOutput();
    const auto chConf = rx.OpenPacket(outCh);
    ASSERT_EQ(chConf.Status, OpenSshChaCha20Poly1305Cipher::OpenStatus::Complete);
    EXPECT_EQ(chConf.Payload[0], 91);
    EXPECT_TRUE(server.ChannelOpen());

    SshWriter ptyReq;
    ptyReq.WriteU8(98);
    ptyReq.WriteU32(0);
    ptyReq.WriteString("pty-req");
    ptyReq.WriteBool(false);
    ptyReq.WriteString("vt100");
    ptyReq.WriteU32(120);
    ptyReq.WriteU32(40);
    ptyReq.WriteU32(0);
    ptyReq.WriteU32(0);
    ptyReq.WriteString("");
    ASSERT_TRUE(server.Feed(tx.SealPacket(ptyReq.Data())));

    SshWriter execReq;
    execReq.WriteU8(98);
    execReq.WriteU32(0);
    execReq.WriteString("exec");
    execReq.WriteBool(true);
    execReq.WriteString("uname -a");
    ASSERT_TRUE(server.Feed(tx.SealPacket(execReq.Data())));
    auto outExec = server.TakeOutput();
    const auto execAcc = rx.OpenPacket(outExec);
    ASSERT_EQ(execAcc.Status, OpenSshChaCha20Poly1305Cipher::OpenStatus::Complete);
    EXPECT_EQ(execAcc.Payload[0], 99);
    EXPECT_EQ(executedCommand, "uname -a");
    ASSERT_TRUE(server.Pty().has_value());
    EXPECT_EQ(server.Pty()->Term, "vt100");
    EXPECT_EQ(server.Pty()->Columns, 120U);

    SshWriter chData;
    chData.WriteU8(94);
    chData.WriteU32(0);
    chData.WriteString("stdin-line\n");
    ASSERT_TRUE(server.Feed(tx.SealPacket(chData.Data())));
    EXPECT_EQ(inputReceived, "stdin-line\n");

    SshWriter chEof;
    chEof.WriteU8(96);
    chEof.WriteU32(0);
    ASSERT_TRUE(server.Feed(tx.SealPacket(chEof.Data())));
    EXPECT_TRUE(eofSeen);

    const std::string replyText = "Linux\n";
    server.SendChannelData({reinterpret_cast<const std::uint8_t*>(replyText.data()), replyText.size()});
    server.SendExitStatus(0);
    server.SendChannelEofAndClose();
    auto serverFinal = server.TakeOutput();

    const auto pktOut = rx.OpenPacket(serverFinal);
    ASSERT_EQ(pktOut.Status, OpenSshChaCha20Poly1305Cipher::OpenStatus::Complete);
    EXPECT_EQ(pktOut.Payload[0], 94);
    EXPECT_TRUE(server.Closed());
}

TEST(Given_Ssh, When_PairingSshClientSessionWithServerSession_Then_ExecAndExitStatusSucceed)
{
    const auto hostKey = Ed25519HostKey::Generate();
    std::string serverCommand;
    SshServerSession server(
        hostKey,
        SshServerCallbacks{
            .AuthorizeUser =
                [](std::string_view user) -> SshAuthDecision
            { return {.Allowed = (user == "ops"), .BannerMessage = "Welcome\n"}; },
            .StartSession =
                [&](const SshSessionRequest& req)
            {
                serverCommand = req.Command;
                return req.IsExec && req.Command == "echo hi";
            },
            .OnChannelInput = [](std::span<const std::uint8_t>) {},
            .OnWindowChange = [](std::uint32_t, std::uint32_t) {},
            .OnChannelEof = []() {},
        });

    std::string bannerText;
    std::string stdoutText;
    bool exitSeen = false;
    SshClientSession client(
        SshClientOptions{
            .Username = "ops",
            .Command = "echo hi",
            .Pty = SshPtySpec{.Term = "xterm", .Columns = 80, .Rows = 24},
            .VerifyHostKey =
                [&](std::span<const std::uint8_t> blob)
            { return std::ranges::equal(blob, hostKey.PublicKeyBlob()); },
        },
        SshClientCallbacks{
            .OnBanner = [&](std::string_view b) { bannerText.append(b); },
            .OnStdout =
                [&](std::span<const std::uint8_t> d)
            { stdoutText.append(reinterpret_cast<const char*>(d.data()), d.size()); },
            .OnStderr = {},
            .OnExitStatus = [&](std::uint32_t code)
            {
                EXPECT_EQ(code, 0U);
                exitSeen = true;
            },
            .OnClose = {},
        });

    std::vector<std::uint8_t> toClient = server.InitialBanner();
    std::vector<std::uint8_t> toServer = client.Start();
    for (int step = 0; step < 16 && !client.Ready(); ++step)
    {
        if (!toClient.empty())
        {
            ASSERT_TRUE(client.Feed(toClient));
            toClient.clear();
            auto more = client.TakeOutput();
            toServer.insert(toServer.end(), more.begin(), more.end());
        }
        if (!toServer.empty())
        {
            ASSERT_TRUE(server.Feed(toServer));
            toServer.clear();
            auto more = server.TakeOutput();
            toClient.insert(toClient.end(), more.begin(), more.end());
        }
    }
    ASSERT_TRUE(client.Ready()) << client.Error();
    EXPECT_EQ(serverCommand, "echo hi");
    EXPECT_EQ(bannerText, "Welcome\n\r\n");

    const std::string reply = "hi\n";
    server.SendChannelData({reinterpret_cast<const std::uint8_t*>(reply.data()), reply.size()});
    server.SendExitStatus(0);
    server.SendChannelEofAndClose();
    auto tail = server.TakeOutput();
    ASSERT_FALSE(client.Feed(tail) && !client.Closed());
    EXPECT_TRUE(client.Closed());
    EXPECT_TRUE(exitSeen);
    EXPECT_EQ(client.ExitCode(), 0);
    EXPECT_EQ(stdoutText, "hi\n");
}
