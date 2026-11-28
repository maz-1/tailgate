#include <cstdint>
#include <string>
#include <thread>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <gtest/gtest.h>

#include <tailgate/serve/ServeConfig.h>

#if TAILGATE_ENABLE_FUNNEL
#include <tailgate/net/tls/TlsStream.h>
#include "../core/fakes/crypto/TestCertificates.h"
#include "FdStream.h"
#endif
#include "ServeServer.h"
#include "UniqueFd.h"

using tailgate::linux_frontend::ServeServer;
using tailgate::linux_frontend::UniqueFd;

TEST(Given_ServeServer, When_ForwardingRequest_Then_TrustedIdentityHeadersAreInjected)
{
    UniqueFd listenFd(socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0));
    ASSERT_GE(listenFd.Fd, 0);
    int yes = 1;
    setsockopt(listenFd.Fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
    sockaddr_in bindAddr{};
    bindAddr.sin_family = AF_INET;
    bindAddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    bindAddr.sin_port = 0;
    ASSERT_EQ(bind(listenFd.Fd, reinterpret_cast<const sockaddr*>(&bindAddr), sizeof(bindAddr)), 0);
    ASSERT_EQ(listen(listenFd.Fd, 4), 0);
    socklen_t len = sizeof(bindAddr);
    ASSERT_EQ(getsockname(listenFd.Fd, reinterpret_cast<sockaddr*>(&bindAddr), &len), 0);
    const std::uint16_t backendPort = ntohs(bindAddr.sin_port);

    std::string capturedRequest;
    std::jthread backend(
        [&]()
        {
            sockaddr_in cli{};
            socklen_t cliLen = sizeof(cli);
            UniqueFd c(accept(listenFd.Fd, reinterpret_cast<sockaddr*>(&cli), &cliLen));
            if (c.Fd < 0)
            {
                return;
            }
            char buf[2048];
            const ssize_t n = recv(c.Fd, buf, sizeof(buf), 0);
            if (n > 0)
            {
                capturedRequest.assign(buf, static_cast<std::size_t>(n));
            }
            const std::string resp =
                "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
            (void)send(c.Fd, resp.data(), resp.size(), MSG_NOSIGNAL);
        });

    const tailgate::serve::ServeConfig config{
        .ListenPort = 0,
        .LocalHost = "127.0.0.1",
        .LocalPort = backendPort,
        .PathPrefix = "/",
    };
    ServeServer server("127.0.0.1",
                       config,
                       [](const std::string&)
                       {
                           return std::pair<std::string, std::string>{"alice@example.com", "Alice"};
                       });
    ASSERT_NE(server.ListenPort(), 0);

    UniqueFd client(socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0));
    ASSERT_GE(client.Fd, 0);
    sockaddr_in srvAddr{};
    srvAddr.sin_family = AF_INET;
    srvAddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    srvAddr.sin_port = htons(server.ListenPort());
    ASSERT_EQ(connect(client.Fd, reinterpret_cast<const sockaddr*>(&srvAddr), sizeof(srvAddr)), 0);

    const std::string req =
        "GET /hello HTTP/1.1\r\nHost: node.tailnet.ts.net\r\n"
        "Tailscale-User-Login: attacker@evil.com\r\nConnection: close\r\n\r\n";
    ASSERT_EQ(send(client.Fd, req.data(), req.size(), MSG_NOSIGNAL),
              static_cast<ssize_t>(req.size()));

    std::string response;
    char buf[512];
    ssize_t n = 0;
    while ((n = recv(client.Fd, buf, sizeof(buf), 0)) > 0)
    {
        response.append(buf, static_cast<std::size_t>(n));
    }

    server.Stop();
    backend.join();

    EXPECT_NE(response.find("200 OK"), std::string::npos);
    EXPECT_NE(response.find("\r\n\r\nok"), std::string::npos);
    EXPECT_EQ(capturedRequest.find("attacker@evil.com"), std::string::npos);
    EXPECT_NE(capturedRequest.find("Tailscale-User-Login: alice@example.com\r\n"),
              std::string::npos);
    EXPECT_NE(capturedRequest.find("Tailscale-User-Name: Alice\r\n"), std::string::npos);
    EXPECT_NE(capturedRequest.find("X-Forwarded-For: 127.0.0.1\r\n"), std::string::npos);
}

TEST(Given_ServeServer, When_PathPrefixIsConfigured_Then_ProxiedRequestUsesTargetBasePath)
{
    UniqueFd listenFd(socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0));
    ASSERT_GE(listenFd.Fd, 0);
    int yes = 1;
    setsockopt(listenFd.Fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
    sockaddr_in bindAddr{};
    bindAddr.sin_family = AF_INET;
    bindAddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    bindAddr.sin_port = 0;
    ASSERT_EQ(bind(listenFd.Fd, reinterpret_cast<const sockaddr*>(&bindAddr), sizeof(bindAddr)), 0);
    ASSERT_EQ(listen(listenFd.Fd, 4), 0);
    socklen_t len = sizeof(bindAddr);
    ASSERT_EQ(getsockname(listenFd.Fd, reinterpret_cast<sockaddr*>(&bindAddr), &len), 0);
    const std::uint16_t backendPort = ntohs(bindAddr.sin_port);

    std::string capturedRequest;
    std::jthread backend(
        [&]()
        {
            sockaddr_in cli{};
            socklen_t cliLen = sizeof(cli);
            UniqueFd c(accept(listenFd.Fd, reinterpret_cast<sockaddr*>(&cli), &cliLen));
            if (c.Fd < 0)
            {
                return;
            }
            char buf[2048];
            const ssize_t n = recv(c.Fd, buf, sizeof(buf), 0);
            if (n > 0)
            {
                capturedRequest.assign(buf, static_cast<std::size_t>(n));
            }
            const std::string resp =
                "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
            (void)send(c.Fd, resp.data(), resp.size(), MSG_NOSIGNAL);
        });

    const tailgate::serve::ServeConfig config{
        .ListenPort = 0,
        .LocalHost = "127.0.0.1",
        .LocalPort = backendPort,
        .PathPrefix = "/api",
    };
    ServeServer server("127.0.0.1", config);
    ASSERT_NE(server.ListenPort(), 0);

    UniqueFd client(socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0));
    ASSERT_GE(client.Fd, 0);
    sockaddr_in srvAddr{};
    srvAddr.sin_family = AF_INET;
    srvAddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    srvAddr.sin_port = htons(server.ListenPort());
    ASSERT_EQ(connect(client.Fd, reinterpret_cast<const sockaddr*>(&srvAddr), sizeof(srvAddr)), 0);

    const std::string req = "GET /status HTTP/1.1\r\nHost: node.tailnet.ts.net\r\n\r\n";
    ASSERT_EQ(send(client.Fd, req.data(), req.size(), MSG_NOSIGNAL),
              static_cast<ssize_t>(req.size()));

    char buf[256];
    while (recv(client.Fd, buf, sizeof(buf), 0) > 0)
    {
    }
    server.Stop();
    backend.join();

    EXPECT_TRUE(capturedRequest.starts_with("GET /api/status HTTP/1.1\r\n"));
}

#if TAILGATE_ENABLE_FUNNEL
TEST(Given_ServeServer, When_UseTlsIsEnabled_Then_HttpsClientReceivesResponseAndProtoHeader)
{
    UniqueFd listenFd(socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0));
    ASSERT_GE(listenFd.Fd, 0);
    int yes = 1;
    setsockopt(listenFd.Fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
    sockaddr_in bindAddr{};
    bindAddr.sin_family = AF_INET;
    bindAddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    bindAddr.sin_port = 0;
    ASSERT_EQ(bind(listenFd.Fd, reinterpret_cast<const sockaddr*>(&bindAddr), sizeof(bindAddr)), 0);
    ASSERT_EQ(listen(listenFd.Fd, 4), 0);
    socklen_t len = sizeof(bindAddr);
    ASSERT_EQ(getsockname(listenFd.Fd, reinterpret_cast<sockaddr*>(&bindAddr), &len), 0);
    const std::uint16_t backendPort = ntohs(bindAddr.sin_port);

    std::string capturedRequest;
    std::jthread backend(
        [&]()
        {
            sockaddr_in cli{};
            socklen_t cliLen = sizeof(cli);
            UniqueFd c(accept(listenFd.Fd, reinterpret_cast<sockaddr*>(&cli), &cliLen));
            if (c.Fd < 0)
            {
                return;
            }
            char buf[2048];
            const ssize_t n = recv(c.Fd, buf, sizeof(buf), 0);
            if (n > 0)
            {
                capturedRequest.assign(buf, static_cast<std::size_t>(n));
            }
            const std::string resp =
                "HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\ntls";
            (void)send(c.Fd, resp.data(), resp.size(), MSG_NOSIGNAL);
        });

    const tailgate::serve::ServeConfig config{
        .ListenPort = 0,
        .LocalHost = "127.0.0.1",
        .LocalPort = backendPort,
        .PathPrefix = "/",
        .UseTls = true,
    };
    ServeServer server("127.0.0.1",
                       config,
                       {},
                       std::string(tailgate::tests::fakes::IngressCertificate),
                       std::string(tailgate::tests::fakes::IngressPrivateKey));
    ASSERT_NE(server.ListenPort(), 0);

    UniqueFd client(socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0));
    ASSERT_GE(client.Fd, 0);
    sockaddr_in srvAddr{};
    srvAddr.sin_family = AF_INET;
    srvAddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    srvAddr.sin_port = htons(server.ListenPort());
    ASSERT_EQ(connect(client.Fd, reinterpret_cast<const sockaddr*>(&srvAddr), sizeof(srvAddr)), 0);

    tailgate::linux_frontend::FdStream rawClient(client.Fd);
    rawClient.SetReadTimeout(std::chrono::seconds(5));
    const std::string caPemString(tailgate::tests::fakes::IngressCertificate);
    const std::vector<std::uint8_t> caPem(caPemString.begin(), caPemString.end());
    tailgate::net::tls::TlsStream tlsClient(rawClient, "node.example.ts.net", caPem, true);
    const std::string req =
        "GET /secure HTTP/1.1\r\nHost: node.example.ts.net\r\nConnection: close\r\n\r\n";
    std::size_t written = 0;
    while (written < req.size())
    {
        const auto sent = tlsClient.TryWriteSome(
            reinterpret_cast<const std::uint8_t*>(req.data() + written), req.size() - written);
        if (sent)
        {
            written += *sent;
        }
    }

    std::string response;
    while (true)
    {
        const auto chunk = tlsClient.TryReadSome(1024);
        if (!chunk)
        {
            continue;
        }
        if (chunk->empty())
        {
            break;
        }
        response.append(reinterpret_cast<const char*>(chunk->data()), chunk->size());
    }

    server.Stop();
    backend.join();

    EXPECT_NE(response.find("200 OK"), std::string::npos);
    EXPECT_NE(response.find("\r\n\r\ntls"), std::string::npos);
    EXPECT_NE(capturedRequest.find("X-Forwarded-Proto: https\r\n"), std::string::npos);
}
#endif
