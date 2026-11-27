#include <array>
#include <atomic>
#include <cstdint>
#include <cstring>
#include <format>
#include <string>
#include <thread>
#include <vector>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <gtest/gtest.h>

#include "UniqueFd.h"
#include "UserspaceProxyServer.h"

using tailgate::linux_frontend::UniqueFd;
using tailgate::linux_frontend::UserspaceProxyServer;

namespace
{

UniqueFd ConnectLoopback(std::uint16_t port)
{
    UniqueFd fd(socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0));
    if (fd.Fd < 0)
    {
        return {};
    }
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(port);
    if (connect(fd.Fd, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) != 0)
    {
        return {};
    }
    return fd;
}

bool SendAll(int fd, const void* data, std::size_t len)
{
    const auto* ptr = static_cast<const char*>(data);
    std::size_t off = 0;
    while (off < len)
    {
        const ssize_t n = send(fd, ptr + off, len - off, MSG_NOSIGNAL);
        if (n <= 0)
        {
            return false;
        }
        off += static_cast<std::size_t>(n);
    }
    return true;
}

std::string RecvUntil(int fd, std::size_t expectedBytes)
{
    std::string out;
    char buf[1024];
    while (out.size() < expectedBytes)
    {
        const ssize_t n = recv(fd, buf, sizeof(buf), 0);
        if (n <= 0)
        {
            break;
        }
        out.append(buf, static_cast<std::size_t>(n));
    }
    return out;
}

} // namespace

TEST(Given_UserspaceProxyServer, When_UsingSocks5AndHttpConnectAndPlainHttp_Then_TrafficIsProxied)
{
    // Backend server accepting 3 sequential clients: 2 echo tunnels + 1 HTTP GET check.
    UniqueFd listenFd(socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0));
    ASSERT_GE(listenFd.Fd, 0);
    int yes = 1;
    setsockopt(listenFd.Fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
    sockaddr_in bindAddr{};
    bindAddr.sin_family = AF_INET;
    bindAddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    bindAddr.sin_port = 0;
    ASSERT_EQ(bind(listenFd.Fd, reinterpret_cast<const sockaddr*>(&bindAddr), sizeof(bindAddr)), 0);
    ASSERT_EQ(listen(listenFd.Fd, 8), 0);
    socklen_t addrLen = sizeof(bindAddr);
    ASSERT_EQ(getsockname(listenFd.Fd, reinterpret_cast<sockaddr*>(&bindAddr), &addrLen), 0);
    const std::uint16_t backendPort = ntohs(bindAddr.sin_port);

    std::atomic<bool> backendStop{false};
    std::string capturedHttpReq;
    std::jthread backendThread(
        [&]()
        {
            for (int conn = 0; conn < 3 && !backendStop.load(); ++conn)
            {
                sockaddr_in cli{};
                socklen_t cliLen = sizeof(cli);
                UniqueFd c(accept(listenFd.Fd, reinterpret_cast<sockaddr*>(&cli), &cliLen));
                if (c.Fd < 0)
                {
                    break;
                }
                char buf[1024];
                const ssize_t n = recv(c.Fd, buf, sizeof(buf), 0);
                if (n <= 0)
                {
                    continue;
                }
                std::string received(buf, static_cast<std::size_t>(n));
                if (received.starts_with("GET "))
                {
                    capturedHttpReq = received;
                    const std::string resp =
                        "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\npong";
                    (void)SendAll(c.Fd, resp.data(), resp.size());
                }
                else
                {
                    (void)SendAll(c.Fd, received.data(), received.size());
                }
            }
        });

    UserspaceProxyServer proxy("127.0.0.1:0", "127.0.0.1:0");
    ASSERT_NE(proxy.Socks5Port(), 0);
    ASSERT_NE(proxy.HttpProxyPort(), 0);

    // 1. SOCKS5 CONNECT + echo
    {
        UniqueFd s = ConnectLoopback(proxy.Socks5Port());
        ASSERT_GE(s.Fd, 0);
        const std::array<std::uint8_t, 3> greeting{0x05, 0x01, 0x00};
        ASSERT_TRUE(SendAll(s.Fd, greeting.data(), greeting.size()));
        const std::string sel = RecvUntil(s.Fd, 2);
        ASSERT_EQ(sel.size(), 2U);
        EXPECT_EQ(static_cast<std::uint8_t>(sel[1]), 0x00);

        const std::array<std::uint8_t, 10> req{
            0x05,
            0x01,
            0x00,
            0x01,
            127,
            0,
            0,
            1,
            static_cast<std::uint8_t>(backendPort >> 8U),
            static_cast<std::uint8_t>(backendPort & 0xFFU),
        };
        ASSERT_TRUE(SendAll(s.Fd, req.data(), req.size()));
        const std::string rep = RecvUntil(s.Fd, 10);
        ASSERT_EQ(rep.size(), 10U);
        EXPECT_EQ(static_cast<std::uint8_t>(rep[1]), 0x00);

        const std::string ping = "hello-socks5";
        ASSERT_TRUE(SendAll(s.Fd, ping.data(), ping.size()));
        EXPECT_EQ(RecvUntil(s.Fd, ping.size()), ping);
    }

    // 2. HTTP CONNECT + echo
    {
        UniqueFd c = ConnectLoopback(proxy.HttpProxyPort());
        ASSERT_GE(c.Fd, 0);
        const std::string req =
            std::format("CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
                        backendPort,
                        backendPort);
        ASSERT_TRUE(SendAll(c.Fd, req.data(), req.size()));
        std::string head;
        char ch = 0;
        while (head.find("\r\n\r\n") == std::string::npos && recv(c.Fd, &ch, 1, 0) == 1)
        {
            head.push_back(ch);
        }
        EXPECT_NE(head.find("200"), std::string::npos);
        const std::string ping = "hello-connect";
        ASSERT_TRUE(SendAll(c.Fd, ping.data(), ping.size()));
        EXPECT_EQ(RecvUntil(c.Fd, ping.size()), ping);
    }

    // 3. Plain HTTP GET forwarding
    {
        UniqueFd h = ConnectLoopback(proxy.HttpProxyPort());
        ASSERT_GE(h.Fd, 0);
        const std::string req = std::format(
            "GET http://127.0.0.1:{}/ping HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n"
            "Proxy-Connection: keep-alive\r\n\r\n",
            backendPort,
            backendPort);
        ASSERT_TRUE(SendAll(h.Fd, req.data(), req.size()));
        std::string resp;
        char buf[512];
        ssize_t n = 0;
        while ((n = recv(h.Fd, buf, sizeof(buf), 0)) > 0)
        {
            resp.append(buf, static_cast<std::size_t>(n));
        }
        EXPECT_NE(resp.find("pong"), std::string::npos);
    }

    proxy.Stop();
    backendStop.store(true);
    listenFd.Reset();
    backendThread.join();
    EXPECT_NE(capturedHttpReq.find("GET /ping HTTP/1.1\r\n"), std::string::npos);
    EXPECT_EQ(capturedHttpReq.find("Proxy-Connection"), std::string::npos);
}
