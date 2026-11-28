#include <cstdint>
#include <format>
#include <string>
#include <thread>
#include <vector>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <gtest/gtest.h>

#include "PeerDialer.h"
#include "UniqueFd.h"
#if TAILGATE_ENABLE_USERSPACE_NET
#include "UserspaceProxyServer.h"
#endif

using tailgate::linux_frontend::OpenPeerTcpConnection;
using tailgate::linux_frontend::RelayBidirectionalFd;
using tailgate::linux_frontend::ResolveTailnetPeerAddress;
using tailgate::linux_frontend::UniqueFd;

namespace
{

std::pair<UniqueFd, std::uint16_t> OpenEchoServer(bool ipv6)
{
    UniqueFd listenFd(socket(ipv6 ? AF_INET6 : AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0));
    if (listenFd.Fd < 0)
    {
        return {UniqueFd{}, 0};
    }
    int yes = 1;
    (void)setsockopt(listenFd.Fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
    if (ipv6)
    {
        sockaddr_in6 addr{};
        addr.sin6_family = AF_INET6;
        addr.sin6_addr = in6addr_loopback;
        if (bind(listenFd.Fd, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) != 0 ||
            listen(listenFd.Fd, 4) != 0)
        {
            return {UniqueFd{}, 0};
        }
        socklen_t len = sizeof(addr);
        if (getsockname(listenFd.Fd, reinterpret_cast<sockaddr*>(&addr), &len) != 0)
        {
            return {UniqueFd{}, 0};
        }
        return {std::move(listenFd), ntohs(addr.sin6_port)};
    }
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(listenFd.Fd, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) != 0 ||
        listen(listenFd.Fd, 4) != 0)
    {
        return {UniqueFd{}, 0};
    }
    socklen_t len = sizeof(addr);
    if (getsockname(listenFd.Fd, reinterpret_cast<sockaddr*>(&addr), &len) != 0)
    {
        return {UniqueFd{}, 0};
    }
    return {std::move(listenFd), ntohs(addr.sin_port)};
}

std::string RunRelayRoundTrip(int remoteFd, const std::string& payload)
{
    int inPipe[2]{-1, -1};
    int outPipe[2]{-1, -1};
    if (pipe(inPipe) != 0 || pipe(outPipe) != 0)
    {
        return {};
    }
    UniqueFd inRead(inPipe[0]);
    UniqueFd inWrite(inPipe[1]);
    UniqueFd outRead(outPipe[0]);
    UniqueFd outWrite(outPipe[1]);

    if (write(inWrite.Fd, payload.data(), payload.size()) != static_cast<ssize_t>(payload.size()))
    {
        return {};
    }
    inWrite.Reset();

    RelayBidirectionalFd(inRead.Fd, outWrite.Fd, remoteFd);
    outWrite.Reset();

    std::string echoed;
    char buf[512];
    ssize_t n = 0;
    while ((n = read(outRead.Fd, buf, sizeof(buf))) > 0)
    {
        echoed.append(buf, static_cast<std::size_t>(n));
    }
    return echoed;
}

} // namespace

TEST(Given_PeerDialer, When_ResolvingPeerAndRelayingDirectTcp_Then_HandlesIpv4AndIpv6HalfClose)
{
    tailgate::Status status;
    status.Domain = "example.ts.net";
    tailgate::PeerStatus peer;
    peer.Hostname = "echo";
    peer.DnsName = "echo.example.ts.net.";
    peer.Address = "127.0.0.1";
    peer.Addresses = {"127.0.0.1", "::1"};
    status.Peers.push_back(peer);

    EXPECT_EQ(ResolveTailnetPeerAddress(status, "echo"), std::optional<std::string>("127.0.0.1"));
    EXPECT_EQ(ResolveTailnetPeerAddress(status, "echo.example.ts.net."),
              std::optional<std::string>("127.0.0.1"));

    for (const bool useIpv6 : {false, true})
    {
        auto [listenFd, port] = OpenEchoServer(useIpv6);
        ASSERT_GE(listenFd.Fd, 0);
        std::jthread echoThread(
            [&, srv = std::move(listenFd)]() mutable
            {
                UniqueFd c(accept(srv.Fd, nullptr, nullptr));
                if (c.Fd < 0)
                {
                    return;
                }
                char buf[512];
                ssize_t n = 0;
                while ((n = recv(c.Fd, buf, sizeof(buf), 0)) > 0)
                {
                    (void)send(c.Fd, buf, static_cast<std::size_t>(n), MSG_NOSIGNAL);
                }
                (void)shutdown(c.Fd, SHUT_WR);
            });

        UniqueFd peerFd =
            OpenPeerTcpConnection(status, useIpv6 ? "[::1]" : "echo", port);
        ASSERT_GE(peerFd.Fd, 0);
        EXPECT_EQ(RunRelayRoundTrip(peerFd.Fd, "tailgate-nc-test\n"), "tailgate-nc-test\n");
    }
}

#if TAILGATE_ENABLE_USERSPACE_NET
TEST(Given_PeerDialer, When_StatusAdvertisesSocks5Server_Then_OpenPeerTcpTunnelsViaSocks5)
{
    auto [listenFd, backendPort] = OpenEchoServer(false);
    ASSERT_GE(listenFd.Fd, 0);
    std::jthread echoThread(
        [&, srv = std::move(listenFd)]() mutable
        {
            UniqueFd c(accept(srv.Fd, nullptr, nullptr));
            if (c.Fd < 0)
            {
                return;
            }
            char buf[512];
            ssize_t n = 0;
            while ((n = recv(c.Fd, buf, sizeof(buf), 0)) > 0)
            {
                (void)send(c.Fd, buf, static_cast<std::size_t>(n), MSG_NOSIGNAL);
            }
            (void)shutdown(c.Fd, SHUT_WR);
        });

    tailgate::linux_frontend::UserspaceProxyServer proxy("127.0.0.1:0", {});
    ASSERT_NE(proxy.Socks5Port(), 0);

    tailgate::Status status;
    status.Socks5Server = std::format("127.0.0.1:{}", proxy.Socks5Port());
    tailgate::PeerStatus peer;
    peer.Hostname = "backend";
    peer.Address = "127.0.0.1";
    status.Peers.push_back(peer);

    UniqueFd tunneled = OpenPeerTcpConnection(status, "backend", backendPort);
    ASSERT_GE(tunneled.Fd, 0);
    EXPECT_EQ(RunRelayRoundTrip(tunneled.Fd, "socks5-nc\n"), "socks5-nc\n");
    proxy.Stop();
}
#endif
