#pragma once

#include <atomic>
#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#include "UniqueFd.h"

namespace tailgate::linux_frontend
{

struct UserspaceProxyListen
{
    std::string Host = "127.0.0.1";
    std::uint16_t Port = 0;
};

[[nodiscard]] std::optional<UserspaceProxyListen> ParseProxyListenSpec(std::string_view spec);

// Localhost/userspace SOCKS5 + HTTP outbound proxy listener for environments without /dev/net/tun.
class UserspaceProxyServer final
{
public:
    using DialTargetFn = std::function<UniqueFd(const std::string& host, std::uint16_t port)>;

    UserspaceProxyServer(std::string socks5ListenSpec,
                         std::string httpProxyListenSpec,
                         DialTargetFn dialer = {});
    ~UserspaceProxyServer();

    UserspaceProxyServer(const UserspaceProxyServer&) = delete;
    UserspaceProxyServer& operator=(const UserspaceProxyServer&) = delete;

    [[nodiscard]] std::uint16_t Socks5Port() const noexcept;
    [[nodiscard]] std::uint16_t HttpProxyPort() const noexcept;
    void Stop() noexcept;

private:
    struct Listener
    {
        UniqueFd Fd;
        std::uint16_t Port = 0;
        bool IsHttp = false;
    };

    void Run();
    void HandleClient(UniqueFd clientFd, bool isHttp) const;

    DialTargetFn m_dialer;
    UniqueFd m_wakePipeRead;
    UniqueFd m_wakePipeWrite;
    std::vector<Listener> m_listeners;
    std::uint16_t m_socks5Port = 0;
    std::uint16_t m_httpProxyPort = 0;
    std::atomic<bool> m_stopping{false};
    std::jthread m_worker;
};

} // namespace tailgate::linux_frontend
