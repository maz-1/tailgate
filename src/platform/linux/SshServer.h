#pragma once

#include <atomic>
#include <cstdint>
#include <functional>
#include <mutex>
#include <string>
#include <thread>

#include <tailgate/ssh/SshCrypto.h>
#include <tailgate/ssh/SshSession.h>
#include <tailgate/types/netmap/NetworkMap.h>

#include "UniqueFd.h"

namespace tailgate::linux_frontend
{

inline constexpr std::uint16_t TailscaleSshPort = 22;

class SshServer final
{
public:
    using CustomAuthorizeFn = std::function<ssh::SshAuthDecision(
        const std::string& remoteIp, const std::string& requestedUser)>;

    explicit SshServer(const std::string& listenAddress,
                       std::uint16_t port = TailscaleSshPort,
                       ssh::Ed25519HostKey hostKey = LoadOrCreateSshHostKey(),
                       CustomAuthorizeFn customAuthorize = {});
    ~SshServer();

    SshServer(const SshServer&) = delete;
    SshServer& operator=(const SshServer&) = delete;

    [[nodiscard]] static ssh::Ed25519HostKey LoadOrCreateSshHostKey();

    void UpdateNetwork(types::netmap::NetworkConfig network);
    [[nodiscard]] std::uint16_t Port() const noexcept
    {
        return m_port;
    }
    [[nodiscard]] const ssh::Ed25519HostKey& HostKey() const noexcept
    {
        return m_hostKey;
    }
    void Stop() noexcept;

private:
    void RunAcceptLoop();
    void ServeClient(UniqueFd clientFd, std::string remoteIp);
    [[nodiscard]] ssh::SshAuthDecision Authorize(const std::string& remoteIp,
                                                 std::string_view requestedUser);

    ssh::Ed25519HostKey m_hostKey;
    CustomAuthorizeFn m_customAuthorize;
    std::mutex m_networkMutex;
    types::netmap::NetworkConfig m_network;
    UniqueFd m_listenFd;
    UniqueFd m_wakeRead;
    UniqueFd m_wakeWrite;
    std::uint16_t m_port = 0;
    std::atomic<bool> m_stopping{false};
    std::jthread m_worker;
};

} // namespace tailgate::linux_frontend
