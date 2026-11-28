#pragma once

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <functional>
#include <mutex>
#include <string>
#include <thread>

#include <tailgate/serve/ServeConfig.h>
#include <tailgate/types/netmap/NetworkMap.h>

#include "UniqueFd.h"

namespace tailgate::linux_frontend
{

class ServeServer final
{
public:
    using PeerIdentityFn = std::function<std::pair<std::string, std::string>(
        const std::string& remoteIp)>;

    ServeServer(const std::string& listenAddress,
                serve::ServeConfig config,
                PeerIdentityFn peerLookup = {});
    ~ServeServer();

    ServeServer(const ServeServer&) = delete;
    ServeServer& operator=(const ServeServer&) = delete;

    void UpdateNetwork(types::netmap::NetworkConfig network);
    [[nodiscard]] std::uint16_t ListenPort() const noexcept
    {
        return m_listenPort;
    }
    void Stop() noexcept;

private:
    void RunAcceptLoop();
    void HandleClient(UniqueFd clientFd, std::string remoteIp);
    [[nodiscard]] std::pair<std::string, std::string> LookupPeer(const std::string& remoteIp);

    serve::ServeConfig m_config;
    PeerIdentityFn m_peerLookup;
    std::mutex m_networkMutex;
    types::netmap::NetworkConfig m_network;
    UniqueFd m_listenFd;
    UniqueFd m_wakeRead;
    UniqueFd m_wakeWrite;
    std::uint16_t m_listenPort = 0;
    std::atomic<bool> m_stopping{false};
    std::mutex m_clientsMutex;
    std::condition_variable m_clientsIdle;
    std::size_t m_activeClients = 0;
    std::jthread m_worker;
};

} // namespace tailgate::linux_frontend
