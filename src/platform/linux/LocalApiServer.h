#pragma once

#include <optional>
#include <string>

#include <tailgate/base/EventLoop.h>

#include "State.h"
#include "UniqueFd.h"
#include "event/EventRegistry.h"

namespace tailgate::linux_frontend
{

class LocalApiServer final
{
public:
    LocalApiServer(event::EventRegistry& events, const DaemonStatus& status, std::string socketPath);
    ~LocalApiServer();

    LocalApiServer(const LocalApiServer&) = delete;
    LocalApiServer& operator=(const LocalApiServer&) = delete;

    void ProcessEvent(const base::Event& event);
    [[nodiscard]] const std::string& SocketPath() const noexcept;

private:
    void HandleClient(int clientFd);

    const DaemonStatus& m_status;
    std::string m_socketPath;
    UniqueFd m_listener;
    event::EventHandle m_registration;
};

[[nodiscard]] std::optional<DaemonStatus> TryReadLocalApiStatus();
[[nodiscard]] bool TryRequestLocalApiDown();
[[nodiscard]] bool TryRequestLocalApiReload();

} // namespace tailgate::linux_frontend
