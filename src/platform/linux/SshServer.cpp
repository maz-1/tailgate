#include "SshServer.h"

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <stdexcept>
#include <system_error>
#include <vector>

#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdlib.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>

#include <tailgate/base/Logging.h>
#include <tailgate/crypto/Crypto.h>
#include <tailgate/net/IpAddress.h>
#include <tailgate/types/netmap/SshPolicy.h>

#include "State.h"

namespace tailgate::linux_frontend
{
namespace
{

constexpr int ListenBacklog = 16;

bool WriteAll(int fd, std::span<const std::uint8_t> data) noexcept
{
    std::size_t offset = 0;
    while (offset < data.size())
    {
        const ssize_t n = write(fd, data.data() + offset, data.size() - offset);
        if (n < 0)
        {
            if (errno == EINTR)
            {
                continue;
            }
            return false;
        }
        offset += static_cast<std::size_t>(n);
    }
    return true;
}

std::string PeerAddressFromSockaddr(const sockaddr_storage& ss)
{
    std::array<char, INET6_ADDRSTRLEN> buf{};
    if (ss.ss_family == AF_INET)
    {
        const auto* addr = reinterpret_cast<const sockaddr_in*>(&ss);
        if (inet_ntop(AF_INET, &addr->sin_addr, buf.data(), buf.size()))
        {
            return buf.data();
        }
    }
    else if (ss.ss_family == AF_INET6)
    {
        const auto* addr = reinterpret_cast<const sockaddr_in6*>(&ss);
        if (inet_ntop(AF_INET6, &addr->sin6_addr, buf.data(), buf.size()))
        {
            return buf.data();
        }
    }
    return {};
}

struct ChildProcess
{
    pid_t Pid = -1;
    UniqueFd StdinWrite;
    UniqueFd StdoutRead;
    bool IsPty = false;
    bool Exited = false;
    int ExitCode = 0;
};

ChildProcess SpawnShellOrExec(const ssh::SshSessionRequest& req)
{
    ChildProcess child;
    if (req.Pty)
    {
        int master = posix_openpt(O_RDWR | O_NOCTTY | O_CLOEXEC);
        if (master >= 0 && grantpt(master) == 0 && unlockpt(master) == 0)
        {
            std::array<char, 128> slaveName{};
            if (ptsname_r(master, slaveName.data(), slaveName.size()) == 0)
            {
                const pid_t pid = fork();
                if (pid == 0)
                {
                    close(master);
                    (void)setsid();
                    const int slave = open(slaveName.data(), O_RDWR);
                    if (slave < 0)
                    {
                        _exit(127);
                    }
                    (void)ioctl(slave, TIOCSCTTY, 0);
                    winsize ws{};
                    ws.ws_col = static_cast<unsigned short>(req.Pty->Columns);
                    ws.ws_row = static_cast<unsigned short>(req.Pty->Rows);
                    (void)ioctl(slave, TIOCSWINSZ, &ws);
                    (void)dup2(slave, STDIN_FILENO);
                    (void)dup2(slave, STDOUT_FILENO);
                    (void)dup2(slave, STDERR_FILENO);
                    if (slave > STDERR_FILENO)
                    {
                        close(slave);
                    }
                    if (!req.Pty->Term.empty())
                    {
                        setenv("TERM", req.Pty->Term.c_str(), 1);
                    }
                    for (const auto& [k, v] : req.Env)
                    {
                        setenv(k.c_str(), v.c_str(), 1);
                    }
                    if (req.IsExec)
                    {
                        execl("/bin/sh", "sh", "-c", req.Command.c_str(), nullptr);
                    }
                    else
                    {
                        execl("/bin/sh", "sh", "-i", nullptr);
                    }
                    _exit(127);
                }
                if (pid > 0)
                {
                    child.Pid = pid;
                    child.StdinWrite = UniqueFd(master);
                    child.StdoutRead = UniqueFd(dup(master));
                    child.IsPty = true;
                    return child;
                }
            }
        }
        if (master >= 0)
        {
            close(master);
        }
        return child;
    }

    int stdinPipe[2]{-1, -1};
    int stdoutPipe[2]{-1, -1};
    if (pipe2(stdinPipe, O_CLOEXEC) != 0 || pipe2(stdoutPipe, O_CLOEXEC) != 0)
    {
        if (stdinPipe[0] >= 0)
        {
            close(stdinPipe[0]);
            close(stdinPipe[1]);
        }
        if (stdoutPipe[0] >= 0)
        {
            close(stdoutPipe[0]);
            close(stdoutPipe[1]);
        }
        return child;
    }
    const pid_t pid = fork();
    if (pid == 0)
    {
        (void)dup2(stdinPipe[0], STDIN_FILENO);
        (void)dup2(stdoutPipe[1], STDOUT_FILENO);
        (void)dup2(stdoutPipe[1], STDERR_FILENO);
        close(stdinPipe[0]);
        close(stdinPipe[1]);
        close(stdoutPipe[0]);
        close(stdoutPipe[1]);
        for (const auto& [k, v] : req.Env)
        {
            setenv(k.c_str(), v.c_str(), 1);
        }
        if (req.IsExec)
        {
            execl("/bin/sh", "sh", "-c", req.Command.c_str(), nullptr);
        }
        else
        {
            execl("/bin/sh", "sh", nullptr);
        }
        _exit(127);
    }
    close(stdinPipe[0]);
    close(stdoutPipe[1]);
    if (pid > 0)
    {
        child.Pid = pid;
        child.StdinWrite = UniqueFd(stdinPipe[1]);
        child.StdoutRead = UniqueFd(stdoutPipe[0]);
        return child;
    }
    close(stdinPipe[1]);
    close(stdoutPipe[0]);
    return child;
}

} // namespace

ssh::Ed25519HostKey SshServer::LoadOrCreateSshHostKey()
{
    if (IsMemoryStateEnabled())
    {
        return ssh::Ed25519HostKey::Generate();
    }
    const std::string dir = StateDirectory();
    const std::string path = (std::filesystem::path(dir) / "ssh_host_ed25519_key").string();
    {
        std::ifstream input(path, std::ios::binary);
        if (input)
        {
            std::string hex;
            std::getline(input, hex);
            const auto decoded = crypto::HexToBytes(hex);
            if (decoded.size() == 32)
            {
                ssh::Ed25519HostKey::SeedBytes seed{};
                std::copy_n(decoded.begin(), 32, seed.begin());
                return ssh::Ed25519HostKey::FromSeed(seed);
            }
        }
    }
    const ssh::Ed25519HostKey key = ssh::Ed25519HostKey::Generate();
    std::error_code ec;
    std::filesystem::create_directories(dir, ec);
    const int fd = open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd >= 0)
    {
        const std::string hex = crypto::BytesToHex(key.Seed().data(), key.Seed().size()) + "\n";
        if (write(fd, hex.data(), hex.size()) >= 0)
        {
            (void)fsync(fd);
        }
        close(fd);
    }
    return key;
}

SshServer::SshServer(const std::string& listenAddress,
                     std::uint16_t port,
                     ssh::Ed25519HostKey hostKey,
                     CustomAuthorizeFn customAuthorize)
    : m_hostKey(std::move(hostKey)), m_customAuthorize(std::move(customAuthorize))
{
    const auto ip = net::IpAddress::TryParse(listenAddress);
    if (!ip)
    {
        throw std::invalid_argument("invalid SSH listen address: " + listenAddress);
    }
    int wake[2]{-1, -1};
    if (pipe2(wake, O_CLOEXEC | O_NONBLOCK) != 0)
    {
        throw std::system_error(errno, std::generic_category());
    }
    m_wakeRead = UniqueFd(wake[0]);
    m_wakeWrite = UniqueFd(wake[1]);

    const bool isV6 = ip->Family() == net::AddressFamily::Ipv6;
    m_listenFd = UniqueFd(socket(isV6 ? AF_INET6 : AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0));
    if (m_listenFd.Fd < 0)
    {
        throw std::system_error(errno, std::generic_category());
    }
    int reuse = 1;
    (void)setsockopt(m_listenFd.Fd, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));
    if (isV6)
    {
        sockaddr_in6 addr{};
        addr.sin6_family = AF_INET6;
        addr.sin6_port = htons(port);
        const auto bytes = ip->Bytes();
        std::memcpy(&addr.sin6_addr, bytes.data(), bytes.size());
        if (bind(m_listenFd.Fd, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) != 0 ||
            listen(m_listenFd.Fd, ListenBacklog) != 0)
        {
            throw std::system_error(errno, std::generic_category());
        }
        socklen_t addrLen = sizeof(addr);
        if (getsockname(m_listenFd.Fd, reinterpret_cast<sockaddr*>(&addr), &addrLen) == 0)
        {
            m_port = ntohs(addr.sin6_port);
        }
    }
    else
    {
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_port = htons(port);
        const auto bytes = ip->Bytes();
        std::memcpy(&addr.sin_addr, bytes.data(), bytes.size());
        if (bind(m_listenFd.Fd, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) != 0 ||
            listen(m_listenFd.Fd, ListenBacklog) != 0)
        {
            throw std::system_error(errno, std::generic_category());
        }
        socklen_t addrLen = sizeof(addr);
        if (getsockname(m_listenFd.Fd, reinterpret_cast<sockaddr*>(&addr), &addrLen) == 0)
        {
            m_port = ntohs(addr.sin_port);
        }
    }
    m_worker = std::jthread([this]() { RunAcceptLoop(); });
}

SshServer::~SshServer()
{
    Stop();
}

void SshServer::UpdateNetwork(types::netmap::NetworkConfig network)
{
    std::lock_guard lock(m_networkMutex);
    m_network = std::move(network);
}

void SshServer::Stop() noexcept
{
    const bool wasStopping = m_stopping.exchange(true);
    if (!wasStopping && m_wakeWrite.Fd >= 0)
    {
        const std::uint8_t byte = 1;
        if (write(m_wakeWrite.Fd, &byte, 1) < 0)
        {
        }
    }
    if (m_worker.joinable())
    {
        m_worker.join();
    }
    m_listenFd.Reset();
}

ssh::SshAuthDecision SshServer::Authorize(const std::string& remoteIp, std::string_view requestedUser)
{
    if (m_customAuthorize)
    {
        return m_customAuthorize(remoteIp, std::string(requestedUser));
    }
    std::lock_guard lock(m_networkMutex);
    const auto addr = net::IpAddress::TryParse(remoteIp);
    if (!addr)
    {
        return {};
    }
    const auto peerIndex = m_network.FindPeerAddress(*addr);
    if (!peerIndex || *peerIndex >= m_network.Peers().size())
    {
        return {};
    }
    const auto decision = types::netmap::EvaluateSshPolicy(
        m_network.GetSshPolicy(), m_network, m_network.Peers()[*peerIndex], requestedUser);
    return ssh::SshAuthDecision{
        .Allowed = decision.Allowed,
        .BannerMessage = decision.Message,
    };
}

void SshServer::RunAcceptLoop()
{
    while (!m_stopping.load(std::memory_order_relaxed))
    {
        std::array<pollfd, 2> fds{
            pollfd{.fd = m_wakeRead.Fd, .events = POLLIN, .revents = 0},
            pollfd{.fd = m_listenFd.Fd, .events = POLLIN, .revents = 0},
        };
        const int ready = poll(fds.data(), fds.size(), -1);
        if (ready < 0)
        {
            if (errno == EINTR)
            {
                continue;
            }
            break;
        }
        if ((fds[0].revents & POLLIN) != 0)
        {
            break;
        }
        if ((fds[1].revents & POLLIN) == 0)
        {
            continue;
        }
        while (!m_stopping.load(std::memory_order_relaxed))
        {
            sockaddr_storage ss{};
            socklen_t ssLen = sizeof(ss);
            UniqueFd client(
                accept4(m_listenFd.Fd, reinterpret_cast<sockaddr*>(&ss), &ssLen, SOCK_CLOEXEC));
            if (client.Fd < 0)
            {
                break;
            }
            std::string remoteIp = PeerAddressFromSockaddr(ss);
            std::thread([this, fd = std::move(client), ip = std::move(remoteIp)]() mutable
                        { ServeClient(std::move(fd), ip); })
                .detach();
        }
    }
}

void SshServer::ServeClient(UniqueFd clientFd, std::string remoteIp)
{
    ChildProcess child;
    ssh::SshServerCallbacks callbacks;
    callbacks.AuthorizeUser = [this, &remoteIp](std::string_view user)
    { return Authorize(remoteIp, user); };
    callbacks.StartSession = [&child](const ssh::SshSessionRequest& req)
    {
        child = SpawnShellOrExec(req);
        return child.Pid > 0;
    };
    callbacks.OnChannelInput = [&child](std::span<const std::uint8_t> data)
    {
        if (child.StdinWrite.Fd >= 0)
        {
            (void)WriteAll(child.StdinWrite.Fd, data);
        }
    };
    callbacks.OnWindowChange = [&child](std::uint32_t cols, std::uint32_t rows)
    {
        if (child.IsPty && child.StdinWrite.Fd >= 0)
        {
            winsize ws{};
            ws.ws_col = static_cast<unsigned short>(cols);
            ws.ws_row = static_cast<unsigned short>(rows);
            (void)ioctl(child.StdinWrite.Fd, TIOCSWINSZ, &ws);
        }
    };
    callbacks.OnChannelEof = [&child]()
    {
        if (!child.IsPty)
        {
            child.StdinWrite.Reset();
        }
    };

    ssh::SshServerSession session(m_hostKey, std::move(callbacks));
    if (!WriteAll(clientFd.Fd, session.InitialBanner()))
    {
        return;
    }

    std::array<std::uint8_t, 8192> buf{};
    while (!m_stopping.load(std::memory_order_relaxed) && !session.Closed())
    {
        std::array<pollfd, 2> fds{};
        nfds_t nfds = 0;
        fds[nfds++] = pollfd{.fd = clientFd.Fd, .events = POLLIN, .revents = 0};
        if (child.StdoutRead.Fd >= 0)
        {
            fds[nfds++] = pollfd{.fd = child.StdoutRead.Fd, .events = POLLIN, .revents = 0};
        }
        const int ready = poll(fds.data(), nfds, 100);
        if (ready < 0 && errno != EINTR)
        {
            break;
        }
        if ((fds[0].revents & (POLLIN | POLLHUP | POLLERR)) != 0)
        {
            const ssize_t n = recv(clientFd.Fd, buf.data(), buf.size(), 0);
            if (n <= 0)
            {
                break;
            }
            (void)session.Feed(std::span<const std::uint8_t>(buf.data(), static_cast<std::size_t>(n)));
        }
        if (nfds > 1 && (fds[1].revents & (POLLIN | POLLHUP | POLLERR)) != 0)
        {
            const ssize_t n = read(child.StdoutRead.Fd, buf.data(), buf.size());
            if (n > 0)
            {
                session.SendChannelData(
                    std::span<const std::uint8_t>(buf.data(), static_cast<std::size_t>(n)));
            }
            else if (n == 0 || errno != EINTR)
            {
                child.StdoutRead.Reset();
            }
        }
        if (child.Pid > 0 && !child.Exited && child.StdoutRead.Fd < 0)
        {
            int status = 0;
            const pid_t w = waitpid(child.Pid, &status, WNOHANG);
            if (w == child.Pid)
            {
                child.Exited = true;
                child.ExitCode = WIFEXITED(status) ? WEXITSTATUS(status) : 128;
                session.SendExitStatus(static_cast<std::uint32_t>(child.ExitCode));
                session.SendChannelEofAndClose();
            }
        }
        else if (child.Pid > 0 && !child.Exited)
        {
            int status = 0;
            const pid_t w = waitpid(child.Pid, &status, WNOHANG);
            if (w == child.Pid)
            {
                child.Exited = true;
                child.ExitCode = WIFEXITED(status) ? WEXITSTATUS(status) : 128;
                // Drain remaining buffered child stdout before closing channel.
                if (child.StdoutRead.Fd >= 0)
                {
                    while (true)
                    {
                        pollfd pfd{.fd = child.StdoutRead.Fd, .events = POLLIN, .revents = 0};
                        if (poll(&pfd, 1, 20) <= 0 || (pfd.revents & POLLIN) == 0)
                        {
                            break;
                        }
                        const ssize_t n = read(child.StdoutRead.Fd, buf.data(), buf.size());
                        if (n <= 0)
                        {
                            break;
                        }
                        session.SendChannelData(
                            std::span<const std::uint8_t>(buf.data(), static_cast<std::size_t>(n)));
                    }
                    child.StdoutRead.Reset();
                }
                session.SendExitStatus(static_cast<std::uint32_t>(child.ExitCode));
                session.SendChannelEofAndClose();
            }
        }

        const std::vector<std::uint8_t> outgoing = session.TakeOutput();
        if (!outgoing.empty() && !WriteAll(clientFd.Fd, outgoing))
        {
            break;
        }
    }

    if (child.Pid > 0 && !child.Exited)
    {
        (void)kill(child.Pid, SIGKILL);
        int status = 0;
        (void)waitpid(child.Pid, &status, 0);
    }
}

} // namespace tailgate::linux_frontend
