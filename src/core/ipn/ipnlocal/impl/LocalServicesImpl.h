#pragma once

#include <map>
#include <memory>
#include <string>

#if TAILGATE_ENABLE_TAILDRIVE
#include <tailgate/drive/FileSystemForLocal.h>
#endif
#include <tailgate/ipn/ipnlocal/LocalServices.h>
#include <tailgate/wgengine/netstack/Stack.h>

namespace tailgate::ipn::ipnlocal::impl
{

class LocalServicesImpl final : public LocalServices
{
public:
#if TAILGATE_ENABLE_TAILDRIVE
    LocalServicesImpl(std::shared_ptr<wgengine::netstack::Stack> stack,
                      std::shared_ptr<drive::FileSystemForLocal> drive,
                      std::shared_ptr<base::TimeProvider> timeProvider);
#else
    LocalServicesImpl(std::shared_ptr<wgengine::netstack::Stack> stack,
                      std::shared_ptr<base::TimeProvider> timeProvider);
#endif
    ~LocalServicesImpl() override;
    void SetNetworkConfig(const types::netmap::NetworkConfig& config) override;
    void Stop() noexcept override;
    [[nodiscard]] bool HandleHostPacket(std::span<const std::uint8_t> packet) override;
    [[nodiscard]] bool HandlePeerPacket(const crypto::Bytes32& authenticatedPeer,
                                        std::span<const std::uint8_t> packet) override;
    void Poll() override;
    [[nodiscard]] std::vector<ServicePacket> TakeOutput(std::size_t maximumPackets) override;
    [[nodiscard]] std::optional<base::TimeProvider::TimePoint> NextDeadline() const override;
    [[nodiscard]] std::unique_ptr<wgengine::netstack::Stream>
    DialTcp(const wgengine::netstack::TcpEndpoint& endpoint) override;

private:
    [[nodiscard]] bool IsService(const net::IpAddress& address) const;
    [[nodiscard]] bool IsSelf(const net::IpAddress& address) const;
    void UpdatePeers(const types::netmap::NetworkConfig& config);

    std::shared_ptr<wgengine::netstack::Stack> m_ownedStack;
#if TAILGATE_ENABLE_TAILDRIVE
    std::shared_ptr<drive::FileSystemForLocal> m_ownedDrive;
#endif
    std::shared_ptr<base::TimeProvider> m_ownedTimeProvider;
    wgengine::netstack::Stack& m_stack;
#if TAILGATE_ENABLE_TAILDRIVE
    drive::FileSystemForLocal& m_drive;
#endif
    base::TimeProvider& m_timeProvider;
    wgengine::netstack::Configuration m_configuration;
    std::string m_selfKey;
    std::map<std::string, crypto::Bytes32> m_peersByAddress;
    bool m_started = false;
    bool m_moreWork = false;
};

} // namespace tailgate::ipn::ipnlocal::impl
