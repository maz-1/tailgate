#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <vector>

#include <sys/socket.h>

#include <tailgate/types/nettype/UdpSocket.h>

#include "event/EventRegistry.h"

namespace tailgate::linux_frontend::impl
{

[[nodiscard]] bool ProbeUdpGsoSupport(int fd) noexcept;
[[nodiscard]] std::optional<std::uint16_t> ExtractUdpGroSegmentSize(const msghdr& header) noexcept;
std::size_t
AppendUdpDatagramsFromBuffer(const tailgate::net::Endpoint& source,
                             tailgate::types::nettype::PacketBuffer payload,
                             std::optional<std::uint16_t> groSegmentSize,
                             std::size_t maxDatagramSize,
                             std::vector<tailgate::types::nettype::UdpDatagram>& out);
[[nodiscard]] std::size_t CountCoalescedGsoRun(
    std::span<const tailgate::types::nettype::UdpOutboundDatagram> datagrams) noexcept;

class UdpSocketFactory final : public tailgate::types::nettype::UdpSocketFactory
{
public:
    explicit UdpSocketFactory(
        std::shared_ptr<tailgate::linux_frontend::event::EventRegistry> eventRegistry);

    [[nodiscard]] std::unique_ptr<tailgate::types::nettype::UdpSocket>
    OpenUdpSocket(const tailgate::types::nettype::UdpSocketOptions& options) override;

private:
    std::shared_ptr<tailgate::linux_frontend::event::EventRegistry> m_eventRegistry;
};

} // namespace tailgate::linux_frontend::impl
