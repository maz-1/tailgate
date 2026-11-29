#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>

#include <tailgate/base/EventLoop.h>
#include <tailgate/types/nettype/PacketBuffer.h>

namespace tailgate::wgengine::tstun
{

enum class DeviceIoResult
{
    Complete,
    WouldBlock,
    Closed,
};

struct DeviceReadResult
{
    DeviceIoResult Result = DeviceIoResult::WouldBlock;
    // Pooled storage the device reads straight into; no per-packet copy or allocation.
    tailgate::types::nettype::PacketBuffer Packet;
};

struct DeviceOptions
{
    std::string Name;
    tailgate::base::EventToken ReadinessToken;
};

class Device
{
public:
    virtual ~Device();

    [[nodiscard]] virtual bool Open(const DeviceOptions& options) = 0;
    [[nodiscard]] virtual DeviceReadResult TryRead(std::size_t maximumPacketSize) = 0;
    [[nodiscard]] virtual DeviceIoResult TryWrite(std::span<const std::uint8_t> packet) = 0;
    virtual void SetWriteInterest(bool enabled) = 0;
    virtual void Close() noexcept = 0;
};

} // namespace tailgate::wgengine::tstun
