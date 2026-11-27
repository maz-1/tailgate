#pragma once

#include <cstddef>
#include <cstdint>
#include <vector>

namespace tailgate::base
{

// Fixed-capacity packet buffer pool to avoid hot-path heap churn on embedded devices.
class PacketPool final
{
public:
    static constexpr std::size_t DefaultMaxBufferCapacity = 4096;

    explicit PacketPool(std::size_t maxSlots = 64,
                        std::size_t maxBufferCapacity = DefaultMaxBufferCapacity) noexcept
        : m_maxSlots(maxSlots), m_maxBufferCapacity(maxBufferCapacity)
    {
    }

    [[nodiscard]] std::vector<std::uint8_t> Acquire(std::size_t size)
    {
        if (!m_free.empty())
        {
            std::vector<std::uint8_t> buffer = std::move(m_free.back());
            m_free.pop_back();
            buffer.resize(size);
            return buffer;
        }
        std::vector<std::uint8_t> buffer;
        buffer.reserve(size <= m_maxBufferCapacity ? m_maxBufferCapacity : size);
        buffer.resize(size);
        return buffer;
    }

    void Release(std::vector<std::uint8_t>&& buffer) noexcept
    {
        if (m_free.size() >= m_maxSlots || buffer.capacity() > m_maxBufferCapacity)
        {
            return;
        }
        buffer.clear();
        m_free.push_back(std::move(buffer));
    }

    [[nodiscard]] std::size_t PooledCount() const noexcept
    {
        return m_free.size();
    }

    [[nodiscard]] std::size_t MaxSlots() const noexcept
    {
        return m_maxSlots;
    }

private:
    std::size_t m_maxSlots;
    std::size_t m_maxBufferCapacity;
    std::vector<std::vector<std::uint8_t>> m_free;
};

} // namespace tailgate::base
