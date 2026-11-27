extern "C"
{
#include "wireguard-platform.h"
}

#include <atomic>
#include <chrono>
#include <climits>
#include <cstddef>
#include <cstdint>

#include <sodium.h>

namespace
{

constexpr std::uint64_t Tai64UnixEpochOffset = 0x400000000000000aULL;
constexpr int Tai64SecondsSize = 8;
constexpr int Tai64NanosecondsSize = 4;
std::atomic<std::int64_t> g_lastTai64Nanos{0};

} // namespace

extern "C"
{

    std::uint32_t wireguard_sys_now()
    {
        const auto now = std::chrono::steady_clock::now().time_since_epoch();
        return static_cast<std::uint32_t>(
            std::chrono::duration_cast<std::chrono::milliseconds>(now).count());
    }

    void wireguard_random_bytes(void* bytes, std::size_t size)
    {
        randombytes_buf(bytes, size);
    }

    void wireguard_tai64n_now(std::uint8_t* output)
    {
        const auto now = std::chrono::duration_cast<std::chrono::nanoseconds>(
                             std::chrono::system_clock::now().time_since_epoch())
                             .count();
        // Enforce strict nanosecond monotonicity across rapid handshakes or NTP steps
        // so peer replay windows do not reject legitimate rekeys on equal timestamps.
        std::int64_t previous = g_lastTai64Nanos.load(std::memory_order_relaxed);
        std::int64_t effective = 0;
        do
        {
            effective = (now > previous) ? now : (previous + 1);
        } while (!g_lastTai64Nanos.compare_exchange_weak(
            previous, effective, std::memory_order_relaxed, std::memory_order_relaxed));

        const std::uint64_t taiSeconds =
            static_cast<std::uint64_t>(effective / 1000000000LL) + Tai64UnixEpochOffset;
        const std::uint32_t nanos = static_cast<std::uint32_t>(effective % 1000000000LL);

        for (int index = 0; index < Tai64SecondsSize; ++index)
        {
            output[index] = static_cast<std::uint8_t>(taiSeconds >>
                                                      ((Tai64SecondsSize - 1 - index) * CHAR_BIT));
        }
        for (int index = 0; index < Tai64NanosecondsSize; ++index)
        {
            output[Tai64SecondsSize + index] =
                static_cast<std::uint8_t>(nanos >> ((Tai64NanosecondsSize - 1 - index) * CHAR_BIT));
        }
    }

    bool wireguard_is_under_load()
    {
        return false;
    }

} // extern "C"
