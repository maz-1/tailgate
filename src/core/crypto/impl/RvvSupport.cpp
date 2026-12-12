#include "RvvSupport.h"

#include "Keccak1600Rvv.h"
#include "MlKemNttRvv.h"

#include <cstddef>
#include <cstdint>

#if defined(__linux__)
#include <sys/auxv.h>
#include <sys/prctl.h>
#include <unistd.h>
#endif

extern "C" std::size_t TailgateRvvVlen32() noexcept;

namespace tailgate::crypto::detail
{
namespace
{

bool DetectRvv() noexcept
{
#if defined(__linux__)
    // UAPI values are defined here to support cross toolchains with older kernel headers.
    constexpr unsigned long VectorHwcap = 1UL << ('V' - 'A');
    constexpr long HwprobeSyscall = 258;
    constexpr int VectorGetControl = 70;
    constexpr int VectorControlMask = 3;
    constexpr int VectorControlOff = 1;
    constexpr std::int64_t StandardExtensions = 4;
    constexpr std::int64_t VendorExtensions = 11;
    constexpr std::uint64_t StandardVector = 1ULL << 2;
    constexpr std::uint64_t VendorVector = 1ULL << 0;
    struct Probe
    {
        std::int64_t key;
        std::uint64_t value;
    };
    Probe probes[] = {{StandardExtensions, 0}, {VendorExtensions, 0}};
    const bool probed = syscall(HwprobeSyscall, probes, 2, 0, nullptr, 0) == 0;
    const RvvCpuFeatures features{(getauxval(AT_HWCAP) & VectorHwcap) != 0,
                                  probed && probes[0].key == StandardExtensions,
                                  probed && (probes[0].value & StandardVector) != 0,
                                  probed && probes[1].key == VendorExtensions,
                                  probed && (probes[1].value & VendorVector) != 0};
#if defined(TAILGATE_RVV_CONVERTED)
    constexpr bool Converted = true;
#else
    constexpr bool Converted = false;
#endif
    bool supported = RvvCpuSupports(features, Converted);
#if defined(__riscv_vector) && !defined(TAILGATE_RVV_CONVERTED)
    // The whole program already requires V when the target baseline includes it.
    supported = supported || (!features.standardKnown && features.hwcapVector);
#endif
    if (!supported)
    {
        return false;
    }
    const int control = prctl(VectorGetControl, 0, 0, 0, 0);
    if (control >= 0 && (control & VectorControlMask) == VectorControlOff)
    {
        return false;
    }
#elif defined(__riscv_vector) && !defined(TAILGATE_RVV_CONVERTED)
    constexpr bool Converted = false;
#else
    return false;
#endif

#if defined(__linux__) || (defined(__riscv_vector) && !defined(TAILGATE_RVV_CONVERTED))
    const std::size_t lanes = TailgateRvvVlen32();
    return Converted ? lanes == 4 : lanes >= 4;
#endif
}

} // namespace

bool RvvAvailable() noexcept
{
    static thread_local const bool available = DetectRvv();
    return available;
}

} // namespace tailgate::crypto::detail

extern "C" int TailgateRvvAvailable() noexcept
{
    return tailgate::crypto::detail::RvvAvailable();
}

extern "C" std::size_t TailgateKeccakVlen64() noexcept;

extern "C" int TailgateKeccakRvvAvailable() noexcept
{
    // Do not execute even the e64 probe until the ISA version and OS agree.
    // Draft lowering uses VLMAX, whereas standard RVV explicitly requests VL=2.
    if (!TailgateRvvAvailable())
    {
        return false;
    }
    static thread_local const std::size_t lanes = TailgateKeccakVlen64();
#if defined(TAILGATE_RVV_CONVERTED)
    return lanes == 2;
#else
    return lanes >= 2;
#endif
}
