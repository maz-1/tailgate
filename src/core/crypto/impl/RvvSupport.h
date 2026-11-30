#pragma once

namespace tailgate::crypto::detail
{

struct RvvCpuFeatures
{
    bool hwcapVector;
    bool standardKnown;
    bool standardVector;
    bool translatedKnown;
    bool translatedVector;
};

constexpr bool RvvCpuSupports(const RvvCpuFeatures& features, bool translated) noexcept
{
    if (translated)
    {
        return features.translatedKnown ? features.translatedVector
                                        : features.hwcapVector && !features.standardVector;
    }
    return features.hwcapVector && features.standardKnown && features.standardVector;
}

bool RvvAvailable() noexcept;

} // namespace tailgate::crypto::detail
