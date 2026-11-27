#pragma once

#include <cstdint>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace tailgate::linux_frontend::impl
{

class CaBundleNotFound final : public std::runtime_error
{
public:
    CaBundleNotFound() : std::runtime_error("no system CA bundle was found")
    {
    }
};

void SetCaBundlePath(std::string path);
[[nodiscard]] std::string ConfiguredCaBundlePath();
[[nodiscard]] std::vector<std::uint8_t>
LoadCaBundle(std::optional<std::string_view> explicitPath = std::nullopt);

} // namespace tailgate::linux_frontend::impl
