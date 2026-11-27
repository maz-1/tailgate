#pragma once

#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace tailgate::base
{

[[nodiscard]] std::string_view TrimEnd(std::string_view value) noexcept;
[[nodiscard]] std::string_view Trim(std::string_view value) noexcept;
[[nodiscard]] std::string ToLower(std::string_view value);
void ToLowerInPlace(std::string& value) noexcept;
[[nodiscard]] std::string Join(const std::vector<std::string>& items, std::string_view separator);
[[nodiscard]] std::vector<std::string>
Split(std::string_view value, std::string_view delimiters, bool compressEmpty = false);
[[nodiscard]] std::string HexEncodeLower(std::span<const std::uint8_t> bytes);
[[nodiscard]] std::optional<std::vector<std::uint8_t>> HexDecode(std::string_view text);

} // namespace tailgate::base
