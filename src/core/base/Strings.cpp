#include <tailgate/base/Strings.h>

#include <cctype>

namespace tailgate::base
{
namespace
{

constexpr char HexDigits[] = "0123456789abcdef";

int HexValue(char ch) noexcept
{
    if (ch >= '0' && ch <= '9')
    {
        return ch - '0';
    }
    if (ch >= 'a' && ch <= 'f')
    {
        return 10 + (ch - 'a');
    }
    if (ch >= 'A' && ch <= 'F')
    {
        return 10 + (ch - 'A');
    }
    return -1;
}

} // namespace

std::string_view TrimEnd(std::string_view value) noexcept
{
    while (!value.empty() && std::isspace(static_cast<unsigned char>(value.back())) != 0)
    {
        value.remove_suffix(1);
    }
    return value;
}

std::string_view Trim(std::string_view value) noexcept
{
    while (!value.empty() && std::isspace(static_cast<unsigned char>(value.front())) != 0)
    {
        value.remove_prefix(1);
    }
    return TrimEnd(value);
}

std::string ToLower(std::string_view value)
{
    std::string result(value);
    ToLowerInPlace(result);
    return result;
}

void ToLowerInPlace(std::string& value) noexcept
{
    for (char& ch : value)
    {
        ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
    }
}

std::string Join(const std::vector<std::string>& items, std::string_view separator)
{
    if (items.empty())
    {
        return {};
    }
    std::size_t totalSize = separator.size() * (items.size() - 1);
    for (const std::string& item : items)
    {
        totalSize += item.size();
    }
    std::string result;
    result.reserve(totalSize);
    for (std::size_t index = 0; index < items.size(); ++index)
    {
        if (index > 0)
        {
            result.append(separator);
        }
        result.append(items[index]);
    }
    return result;
}

std::vector<std::string>
Split(std::string_view value, std::string_view delimiters, bool compressEmpty)
{
    std::vector<std::string> result;
    if (compressEmpty)
    {
        std::size_t start = 0;
        while (start < value.size())
        {
            start = value.find_first_not_of(delimiters, start);
            if (start == std::string_view::npos)
            {
                break;
            }
            const std::size_t end = value.find_first_of(delimiters, start);
            if (end == std::string_view::npos)
            {
                result.emplace_back(value.substr(start));
                break;
            }
            result.emplace_back(value.substr(start, end - start));
            start = end;
        }
        return result;
    }

    std::size_t start = 0;
    while (true)
    {
        const std::size_t pos = value.find_first_of(delimiters, start);
        if (pos == std::string_view::npos)
        {
            result.emplace_back(value.substr(start));
            break;
        }
        result.emplace_back(value.substr(start, pos - start));
        start = pos + 1;
    }
    return result;
}

std::string HexEncodeLower(std::span<const std::uint8_t> bytes)
{
    std::string result;
    result.reserve(bytes.size() * 2);
    for (const std::uint8_t byte : bytes)
    {
        result.push_back(HexDigits[(byte >> 4U) & 0x0FU]);
        result.push_back(HexDigits[byte & 0x0FU]);
    }
    return result;
}

std::optional<std::vector<std::uint8_t>> HexDecode(std::string_view text)
{
    if (text.size() % 2 != 0)
    {
        return std::nullopt;
    }
    std::vector<std::uint8_t> result;
    result.reserve(text.size() / 2);
    for (std::size_t index = 0; index < text.size(); index += 2)
    {
        const int high = HexValue(text[index]);
        const int low = HexValue(text[index + 1]);
        if (high < 0 || low < 0)
        {
            return std::nullopt;
        }
        result.push_back(static_cast<std::uint8_t>((high << 4) | low));
    }
    return result;
}

} // namespace tailgate::base
