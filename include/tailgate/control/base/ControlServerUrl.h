#pragma once

#include <string>
#include <string_view>

namespace tailgate::control::base
{

class ControlServerUrl final
{
public:
    [[nodiscard]] static ControlServerUrl Parse(std::string_view url);

    [[nodiscard]] const std::string& Scheme() const noexcept;
    [[nodiscard]] const std::string& Host() const noexcept;
    [[nodiscard]] const std::string& Service() const noexcept;
    [[nodiscard]] const std::string& HostHeader() const noexcept;
    [[nodiscard]] const std::string& NormalizedUrl() const noexcept;
    [[nodiscard]] bool UseTls() const noexcept;
    [[nodiscard]] bool IsDefault() const noexcept;

private:
    std::string m_scheme;
    std::string m_host;
    std::string m_service;
    std::string m_hostHeader;
    std::string m_normalizedUrl;
    bool m_useTls = true;
    bool m_isDefault = true;
};

} // namespace tailgate::control::base
