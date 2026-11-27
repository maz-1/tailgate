#include "tailgate/crypto/Keys.h"

#include <string>
#include <utility>

#include <tailgate/base/Strings.h>

namespace tailgate::crypto
{

PublicKey::PublicKey(std::array<std::uint8_t, Size> bytes) : m_bytes(std::move(bytes))
{
}

const std::array<std::uint8_t, PublicKey::Size>& PublicKey::Bytes() const
{
    return m_bytes;
}

std::string PublicKey::ToHex() const
{
    return tailgate::base::HexEncodeLower(m_bytes);
}

} // namespace tailgate::crypto
