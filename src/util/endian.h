#pragma once

#include <cstdint>

namespace verusminer {
namespace util {

inline bool is_little_endian() {
    const std::uint16_t value = 0x1;
    return *reinterpret_cast<const std::uint8_t*>(&value) == 0x1;
}

}  // namespace util
}  // namespace verusminer
