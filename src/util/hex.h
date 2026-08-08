#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace verusminer {
namespace util {

std::string bytes_to_hex(const std::vector<std::uint8_t>& bytes);
std::vector<std::uint8_t> hex_to_bytes(const std::string& hex);

}  // namespace util
}  // namespace verusminer
