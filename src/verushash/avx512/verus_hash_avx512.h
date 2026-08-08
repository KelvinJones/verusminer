#pragma once

#include <cstddef>
#include <cstdint>

namespace verusminer {
namespace verushash {

bool verus_hash_avx512(const std::uint8_t* input, std::size_t input_len, std::uint8_t* out32);

class VerusHashAvx512 {
public:
    static void hash(const std::uint8_t* input, std::size_t input_size, std::uint8_t* output);
};

}  // namespace verushash
}  // namespace verusminer
