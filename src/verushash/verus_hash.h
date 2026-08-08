#pragma once

#include <cstddef>
#include <cstdint>

namespace verusminer {
namespace verushash {

bool verus_hash(const std::uint8_t* input, std::size_t input_len, std::uint8_t* out32);
bool verus_hash_dispatch(const std::uint8_t* input, std::size_t input_len, std::uint8_t* out32);
bool verus_hash_avx2(const std::uint8_t* input, std::size_t input_len, std::uint8_t* out32);
bool verus_hash_avx512(const std::uint8_t* input, std::size_t input_len, std::uint8_t* out32);
bool verus_hash_is_placeholder();
void haraka512_256(const std::uint8_t in64[64], std::uint8_t out32[32]);

class VerusHash {
public:
    static void hash(const std::uint8_t* input, std::size_t input_size, std::uint8_t* output);
};

}  // namespace verushash
}  // namespace verusminer
