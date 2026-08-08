#include "verushash/avx2/verus_hash_avx2.h"

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>

#include <immintrin.h>

namespace verusminer {
namespace verushash {

namespace {

constexpr std::array<std::array<std::uint32_t, 4>, 40> kRc = {{
    {{0x0684704c,0xe620c00a,0xb2c5fef0,0x75817b9d}},
    {{0x8b66b4e1,0x88f3a06b,0x640f6ba4,0x2f08f717}},
    {{0x3402de2d,0x53f28498,0xcf029d60,0x9f029114}},
    {{0x0ed6eae6,0x2e7b4f08,0xbbf3bcaf,0xfd5b4f79}},
    {{0xcbcfb0cb,0x4872448b,0x79eecd1c,0xbe397044}},
    {{0x7eeacdee,0x6e9032b7,0x8d5335ed,0x2b8a057b}},
    {{0x67c28f43,0x5e2e7cd0,0xe2412761,0xda4fef1b}},
    {{0x2924d9b0,0xafcacc07,0x675ffde2,0x1fc70b3b}},
    {{0xab4d63f1,0xe6867fe9,0xecdb8fca,0xb9d465ee}},
    {{0x1c30bf84,0xd4b7cd64,0x5b2a404f,0xad037e33}},
    {{0xb2cc0bb9,0x941723bf,0x69028b2e,0x8df69800}},
    {{0xfa0478a6,0xde6f5572,0x4aaa9ec8,0x5c9d2d8a}},
    {{0xdfb49f2b,0x6b772a12,0x0efa4f2e,0x29129fd4}},
    {{0x1ea10344,0xf449a236,0x32d611ae,0xbb6a12ee}},
    {{0xaf044988,0x4b050084,0x5f9600c9,0x9ca8eca6}},
    {{0x21025ed8,0x9d199c4f,0x78a2c7e3,0x27e593ec}},
    {{0xbf3aaaf8,0xa759c9b7,0xb9282ecd,0x82d40173}},
    {{0x6260700d,0x6186b017,0x37f2efd9,0x10307d6b}},
    {{0x5aca45c2,0x21300443,0x81c29153,0xf6fc9ac6}},
    {{0x9223973c,0x226b68bb,0x2caf92e8,0x36d1943a}},
    {{0xd3bf9238,0x225886eb,0x6cbab958,0xe51071b4}},
    {{0xdb863ce5,0xaef0c677,0x933dfddd,0x24e1128d}},
    {{0xbb606268,0xffeba09c,0x83e48de3,0xcb2212b1}},
    {{0x734bd3dc,0xe2e4d19c,0x2db91a4e,0xc72bf77d}},
    {{0x43bb47c3,0x61301b43,0x4b1415c4,0x2cb3924e}},
    {{0xdba775a8,0xe707eff6,0x03b231dd,0x16eb6899}},
    {{0x6df3614b,0x3c755977,0x8e5e2302,0x7eca472c}},
    {{0xcda75a17,0xd6de7d77,0x6d1be5b9,0xb88617f9}},
    {{0xec6b43f0,0x6ba8e9aa,0x9d6c069d,0xa946ee5d}},
    {{0xcb1e6950,0xf957332b,0xa2531159,0x3bf327c1}},
    {{0x2cee0c75,0x00da619c,0xe4ed0353,0x600ed0d9}},
    {{0xf0b1a5a1,0x96e90cab,0x80bbbabc,0x63a4a350}},
    {{0xae3db102,0x5e962988,0xab0dde30,0x938dca39}},
    {{0x17bb8f38,0xd554a40b,0x8814f3a8,0x2e75b442}},
    {{0x34bb8a5b,0x5f427fd7,0xaeb6b779,0x360a16f6}},
    {{0x26f65241,0xcbe55438,0x43ce5918,0xffbaafde}},
    {{0x4ce99a54,0xb9f3026a,0xa2ca9cf7,0x839ec978}},
    {{0xae51a51a,0x1bdff7be,0x40c06e28,0x22901235}},
    {{0xa0c1613c,0xba7ed22b,0xc173bc0f,0x48a659cf}},
    {{0x756acc03,0x02288288,0x4ad6bdfd,0xe9c59da1}},
}};

inline __m128i rc128(std::size_t idx) {
    return _mm_set_epi32(
        static_cast<int>(kRc[idx][0]),
        static_cast<int>(kRc[idx][1]),
        static_cast<int>(kRc[idx][2]),
        static_cast<int>(kRc[idx][3]));
}

inline void mix4(__m128i& s0, __m128i& s1, __m128i& s2, __m128i& s3) {
    __m128i tmp = _mm_unpacklo_epi32(s0, s1);
    s0 = _mm_unpackhi_epi32(s0, s1);
    s1 = _mm_unpacklo_epi32(s2, s3);
    s2 = _mm_unpackhi_epi32(s2, s3);
    s3 = _mm_unpacklo_epi32(s0, s2);
    s0 = _mm_unpackhi_epi32(s0, s2);
    s2 = _mm_unpackhi_epi32(s1, tmp);
    s1 = _mm_unpacklo_epi32(s1, tmp);
}

#if defined(__GNUC__) || defined(__clang__)
__attribute__((target("aes,avx2")))
#endif
void haraka512_256_aesni(const std::uint8_t in64[64], std::uint8_t out32[32]) {
    __m128i s0 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(in64 + 0));
    __m128i s1 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(in64 + 16));
    __m128i s2 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(in64 + 32));
    __m128i s3 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(in64 + 48));

    const __m128i in0 = s0;
    const __m128i in1 = s1;
    const __m128i in2 = s2;
    const __m128i in3 = s3;

    for (int round = 0; round < 5; ++round) {
        const std::size_t base = static_cast<std::size_t>(round) * 8;
        s0 = _mm_aesenc_si128(s0, rc128(base + 0));
        s1 = _mm_aesenc_si128(s1, rc128(base + 1));
        s2 = _mm_aesenc_si128(s2, rc128(base + 2));
        s3 = _mm_aesenc_si128(s3, rc128(base + 3));

        s0 = _mm_aesenc_si128(s0, rc128(base + 4));
        s1 = _mm_aesenc_si128(s1, rc128(base + 5));
        s2 = _mm_aesenc_si128(s2, rc128(base + 6));
        s3 = _mm_aesenc_si128(s3, rc128(base + 7));

        mix4(s0, s1, s2, s3);
    }

    s0 = _mm_xor_si128(s0, in0);
    s1 = _mm_xor_si128(s1, in1);
    s2 = _mm_xor_si128(s2, in2);
    s3 = _mm_xor_si128(s3, in3);

    alignas(16) std::uint8_t b0[16], b1[16], b2[16], b3[16];
    _mm_store_si128(reinterpret_cast<__m128i*>(b0), s0);
    _mm_store_si128(reinterpret_cast<__m128i*>(b1), s1);
    _mm_store_si128(reinterpret_cast<__m128i*>(b2), s2);
    _mm_store_si128(reinterpret_cast<__m128i*>(b3), s3);

    std::memcpy(out32 + 0, b0 + 8, 8);
    std::memcpy(out32 + 8, b1 + 8, 8);
    std::memcpy(out32 + 16, b2 + 0, 8);
    std::memcpy(out32 + 24, b3 + 0, 8);
}

#if defined(__GNUC__) || defined(__clang__)
__attribute__((target("vaes,avx2")))
#endif
void haraka512_256_vaes256(const std::uint8_t in64[64], std::uint8_t out32[32]) {
    __m256i s01 = _mm256_set_m128i(
        _mm_loadu_si128(reinterpret_cast<const __m128i*>(in64 + 16)),
        _mm_loadu_si128(reinterpret_cast<const __m128i*>(in64 + 0)));
    __m256i s23 = _mm256_set_m128i(
        _mm_loadu_si128(reinterpret_cast<const __m128i*>(in64 + 48)),
        _mm_loadu_si128(reinterpret_cast<const __m128i*>(in64 + 32)));

    const __m256i in01 = s01;
    const __m256i in23 = s23;

    for (int round = 0; round < 5; ++round) {
        const std::size_t base = static_cast<std::size_t>(round) * 8;
        const __m256i r01a = _mm256_set_m128i(rc128(base + 1), rc128(base + 0));
        const __m256i r23a = _mm256_set_m128i(rc128(base + 3), rc128(base + 2));
        const __m256i r01b = _mm256_set_m128i(rc128(base + 5), rc128(base + 4));
        const __m256i r23b = _mm256_set_m128i(rc128(base + 7), rc128(base + 6));

        s01 = _mm256_aesenc_epi128(s01, r01a);
        s23 = _mm256_aesenc_epi128(s23, r23a);
        s01 = _mm256_aesenc_epi128(s01, r01b);
        s23 = _mm256_aesenc_epi128(s23, r23b);

        __m128i s0 = _mm256_castsi256_si128(s01);
        __m128i s1 = _mm256_extracti128_si256(s01, 1);
        __m128i s2 = _mm256_castsi256_si128(s23);
        __m128i s3 = _mm256_extracti128_si256(s23, 1);
        mix4(s0, s1, s2, s3);
        s01 = _mm256_set_m128i(s1, s0);
        s23 = _mm256_set_m128i(s3, s2);
    }

    s01 = _mm256_xor_si256(s01, in01);
    s23 = _mm256_xor_si256(s23, in23);

    __m128i s0 = _mm256_castsi256_si128(s01);
    __m128i s1 = _mm256_extracti128_si256(s01, 1);
    __m128i s2 = _mm256_castsi256_si128(s23);
    __m128i s3 = _mm256_extracti128_si256(s23, 1);

    alignas(16) std::uint8_t b0[16], b1[16], b2[16], b3[16];
    _mm_store_si128(reinterpret_cast<__m128i*>(b0), s0);
    _mm_store_si128(reinterpret_cast<__m128i*>(b1), s1);
    _mm_store_si128(reinterpret_cast<__m128i*>(b2), s2);
    _mm_store_si128(reinterpret_cast<__m128i*>(b3), s3);

    std::memcpy(out32 + 0, b0 + 8, 8);
    std::memcpy(out32 + 8, b1 + 8, 8);
    std::memcpy(out32 + 16, b2 + 0, 8);
    std::memcpy(out32 + 24, b3 + 0, 8);
}

inline void haraka512_256_local(const std::uint8_t in64[64], std::uint8_t out32[32]) {
#if defined(__x86_64__) || defined(__i386__)
    if (__builtin_cpu_supports("vaes")) {
        haraka512_256_vaes256(in64, out32);
        return;
    }
#endif
    haraka512_256_aesni(in64, out32);
}

}  // namespace

bool verus_hash_avx2(const std::uint8_t* input, std::size_t input_len, std::uint8_t* out32) {
    if (out32 == nullptr || (input == nullptr && input_len != 0)) {
        return false;
    }

    std::uint8_t buf[64] = {};
    std::size_t offset = 0;

    while (offset < input_len) {
        const std::size_t clen = std::min<std::size_t>(32, input_len - offset);
        std::memcpy(buf + 32, input + offset, clen);
        if (clen < 32) {
            std::memset(buf + 32 + clen, 0, 32 - clen);
        }
        haraka512_256_local(buf, buf);
        offset += clen;
    }

    std::memcpy(out32, buf, 32);
    return true;
}

void VerusHashAvx2::hash(const std::uint8_t* input, std::size_t input_size, std::uint8_t* output) {
    verus_hash_avx2(input, input_size, output);
}

}  // namespace verushash
}  // namespace verusminer
