#include "verushash/verus_hash.h"

#include "verushash/avx2/verus_hash_avx2.h"
#include "verushash/avx512/verus_hash_avx512.h"

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>

namespace verusminer {
namespace verushash {

namespace {

using Block128 = std::array<std::uint8_t, 16>;

constexpr std::array<std::array<std::uint32_t, 4>, 40> kHarakaRcWords = {{
    {{0x75817b9d, 0xb2c5fef0, 0xe620c00a, 0x0684704c}},
    {{0x2f08f717, 0x640f6ba4, 0x88f3a06b, 0x8b66b4e1}},
    {{0x9f029114, 0xcf029d60, 0x53f28498, 0x3402de2d}},
    {{0xfd5b4f79, 0xbbf3bcaf, 0x2e7b4f08, 0x0ed6eae6}},
    {{0xbe397044, 0x79eecd1c, 0x4872448b, 0xcbcfb0cb}},
    {{0x2b8a057b, 0x8d5335ed, 0x6e9032b7, 0x7eeacdee}},
    {{0xda4fef1b, 0xe2412761, 0x5e2e7cd0, 0x67c28f43}},
    {{0x1fc70b3b, 0x675ffde2, 0xafcacc07, 0x2924d9b0}},
    {{0xb9d465ee, 0xecdb8fca, 0xe6867fe9, 0xab4d63f1}},
    {{0xad037e33, 0x5b2a404f, 0xd4b7cd64, 0x1c30bf84}},
    {{0x8df69800, 0x69028b2e, 0x941723bf, 0xb2cc0bb9}},
    {{0x5c9d2d8a, 0x4aaa9ec8, 0xde6f5572, 0xfa0478a6}},
    {{0x29129fd4, 0x0efa4f2e, 0x6b772a12, 0xdfb49f2b}},
    {{0xbb6a12ee, 0x32d611ae, 0xf449a236, 0x1ea10344}},
    {{0x9ca8eca6, 0x5f9600c9, 0x4b050084, 0xaf044988}},
    {{0x27e593ec, 0x78a2c7e3, 0x9d199c4f, 0x21025ed8}},
    {{0x82d40173, 0xb9282ecd, 0xa759c9b7, 0xbf3aaaf8}},
    {{0x10307d6b, 0x37f2efd9, 0x6186b017, 0x6260700d}},
    {{0xf6fc9ac6, 0x81c29153, 0x21300443, 0x5aca45c2}},
    {{0x36d1943a, 0x2caf92e8, 0x226b68bb, 0x9223973c}},
    {{0xe51071b4, 0x6cbab958, 0x225886eb, 0xd3bf9238}},
    {{0x24e1128d, 0x933dfddd, 0xaef0c677, 0xdb863ce5}},
    {{0xcb2212b1, 0x83e48de3, 0xffeba09c, 0xbb606268}},
    {{0xc72bf77d, 0x2db91a4e, 0xe2e4d19c, 0x734bd3dc}},
    {{0x2cb3924e, 0x4b1415c4, 0x61301b43, 0x43bb47c3}},
    {{0x16eb6899, 0x03b231dd, 0xe707eff6, 0xdba775a8}},
    {{0x7eca472c, 0x8e5e2302, 0x3c755977, 0x6df3614b}},
    {{0xb88617f9, 0x6d1be5b9, 0xd6de7d77, 0xcda75a17}},
    {{0xa946ee5d, 0x9d6c069d, 0x6ba8e9aa, 0xec6b43f0}},
    {{0x3bf327c1, 0xa2531159, 0xf957332b, 0xcb1e6950}},
    {{0x600ed0d9, 0xe4ed0353, 0x00da619c, 0x2cee0c75}},
    {{0x63a4a350, 0x80bbbabc, 0x96e90cab, 0xf0b1a5a1}},
    {{0x938dca39, 0xab0dde30, 0x5e962988, 0xae3db102}},
    {{0x2e75b442, 0x8814f3a8, 0xd554a40b, 0x17bb8f38}},
    {{0x360a16f6, 0xaeb6b779, 0x5f427fd7, 0x34bb8a5b}},
    {{0xffbaafde, 0x43ce5918, 0xcbe55438, 0x26f65241}},
    {{0x839ec978, 0xa2ca9cf7, 0xb9f3026a, 0x4ce99a54}},
    {{0x22901235, 0x40c06e28, 0x1bdff7be, 0xae51a51a}},
    {{0x48a659cf, 0xc173bc0f, 0xba7ed22b, 0xa0c1613c}},
    {{0xe9c59da1, 0x4ad6bdfd, 0x02288288, 0x756acc03}},
}};

constexpr std::array<std::uint8_t, 256> kAesSbox = {
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,
};

inline std::uint8_t xtime(std::uint8_t x) {
    return static_cast<std::uint8_t>((x << 1) ^ ((x & 0x80u) ? 0x1bu : 0x00u));
}

Block128 rc_bytes(std::size_t idx) {
    Block128 out{};
    for (std::size_t w = 0; w < 4; ++w) {
        const std::uint32_t v = kHarakaRcWords[idx][w];
        out[w * 4 + 0] = static_cast<std::uint8_t>(v);
        out[w * 4 + 1] = static_cast<std::uint8_t>(v >> 8);
        out[w * 4 + 2] = static_cast<std::uint8_t>(v >> 16);
        out[w * 4 + 3] = static_cast<std::uint8_t>(v >> 24);
    }
    return out;
}

void sub_bytes(Block128& s) {
    for (std::uint8_t& b : s) {
        b = kAesSbox[b];
    }
}

void shift_rows(Block128& s) {
    Block128 t = s;
    s[0] = t[0];
    s[4] = t[4];
    s[8] = t[8];
    s[12] = t[12];

    s[1] = t[5];
    s[5] = t[9];
    s[9] = t[13];
    s[13] = t[1];

    s[2] = t[10];
    s[6] = t[14];
    s[10] = t[2];
    s[14] = t[6];

    s[3] = t[15];
    s[7] = t[3];
    s[11] = t[7];
    s[15] = t[11];
}

void mix_columns(Block128& s) {
    for (int c = 0; c < 4; ++c) {
        const int i = c * 4;
        const std::uint8_t a0 = s[i + 0];
        const std::uint8_t a1 = s[i + 1];
        const std::uint8_t a2 = s[i + 2];
        const std::uint8_t a3 = s[i + 3];
        const std::uint8_t t = static_cast<std::uint8_t>(a0 ^ a1 ^ a2 ^ a3);
        const std::uint8_t u = a0;

        s[i + 0] = static_cast<std::uint8_t>(a0 ^ t ^ xtime(static_cast<std::uint8_t>(a0 ^ a1)));
        s[i + 1] = static_cast<std::uint8_t>(a1 ^ t ^ xtime(static_cast<std::uint8_t>(a1 ^ a2)));
        s[i + 2] = static_cast<std::uint8_t>(a2 ^ t ^ xtime(static_cast<std::uint8_t>(a2 ^ a3)));
        s[i + 3] = static_cast<std::uint8_t>(a3 ^ t ^ xtime(static_cast<std::uint8_t>(a3 ^ u)));
    }
}

void aesenc_like(Block128& state, const Block128& rk) {
    sub_bytes(state);
    shift_rows(state);
    mix_columns(state);
    for (std::size_t i = 0; i < 16; ++i) {
        state[i] ^= rk[i];
    }
}

std::array<Block128, 4> mix512(const std::array<Block128, 4>& s) {
    std::array<Block128, 4> out{};
    for (int i = 0; i < 4; ++i) {
        out[0][i] = s[0][12 + i];
        out[0][4 + i] = s[2][12 + i];
        out[0][8 + i] = s[1][12 + i];
        out[0][12 + i] = s[3][12 + i];

        out[1][i] = s[2][i];
        out[1][4 + i] = s[0][i];
        out[1][8 + i] = s[3][i];
        out[1][12 + i] = s[1][i];

        out[2][i] = s[2][4 + i];
        out[2][4 + i] = s[0][4 + i];
        out[2][8 + i] = s[3][4 + i];
        out[2][12 + i] = s[1][4 + i];

        out[3][i] = s[0][8 + i];
        out[3][4 + i] = s[2][8 + i];
        out[3][8 + i] = s[1][8 + i];
        out[3][12 + i] = s[3][8 + i];
    }
    return out;
}

void haraka512_256_core(const std::uint8_t in64[64], std::uint8_t out32[32]) {
    std::array<Block128, 4> s{};
    std::array<Block128, 4> saved{};

    for (int i = 0; i < 4; ++i) {
        std::memcpy(s[i].data(), in64 + (i * 16), 16);
        saved[i] = s[i];
    }

    for (int round = 0; round < 5; ++round) {
        const std::size_t base = static_cast<std::size_t>(round) * 8;
        for (int lane = 0; lane < 4; ++lane) {
            aesenc_like(s[lane], rc_bytes(base + lane * 2));
            aesenc_like(s[lane], rc_bytes(base + lane * 2 + 1));
        }
        s = mix512(s);
    }

    for (int i = 0; i < 4; ++i) {
        for (int b = 0; b < 16; ++b) {
            s[i][b] ^= saved[i][b];
        }
    }

    std::memcpy(out32 + 0, s[0].data() + 8, 8);
    std::memcpy(out32 + 8, s[1].data() + 8, 8);
    std::memcpy(out32 + 16, s[2].data() + 0, 8);
    std::memcpy(out32 + 24, s[3].data() + 0, 8);
}

bool run_internal_hash_tests() {
    std::uint8_t input64[64];
    for (int i = 0; i < 64; ++i) {
        input64[i] = static_cast<std::uint8_t>(i);
    }

    std::uint8_t got[32] = {};
    haraka512_256_core(input64, got);

    constexpr std::uint8_t kExpectedHaraka512_256[32] = {
        0xbe,0x7f,0x72,0x3b,0x4e,0x80,0xa9,0x98,
        0x13,0xb2,0x92,0x28,0x7f,0x30,0x6f,0x62,
        0x5a,0x6d,0x57,0x33,0x1c,0xae,0x5f,0x34,
        0xdd,0x92,0x77,0xb0,0x94,0x5b,0xe2,0xaa,
    };

    if (std::memcmp(got, kExpectedHaraka512_256, 32) != 0) {
        return false;
    }

    const std::array<std::uint8_t, 97> msg = {
        0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f,
        0x10,0x11,0x12,0x13,0x14,0x15,0x16,0x17,0x18,0x19,0x1a,0x1b,0x1c,0x1d,0x1e,0x1f,
        0x20,0x21,0x22,0x23,0x24,0x25,0x26,0x27,0x28,0x29,0x2a,0x2b,0x2c,0x2d,0x2e,0x2f,
        0x30,0x31,0x32,0x33,0x34,0x35,0x36,0x37,0x38,0x39,0x3a,0x3b,0x3c,0x3d,0x3e,0x3f,
        0x40,0x41,0x42,0x43,0x44,0x45,0x46,0x47,0x48,0x49,0x4a,0x4b,0x4c,0x4d,0x4e,0x4f,
        0x50,0x51,0x52,0x53,0x54,0x55,0x56,0x57,0x58,0x59,0x5a,0x5b,0x5c,0x5d,0x5e,0x5f,
        0x60,
    };

    std::uint8_t scalar[32] = {};
    std::uint8_t avx2[32] = {};
    std::uint8_t avx512[32] = {};

    if (!verus_hash(msg.data(), msg.size(), scalar)) {
        return false;
    }

#if defined(__x86_64__) || defined(__i386__)
    if (__builtin_cpu_supports("avx2")) {
        if (!verus_hash_avx2(msg.data(), msg.size(), avx2) || std::memcmp(scalar, avx2, 32) != 0) {
            return false;
        }
    }
    if (__builtin_cpu_supports("avx512f")) {
        if (!verus_hash_avx512(msg.data(), msg.size(), avx512) || std::memcmp(scalar, avx512, 32) != 0) {
            return false;
        }
    }
#endif

    return true;
}

}  // namespace

void haraka512_256(const std::uint8_t in64[64], std::uint8_t out32[32]) {
    haraka512_256_core(in64, out32);
}

bool verus_hash(const std::uint8_t* input, std::size_t input_len, std::uint8_t* out32) {
    if (out32 == nullptr || (input == nullptr && input_len != 0)) {
        return false;
    }

    static const bool self_test_ok = run_internal_hash_tests();
    if (!self_test_ok) {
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
        haraka512_256(buf, buf);
        offset += clen;
    }

    std::memcpy(out32, buf, 32);
    return true;
}

bool verus_hash_dispatch(const std::uint8_t* input, std::size_t input_len, std::uint8_t* out32) {
#if defined(__x86_64__) || defined(__i386__)
    if (__builtin_cpu_supports("avx512f")) {
        return verus_hash_avx512(input, input_len, out32);
    }
    if (__builtin_cpu_supports("avx2")) {
        return verus_hash_avx2(input, input_len, out32);
    }
#endif
    return verus_hash(input, input_len, out32);
}

bool verus_hash_is_placeholder() {
    return false;
}

void VerusHash::hash(const std::uint8_t* input, std::size_t input_size, std::uint8_t* output) {
    verus_hash(input, input_size, output);
}

}  // namespace verushash
}  // namespace verusminer
