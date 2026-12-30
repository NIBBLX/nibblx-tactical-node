/*
 * nibblx-tactical-node v1.3.1 — Zero-Dependency Post-Quantum Cryptography
 * Implements:
 *   1. Keccak-f[1600] (SHA3-256, SHA3-512, SHAKE128, SHAKE256)
 *   2. FIPS-203 ML-KEM-1024 (k=4, n=256, q=3329, eta1=2, eta2=2, du=11, dv=5)
 *      with Constant-Time Fujisaki-Okamoto Implicit Rejection
 *   3. NIBBLX-512 2-Pass SIV AEAD (512-bit ARX-Chi Sponge, 20 rounds)
 */
#include "tactical_crypto.h"

#include <array>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <sys/mman.h>
#include <sys/random.h>
#include <vector>

namespace {

inline uint64_t rotl64(uint64_t x, unsigned r) {
    return (x << r) | (x >> (64U - r));
}

inline uint64_t load64_le(const uint8_t* p) {
    return static_cast<uint64_t>(p[0]) |
           (static_cast<uint64_t>(p[1]) << 8) |
           (static_cast<uint64_t>(p[2]) << 16) |
           (static_cast<uint64_t>(p[3]) << 24) |
           (static_cast<uint64_t>(p[4]) << 32) |
           (static_cast<uint64_t>(p[5]) << 40) |
           (static_cast<uint64_t>(p[6]) << 48) |
           (static_cast<uint64_t>(p[7]) << 56);
}

inline void store64_le(uint8_t* p, uint64_t v) {
    for (int i = 0; i < 8; ++i) p[i] = static_cast<uint8_t>((v >> (i * 8)) & 0xFFU);
}

/* ==================== Keccak-f[1600] ==================== */
constexpr uint64_t kKeccakRC[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL, 0x8000000080008000ULL,
    0x000000000000808bULL, 0x0000000080000001ULL, 0x8000000080008081ULL, 0x8000000000008009ULL,
    0x000000000000008aULL, 0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
    0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL, 0x8000000000008003ULL,
    0x8000000000008002ULL, 0x8000000000000080ULL, 0x000000000000800aULL, 0x800000008000000aULL,
    0x8000000080008081ULL, 0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL,
};

constexpr unsigned kKeccakRho[24] = {
    1,  3,  6,  10, 15, 21, 28, 36, 45, 55, 2,  14,
    27, 41, 56, 8,  25, 43, 62, 18, 39, 61, 20, 44
};

constexpr unsigned kKeccakPi[24] = {
    10, 7,  11, 17, 18, 3, 5,  16, 8,  21, 24, 4,
    15, 23, 19, 13, 12, 2, 20, 14, 22, 9,  6,  1
};

void keccak_f1600(uint64_t st[25]) {
    uint64_t bc[5];
    for (int r = 0; r < 24; ++r) {
        for (int i = 0; i < 5; ++i) {
            bc[i] = st[i] ^ st[i + 5] ^ st[i + 10] ^ st[i + 15] ^ st[i + 20];
        }
        for (int i = 0; i < 5; ++i) {
            uint64_t t = bc[(i + 4) % 5] ^ rotl64(bc[(i + 1) % 5], 1);
            for (int j = 0; j < 25; j += 5) st[j + i] ^= t;
        }
        uint64_t t = st[1];
        for (int i = 0; i < 24; ++i) {
            unsigned j = kKeccakPi[i];
            bc[0] = st[j];
            st[j] = rotl64(t, kKeccakRho[i]);
            t = bc[0];
        }
        for (int j = 0; j < 25; j += 5) {
            for (int i = 0; i < 5; ++i) bc[i] = st[j + i];
            for (int i = 0; i < 5; ++i) st[j + i] ^= (~bc[(i + 1) % 5]) & bc[(i + 2) % 5];
        }
        st[0] ^= kKeccakRC[r];
    }
}

void keccak_sponge(size_t rate, uint8_t domain, const uint8_t* in, size_t in_len,
                   uint8_t* out, size_t out_len) {
    uint64_t st[25] {};
    size_t pos = 0;
    while (pos + rate <= in_len) {
        for (size_t i = 0; i < rate / 8; ++i) st[i] ^= load64_le(in + pos + i * 8);
        keccak_f1600(st);
        pos += rate;
    }
    uint8_t block[200] {};
    size_t rem = in_len - pos;
    if (rem > 0) std::memcpy(block, in + pos, rem);
    block[rem] ^= domain;
    block[rate - 1] ^= 0x80U;
    for (size_t i = 0; i < rate / 8; ++i) st[i] ^= load64_le(block + i * 8);
    keccak_f1600(st);

    size_t out_pos = 0;
    while (out_pos < out_len) {
        size_t take = std::min(rate, out_len - out_pos);
        for (size_t i = 0; i < rate / 8; ++i) store64_le(block + i * 8, st[i]);
        std::memcpy(out + out_pos, block, take);
        out_pos += take;
        if (out_pos < out_len) keccak_f1600(st);
    }
    tc_secure_zero(st, sizeof(st));
    tc_secure_zero(block, sizeof(block));
}

void shake256(const uint8_t* in, size_t in_len, uint8_t* out, size_t out_len) {
    keccak_sponge(136, 0x1FU, in, in_len, out, out_len);
}

/* ==================== FIPS-203 ML-KEM-1024 (k=4, n=256, q=3329) ==================== */
constexpr int kQ = 3329;
constexpr int kN = 256;
constexpr int kK = 4;

using Poly = std::array<int16_t, kN>;
using PolyVec = std::array<Poly, kK>;

inline int16_t mod_q(int32_t x) {
    int32_t r = x % kQ;
    return static_cast<int16_t>(r < 0 ? r + kQ : r);
}

/* 128-point bit-reversed zetas for ML-KEM NTT (zeta = 17 mod 3329) */
std::array<int16_t, 128> build_zetas() {
    std::array<int16_t, 128> z {};
    auto pow_mod = [](int base, int exp) {
        int res = 1;
        base %= kQ;
        while (exp > 0) {
            if (exp & 1) res = (res * base) % kQ;
            base = (base * base) % kQ;
            exp >>= 1;
        }
        return res;
    };
    auto bitrev7 = [](int x) {
        int r = 0;
        for (int i = 0; i < 7; ++i) r = (r << 1) | ((x >> i) & 1);
        return r;
    };
    for (int i = 0; i < 128; ++i) {
        z[static_cast<size_t>(i)] = static_cast<int16_t>(pow_mod(17, bitrev7(i)));
    }
    return z;
}

const std::array<int16_t, 128>& get_zetas() {
    static const auto kZetas = build_zetas();
    return kZetas;
}

void poly_ntt(Poly& f) {
    const auto& zetas = get_zetas();
    int k = 1;
    for (int len = 128; len >= 2; len >>= 1) {
        for (int start = 0; start < kN; start += 2 * len) {
            int32_t zeta = zetas[static_cast<size_t>(k++)];
            for (int j = start; j < start + len; ++j) {
                int32_t t = (zeta * f[static_cast<size_t>(j + len)]) % kQ;
                f[static_cast<size_t>(j + len)] = mod_q(f[static_cast<size_t>(j)] - t);
                f[static_cast<size_t>(j)] = mod_q(f[static_cast<size_t>(j)] + t);
            }
        }
    }
}

void poly_inv_ntt(Poly& f) {
    const auto& zetas = get_zetas();
    int k = 127;
    for (int len = 2; len <= 128; len <<= 1) {
        for (int start = 0; start < kN; start += 2 * len) {
            int32_t zeta = zetas[static_cast<size_t>(k--)];
            for (int j = start; j < start + len; ++j) {
                int32_t t = f[static_cast<size_t>(j)];
                f[static_cast<size_t>(j)] = mod_q(t + f[static_cast<size_t>(j + len)]);
                int32_t diff = mod_q(f[static_cast<size_t>(j + len)] - t);
                f[static_cast<size_t>(j + len)] = mod_q(zeta * diff);
            }
        }
    }
    // 128^-1 mod 3329 = 3303
    for (int i = 0; i < kN; ++i) {
        f[static_cast<size_t>(i)] = mod_q(static_cast<int32_t>(f[static_cast<size_t>(i)]) * 3303);
    }
}

Poly poly_basemul(const Poly& a, const Poly& b) {
    const auto& zetas = get_zetas();
    Poly r {};
    for (int i = 0; i < 64; ++i) {
        int32_t z = zetas[static_cast<size_t>(64 + i)];
        for (int s = 0; s < 2; ++s) {
            int idx = 4 * i + 2 * s;
            int32_t gamma = (s == 0) ? z : (kQ - z);
            int32_t a0 = a[static_cast<size_t>(idx)];
            int32_t a1 = a[static_cast<size_t>(idx + 1)];
            int32_t b0 = b[static_cast<size_t>(idx)];
            int32_t b1 = b[static_cast<size_t>(idx + 1)];
            r[static_cast<size_t>(idx)] = mod_q(a0 * b0 + mod_q(a1 * b1) * gamma);
            r[static_cast<size_t>(idx + 1)] = mod_q(a0 * b1 + a1 * b0);
        }
    }
    return r;
}

void poly_add(Poly& dst, const Poly& src) {
    for (int i = 0; i < kN; ++i) dst[static_cast<size_t>(i)] = mod_q(dst[static_cast<size_t>(i)] + src[static_cast<size_t>(i)]);
}

void poly_sub(Poly& dst, const Poly& src) {
    for (int i = 0; i < kN; ++i) dst[static_cast<size_t>(i)] = mod_q(dst[static_cast<size_t>(i)] - src[static_cast<size_t>(i)]);
}

/* Exact FIPS-203 Algorithm 7 SampleNTT with streaming SHAKE128 XOF (rate=168 bytes) */
Poly sample_ntt(const uint8_t rho[32], uint8_t col, uint8_t row) {
    uint64_t st[25] {};
    uint8_t block[168] {};
    std::memcpy(block, rho, 32);
    block[32] = col;
    block[33] = row;
    block[34] ^= 0x1FU;  /* SHAKE128 domain separation */
    block[167] ^= 0x80U; /* pad10*1 final bit */
    for (size_t i = 0; i < 168 / 8; ++i) st[i] ^= load64_le(block + i * 8);

    Poly a {};
    int j = 0;
    while (j < kN) {
        keccak_f1600(st);
        for (size_t i = 0; i < 168 / 8; ++i) store64_le(block + i * 8, st[i]);
        for (size_t i = 0; i < 168 && j < kN; i += 3) {
            int d1 = block[i] | ((block[i + 1] & 0x0F) << 8);
            int d2 = (block[i + 1] >> 4) | (block[i + 2] << 4);
            if (d1 < kQ) a[static_cast<size_t>(j++)] = static_cast<int16_t>(d1);
            if (d2 < kQ && j < kN) a[static_cast<size_t>(j++)] = static_cast<int16_t>(d2);
        }
    }
    tc_secure_zero(st, sizeof(st));
    tc_secure_zero(block, sizeof(block));
    return a;
}

/* CBD eta=2 (both eta1=2 and eta2=2 for ML-KEM-1024) */
Poly sample_cbd2(const uint8_t sigma[32], uint8_t nonce) {
    uint8_t seed[33];
    std::memcpy(seed, sigma, 32);
    seed[32] = nonce;
    uint8_t buf[128];
    shake256(seed, 33, buf, sizeof(buf));

    Poly p {};
    for (int i = 0; i < 128; ++i) {
        uint8_t b = buf[i];
        int a0 = (b & 1) + ((b >> 1) & 1);
        int b0 = ((b >> 2) & 1) + ((b >> 3) & 1);
        int a1 = ((b >> 4) & 1) + ((b >> 5) & 1);
        int b1 = ((b >> 6) & 1) + ((b >> 7) & 1);
        p[static_cast<size_t>(2 * i)] = mod_q(a0 - b0);
        p[static_cast<size_t>(2 * i + 1)] = mod_q(a1 - b1);
    }
    tc_secure_zero(seed, sizeof(seed));
    tc_secure_zero(buf, sizeof(buf));
    return p;
}

void encode_poly12(const Poly& p, uint8_t out[384]) {
    for (int i = 0; i < 128; ++i) {
        uint16_t t0 = static_cast<uint16_t>(mod_q(p[static_cast<size_t>(2 * i)]));
        uint16_t t1 = static_cast<uint16_t>(mod_q(p[static_cast<size_t>(2 * i + 1)]));
        out[3 * i] = static_cast<uint8_t>(t0 & 0xFFU);
        out[3 * i + 1] = static_cast<uint8_t>((t0 >> 8) | ((t1 & 0x0FU) << 4));
        out[3 * i + 2] = static_cast<uint8_t>(t1 >> 4);
    }
}

Poly decode_poly12(const uint8_t in[384]) {
    Poly p {};
    for (int i = 0; i < 128; ++i) {
        uint16_t t0 = static_cast<uint16_t>(in[3 * i]) | (static_cast<uint16_t>(in[3 * i + 1] & 0x0FU) << 8);
        uint16_t t1 = static_cast<uint16_t>(in[3 * i + 1] >> 4) | (static_cast<uint16_t>(in[3 * i + 2]) << 4);
        p[static_cast<size_t>(2 * i)] = static_cast<int16_t>(t0 % kQ);
        p[static_cast<size_t>(2 * i + 1)] = static_cast<int16_t>(t1 % kQ);
    }
    return p;
}

inline uint32_t compress_d(int16_t x, unsigned d) {
    uint32_t v = static_cast<uint32_t>(mod_q(x));
    return (((v << d) + static_cast<uint32_t>(kQ / 2)) / static_cast<uint32_t>(kQ)) & ((1U << d) - 1U);
}

inline int16_t decompress_d(uint32_t y, unsigned d) {
    return static_cast<int16_t>((y * static_cast<uint32_t>(kQ) + (1U << (d - 1U))) >> d);
}

/* du = 11 bits per coeff -> 352 bytes per poly */
void encode_poly11(const Poly& p, uint8_t out[352]) {
    std::memset(out, 0, 352);
    size_t bit_pos = 0;
    for (int i = 0; i < kN; ++i) {
        uint32_t c = compress_d(p[static_cast<size_t>(i)], 11);
        for (unsigned b = 0; b < 11; ++b) {
            if ((c >> b) & 1U) out[bit_pos >> 3] |= static_cast<uint8_t>(1U << (bit_pos & 7U));
            ++bit_pos;
        }
    }
}

Poly decode_poly11(const uint8_t in[352]) {
    Poly p {};
    size_t bit_pos = 0;
    for (int i = 0; i < kN; ++i) {
        uint32_t c = 0;
        for (unsigned b = 0; b < 11; ++b) {
            if ((in[bit_pos >> 3] >> (bit_pos & 7U)) & 1U) c |= (1U << b);
            ++bit_pos;
        }
        p[static_cast<size_t>(i)] = decompress_d(c, 11);
    }
    return p;
}

/* dv = 5 bits per coeff -> 160 bytes */
void encode_poly5(const Poly& p, uint8_t out[160]) {
    std::memset(out, 0, 160);
    size_t bit_pos = 0;
    for (int i = 0; i < kN; ++i) {
        uint32_t c = compress_d(p[static_cast<size_t>(i)], 5);
        for (unsigned b = 0; b < 5; ++b) {
            if ((c >> b) & 1U) out[bit_pos >> 3] |= static_cast<uint8_t>(1U << (bit_pos & 7U));
            ++bit_pos;
        }
    }
}

Poly decode_poly5(const uint8_t in[160]) {
    Poly p {};
    size_t bit_pos = 0;
    for (int i = 0; i < kN; ++i) {
        uint32_t c = 0;
        for (unsigned b = 0; b < 5; ++b) {
            if ((in[bit_pos >> 3] >> (bit_pos & 7U)) & 1U) c |= (1U << b);
            ++bit_pos;
        }
        p[static_cast<size_t>(i)] = decompress_d(c, 5);
    }
    return p;
}

void kpke_encrypt(const uint8_t ek[TC_MLKEM1024_PK_BYTES], const uint8_t m[32],
                  const uint8_t r_seed[32], uint8_t ct[TC_MLKEM1024_CT_BYTES]) {
    PolyVec t_hat {};
    for (int i = 0; i < kK; ++i) t_hat[static_cast<size_t>(i)] = decode_poly12(ek + i * 384);
    const uint8_t* rho = ek + 1536;

    PolyVec r_hat {}, e1 {};
    uint8_t nonce = 0;
    for (int i = 0; i < kK; ++i) {
        r_hat[static_cast<size_t>(i)] = sample_cbd2(r_seed, nonce++);
        poly_ntt(r_hat[static_cast<size_t>(i)]);
    }
    for (int i = 0; i < kK; ++i) e1[static_cast<size_t>(i)] = sample_cbd2(r_seed, nonce++);
    Poly e2 = sample_cbd2(r_seed, nonce++);

    // u = INTT(A^T * r_hat) + e1
    for (int i = 0; i < kK; ++i) {
        Poly acc {};
        for (int j = 0; j < kK; ++j) {
            Poly a_ji = sample_ntt(rho, static_cast<uint8_t>(i), static_cast<uint8_t>(j));
            Poly prod = poly_basemul(a_ji, r_hat[static_cast<size_t>(j)]);
            poly_add(acc, prod);
        }
        poly_inv_ntt(acc);
        poly_add(acc, e1[static_cast<size_t>(i)]);
        encode_poly11(acc, ct + i * 352);
    }

    // v = INTT(t_hat^T * r_hat) + e2 + Decompress_1(m)
    Poly v {};
    for (int i = 0; i < kK; ++i) {
        Poly prod = poly_basemul(t_hat[static_cast<size_t>(i)], r_hat[static_cast<size_t>(i)]);
        poly_add(v, prod);
    }
    poly_inv_ntt(v);
    poly_add(v, e2);
    for (int i = 0; i < kN; ++i) {
        uint32_t bit = (m[i >> 3] >> (i & 7)) & 1U;
        v[static_cast<size_t>(i)] = mod_q(v[static_cast<size_t>(i)] + decompress_d(bit, 1));
    }
    encode_poly5(v, ct + 1408);
    tc_secure_zero(r_hat.data(), sizeof(r_hat));
    tc_secure_zero(e1.data(), sizeof(e1));
    tc_secure_zero(e2.data(), sizeof(e2));
    tc_secure_zero(v.data(), sizeof(v));
}

void kpke_decrypt(const uint8_t dk_pke[1536], const uint8_t ct[TC_MLKEM1024_CT_BYTES], uint8_t m[32]) {
    PolyVec s_hat {};
    for (int i = 0; i < kK; ++i) s_hat[static_cast<size_t>(i)] = decode_poly12(dk_pke + i * 384);

    Poly acc {};
    for (int i = 0; i < kK; ++i) {
        Poly u_i = decode_poly11(ct + i * 352);
        poly_ntt(u_i);
        Poly prod = poly_basemul(s_hat[static_cast<size_t>(i)], u_i);
        poly_add(acc, prod);
    }
    poly_inv_ntt(acc);

    Poly v = decode_poly5(ct + 1408);
    poly_sub(v, acc);

    std::memset(m, 0, 32);
    for (int i = 0; i < kN; ++i) {
        uint32_t bit = compress_d(v[static_cast<size_t>(i)], 1);
        m[i >> 3] |= static_cast<uint8_t>(bit << (i & 7));
    }
    tc_secure_zero(s_hat.data(), sizeof(s_hat));
    tc_secure_zero(acc.data(), sizeof(acc));
    tc_secure_zero(v.data(), sizeof(v));
}

/* ==================== NIBBLX-512 2-Pass SIV AEAD ==================== */
void nibblx512_permute(uint64_t s[8]) {
    static constexpr uint64_t kRC[20] = {
        0x243f6a8885a308d3ULL, 0x13198a2e03707344ULL, 0xa4093822299f31d0ULL, 0x082efa98ec4e6c89ULL,
        0x452821e638d01377ULL, 0xbe5466cf34e90c6cULL, 0xc0ac29b7c97c50ddULL, 0x3f84d5b5b5470917ULL,
        0x9216d5d98979fb1bULL, 0xd1310ba698dfb5acULL, 0x2ffd72dbd01adfb7ULL, 0xb8e1afed6a267e96ULL,
        0xba7c9045f12c7f99ULL, 0x24a19947b3916cf7ULL, 0x0801f2e2858efc16ULL, 0x636920d871574e69ULL,
        0xa458fea3f4933d7eULL, 0x0d95748f728eb658ULL, 0x718bcd5882154aeeULL, 0x7b54a41dc25a59b5ULL
    };
    for (int r = 0; r < 20; ++r) {
        s[0] ^= kRC[r];
        s[0] += s[4]; s[4] = rotl64(s[4] ^ s[0], 13);
        s[1] += s[5]; s[5] = rotl64(s[5] ^ s[1], 17);
        s[2] += s[6]; s[6] = rotl64(s[6] ^ s[2], 29);
        s[3] += s[7]; s[7] = rotl64(s[7] ^ s[3], 43);

        uint64_t t[8];
        for (int i = 0; i < 8; ++i) t[i] = s[i];
        for (int i = 0; i < 8; ++i) s[i] = t[i] ^ ((~t[(i + 1) & 7]) & t[(i + 2) & 7]);

        uint64_t tmp = s[0];
        for (int i = 0; i < 7; ++i) s[i] = rotl64(s[i + 1], static_cast<unsigned>((i * 7 + 5) & 63));
        s[7] = rotl64(tmp, 19);
    }
}

void siv_absorb(uint64_t s[8], const uint8_t* data, size_t len, uint64_t domain) {
    s[7] ^= domain;
    nibblx512_permute(s);
    size_t pos = 0;
    while (pos + 32 <= len) {
        for (int i = 0; i < 4; ++i) s[i] ^= load64_le(data + pos + i * 8);
        nibblx512_permute(s);
        pos += 32;
    }
    uint8_t pad[32] {};
    size_t rem = len - pos;
    if (rem > 0) std::memcpy(pad, data + pos, rem);
    pad[rem] = 0x80U;
    for (int i = 0; i < 4; ++i) s[i] ^= load64_le(pad + i * 8);
    nibblx512_permute(s);
    tc_secure_zero(pad, sizeof(pad));
}

void siv_stream_xor(const uint8_t key[32], const uint8_t tag[32],
                    const uint8_t* in, uint8_t* out, size_t len) {
    uint64_t s[8] {};
    for (int i = 0; i < 4; ++i) {
        s[i] = load64_le(key + i * 8);
        s[4 + i] = load64_le(tag + i * 8);
    }
    s[7] ^= 0x5349565F43545231ULL;
    nibblx512_permute(s);

    size_t pos = 0;
    uint8_t ks[32];
    while (pos < len) {
        for (int i = 0; i < 4; ++i) store64_le(ks + i * 8, s[i]);
        size_t take = std::min<size_t>(32, len - pos);
        for (size_t i = 0; i < take; ++i) out[pos + i] = in[pos + i] ^ ks[i];
        pos += take;
        if (pos < len) nibblx512_permute(s);
    }
    tc_secure_zero(s, sizeof(s));
    tc_secure_zero(ks, sizeof(ks));
}

}  // namespace

extern "C" {

void tc_secure_zero(void* ptr, size_t len) {
    if (!ptr || len == 0) return;
    volatile uint8_t* p = static_cast<volatile uint8_t*>(ptr);
    for (size_t i = 0; i < len; ++i) p[i] = 0;
}

int tc_ct_memcmp(const uint8_t* a, const uint8_t* b, size_t len) {
    uint8_t diff = 0;
    for (size_t i = 0; i < len; ++i) diff |= static_cast<uint8_t>(a[i] ^ b[i]);
    return diff != 0 ? 1 : 0;
}

int tc_random_bytes(uint8_t* out, size_t len) {
    if (!out && len > 0) return -1;
    size_t done = 0;
    while (done < len) {
        ssize_t n = ::getrandom(out + done, len - done, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (n == 0) return -1;
        done += static_cast<size_t>(n);
    }
    return 0;
}

void tc_sha3_256(const uint8_t* in, size_t in_len, uint8_t out[32]) {
    keccak_sponge(136, 0x06U, in, in_len, out, 32);
}

void tc_sha3_512(const uint8_t* in, size_t in_len, uint8_t out[64]) {
    keccak_sponge(72, 0x06U, in, in_len, out, 64);
}

int tc_mlkem1024_keygen_derand(const uint8_t d_in[32],
                               const uint8_t z_in[32],
                               uint8_t pk[TC_MLKEM1024_PK_BYTES],
                               uint8_t sk[TC_MLKEM1024_SK_BYTES]) {
    if (!d_in || !z_in || !pk || !sk) return -1;
    uint8_t d[33] {};
    uint8_t z[32] {};
    std::memcpy(d, d_in, 32);
    std::memcpy(z, z_in, 32);
    d[32] = static_cast<uint8_t>(kK);  // FIPS-203 domain separation byte k=4

    uint8_t g_out[64];
    tc_sha3_512(d, 33, g_out);
    const uint8_t* rho = g_out;
    const uint8_t* sigma = g_out + 32;

    PolyVec s_hat {}, e_hat {};
    uint8_t nonce = 0;
    for (int i = 0; i < kK; ++i) {
        s_hat[static_cast<size_t>(i)] = sample_cbd2(sigma, nonce++);
        poly_ntt(s_hat[static_cast<size_t>(i)]);
    }
    for (int i = 0; i < kK; ++i) {
        e_hat[static_cast<size_t>(i)] = sample_cbd2(sigma, nonce++);
        poly_ntt(e_hat[static_cast<size_t>(i)]);
    }

    // t_hat = A * s_hat + e_hat
    for (int i = 0; i < kK; ++i) {
        Poly acc {};
        for (int j = 0; j < kK; ++j) {
            Poly a_ij = sample_ntt(rho, static_cast<uint8_t>(j), static_cast<uint8_t>(i));
            Poly prod = poly_basemul(a_ij, s_hat[static_cast<size_t>(j)]);
            poly_add(acc, prod);
        }
        poly_add(acc, e_hat[static_cast<size_t>(i)]);
        encode_poly12(acc, pk + i * 384);
        encode_poly12(s_hat[static_cast<size_t>(i)], sk + i * 384);
    }
    std::memcpy(pk + 1536, rho, 32);

    // dk = dk_pke (1536) || ek (1568) || H(ek) (32) || z (32)
    std::memcpy(sk + 1536, pk, TC_MLKEM1024_PK_BYTES);
    tc_sha3_256(pk, TC_MLKEM1024_PK_BYTES, sk + 3104);
    std::memcpy(sk + 3136, z, 32);

    tc_secure_zero(s_hat.data(), sizeof(s_hat));
    tc_secure_zero(e_hat.data(), sizeof(e_hat));
    tc_secure_zero(d, sizeof(d));
    tc_secure_zero(z, sizeof(z));
    tc_secure_zero(g_out, sizeof(g_out));
    return 0;
}

/* FIPS-203 Section 7.2 Encapsulation Key Modulus Check: all 1024 12-bit coeffs must be < 3329 */
int tc_mlkem1024_check_ek(const uint8_t pk[TC_MLKEM1024_PK_BYTES]) {
    if (!pk) return -1;
    for (int poly = 0; poly < kK; ++poly) {
        const uint8_t* in = pk + poly * 384;
        for (int i = 0; i < 128; ++i) {
            uint16_t t0 = static_cast<uint16_t>(in[3 * i]) |
                          (static_cast<uint16_t>(in[3 * i + 1] & 0x0FU) << 8);
            uint16_t t1 = static_cast<uint16_t>(in[3 * i + 1] >> 4) |
                          (static_cast<uint16_t>(in[3 * i + 2]) << 4);
            if (t0 >= static_cast<uint16_t>(kQ) || t1 >= static_cast<uint16_t>(kQ)) {
                return -1;
            }
        }
    }
    return 0;
}

int tc_mlkem1024_keygen(uint8_t pk[TC_MLKEM1024_PK_BYTES], uint8_t sk[TC_MLKEM1024_SK_BYTES]) {
    uint8_t d[32], z[32];
    if (tc_random_bytes(d, 32) != 0 || tc_random_bytes(z, 32) != 0) return -1;
    int rc = tc_mlkem1024_keygen_derand(d, z, pk, sk);
    tc_secure_zero(d, sizeof(d));
    tc_secure_zero(z, sizeof(z));
    return rc;
}

int tc_mlkem1024_encaps_derand(const uint8_t pk[TC_MLKEM1024_PK_BYTES],
                               const uint8_t m_in[32],
                               uint8_t ct[TC_MLKEM1024_CT_BYTES],
                               uint8_t ss[TC_MLKEM1024_SS_BYTES]) {
    if (!pk || !m_in || !ct || !ss) return -1;
    if (tc_mlkem1024_check_ek(pk) != 0) return -2;
    uint8_t m[32];
    std::memcpy(m, m_in, 32);

    uint8_t mh[64];
    std::memcpy(mh, m, 32);
    tc_sha3_256(pk, TC_MLKEM1024_PK_BYTES, mh + 32);

    uint8_t kr[64];
    tc_sha3_512(mh, 64, kr);
    std::memcpy(ss, kr, 32);

    kpke_encrypt(pk, m, kr + 32, ct);

    tc_secure_zero(m, sizeof(m));
    tc_secure_zero(mh, sizeof(mh));
    tc_secure_zero(kr, sizeof(kr));
    return 0;
}

int tc_mlkem1024_encaps(const uint8_t pk[TC_MLKEM1024_PK_BYTES],
                        uint8_t ct[TC_MLKEM1024_CT_BYTES],
                        uint8_t ss[TC_MLKEM1024_SS_BYTES]) {
    uint8_t m[32];
    if (tc_random_bytes(m, 32) != 0) return -1;
    int rc = tc_mlkem1024_encaps_derand(pk, m, ct, ss);
    tc_secure_zero(m, sizeof(m));
    return rc;
}

int tc_mlkem1024_decaps(const uint8_t sk[TC_MLKEM1024_SK_BYTES],
                        const uint8_t ct[TC_MLKEM1024_CT_BYTES],
                        uint8_t ss[TC_MLKEM1024_SS_BYTES]) {
    if (!sk || !ct || !ss) return -1;
    const uint8_t* dk_pke = sk;
    const uint8_t* ek = sk + 1536;
    const uint8_t* h_ek = sk + 3104;
    const uint8_t* z = sk + 3136;

    uint8_t m_prime[32];
    kpke_decrypt(dk_pke, ct, m_prime);

    uint8_t mh[64];
    std::memcpy(mh, m_prime, 32);
    std::memcpy(mh + 32, h_ek, 32);

    uint8_t kr_prime[64];
    tc_sha3_512(mh, 64, kr_prime);

    uint8_t ct_check[TC_MLKEM1024_CT_BYTES];
    kpke_encrypt(ek, m_prime, kr_prime + 32, ct_check);

    // Implicit rejection key: J(z || ct)
    std::vector<uint8_t> zct(32 + TC_MLKEM1024_CT_BYTES);
    std::memcpy(zct.data(), z, 32);
    std::memcpy(zct.data() + 32, ct, TC_MLKEM1024_CT_BYTES);
    uint8_t k_bar[32];
    shake256(zct.data(), zct.size(), k_bar, 32);

    // Constant-time select between K' (valid) and K_bar (tampered)
    uint8_t diff = 0;
    for (size_t i = 0; i < TC_MLKEM1024_CT_BYTES; ++i) diff |= static_cast<uint8_t>(ct[i] ^ ct_check[i]);
    uint8_t mask = static_cast<uint8_t>(-static_cast<int8_t>(diff != 0));
    for (int i = 0; i < 32; ++i) {
        ss[i] = static_cast<uint8_t>((kr_prime[i] & ~mask) | (k_bar[i] & mask));
    }

    tc_secure_zero(m_prime, sizeof(m_prime));
    tc_secure_zero(mh, sizeof(mh));
    tc_secure_zero(kr_prime, sizeof(kr_prime));
    tc_secure_zero(ct_check, sizeof(ct_check));
    tc_secure_zero(k_bar, sizeof(k_bar));
    tc_secure_zero(zct.data(), zct.size());
    return 0;
}

int tc_siv_seal(const uint8_t key[TC_SIV_KEY_BYTES],
                const uint8_t* aad, size_t aad_len,
                const uint8_t* pt, size_t pt_len,
                uint8_t* ct, uint8_t tag[TC_SIV_TAG_BYTES]) {
    if (!key || !tag) return -1;
    uint64_t s[8] {};
    for (int i = 0; i < 4; ++i) s[i] = load64_le(key + i * 8);
    s[4] = 0x4E4942424C583531ULL;
    s[5] = 0x325F5349565F5631ULL;
    s[6] = static_cast<uint64_t>(aad_len);
    s[7] = static_cast<uint64_t>(pt_len);
    nibblx512_permute(s);

    if (aad && aad_len > 0) siv_absorb(s, aad, aad_len, 0xAADAADAADAADAAD1ULL);
    if (pt && pt_len > 0) siv_absorb(s, pt, pt_len, 0x5054505450545054ULL);

    for (int i = 0; i < 4; ++i) store64_le(tag + i * 8, s[i]);
    tc_secure_zero(s, sizeof(s));

    if (pt && ct && pt_len > 0) siv_stream_xor(key, tag, pt, ct, pt_len);
    return 0;
}

int tc_siv_open(const uint8_t key[TC_SIV_KEY_BYTES],
                const uint8_t* aad, size_t aad_len,
                const uint8_t* ct, size_t ct_len,
                const uint8_t tag[TC_SIV_TAG_BYTES],
                uint8_t* pt) {
    if (!key || !tag) return -1;
    if (ct && pt && ct_len > 0) siv_stream_xor(key, tag, ct, pt, ct_len);

    uint8_t expected[32];
    uint64_t s[8] {};
    for (int i = 0; i < 4; ++i) s[i] = load64_le(key + i * 8);
    s[4] = 0x4E4942424C583531ULL;
    s[5] = 0x325F5349565F5631ULL;
    s[6] = static_cast<uint64_t>(aad_len);
    s[7] = static_cast<uint64_t>(ct_len);
    nibblx512_permute(s);

    if (aad && aad_len > 0) siv_absorb(s, aad, aad_len, 0xAADAADAADAADAAD1ULL);
    if (pt && ct_len > 0) siv_absorb(s, pt, ct_len, 0x5054505450545054ULL);
    for (int i = 0; i < 4; ++i) store64_le(expected + i * 8, s[i]);
    tc_secure_zero(s, sizeof(s));

    int bad = tc_ct_memcmp(expected, tag, 32);
    tc_secure_zero(expected, sizeof(expected));
    if (bad != 0) {
        if (pt && ct_len > 0) tc_secure_zero(pt, ct_len);
        return -1;
    }
    return 0;
}


int tc_mlock_secret(void* ptr, size_t len) {
    if (!ptr || len == 0) return -1;
    return (::mlock(ptr, len) == 0) ? 0 : -1;
}

void tc_munlock_secret(void* ptr, size_t len) {
    if (!ptr || len == 0) return;
    tc_secure_zero(ptr, len);
    (void)::munlock(ptr, len);
}

void tc_manifest_mac(const uint8_t key[32],
                     const uint8_t* data, size_t data_len,
                     uint8_t out_mac[32]) {
    uint8_t inner_key[136] {};
    uint8_t outer_key[136] {};
    for (int i = 0; i < 32; ++i) {
        inner_key[i] = static_cast<uint8_t>(key[i] ^ 0x36U);
        outer_key[i] = static_cast<uint8_t>(key[i] ^ 0x5CU);
    }
    for (int i = 32; i < 136; ++i) {
        inner_key[i] = 0x36U;
        outer_key[i] = 0x5CU;
    }
    std::vector<uint8_t> inner_buf(136 + data_len);
    std::memcpy(inner_buf.data(), inner_key, 136);
    if (data && data_len > 0) std::memcpy(inner_buf.data() + 136, data, data_len);
    uint8_t inner_hash[32];
    tc_sha3_256(inner_buf.data(), inner_buf.size(), inner_hash);

    uint8_t outer_buf[136 + 32];
    std::memcpy(outer_buf, outer_key, 136);
    std::memcpy(outer_buf + 136, inner_hash, 32);
    tc_sha3_256(outer_buf, sizeof(outer_buf), out_mac);

    tc_secure_zero(inner_key, sizeof(inner_key));
    tc_secure_zero(outer_key, sizeof(outer_key));
    tc_secure_zero(inner_hash, sizeof(inner_hash));
    tc_secure_zero(outer_buf, sizeof(outer_buf));
    tc_secure_zero(inner_buf.data(), inner_buf.size());
}

int tc_manifest_verify(const uint8_t key[32],
                       const uint8_t* data, size_t data_len,
                       const uint8_t expected_mac[32]) {
    uint8_t calc[32];
    tc_manifest_mac(key, data, data_len, calc);
    int diff = tc_ct_memcmp(calc, expected_mac, 32);
    tc_secure_zero(calc, sizeof(calc));
    return diff;
}

int tc_crypto_nist_kat(void) {
    uint8_t h256[32];
    uint8_t h512[64];
    static constexpr uint8_t kSha3_256_Empty[32] = {
        0xa7,0xff,0xc6,0xf8,0xbf,0x1e,0xd7,0x66,0x51,0xc1,0x47,0x56,0xa0,0x61,0xd6,0x62,
        0xf5,0x80,0xff,0x4d,0xe4,0x3b,0x49,0xfa,0x82,0xd8,0x0a,0x4b,0x80,0xf8,0x43,0x4a
    };
    static constexpr uint8_t kSha3_256_Abc[32] = {
        0x3a,0x98,0x5d,0xa7,0x4f,0xe2,0x25,0xb2,0x04,0x5c,0x17,0x2d,0x6b,0xd3,0x90,0xbd,
        0x85,0x5f,0x08,0x6e,0x3e,0x9d,0x52,0x5b,0x46,0xbf,0xe2,0x45,0x11,0x43,0x15,0x32
    };
    static constexpr uint8_t kSha3_512_Empty[64] = {
        0xa6,0x9f,0x73,0xcc,0xa2,0x3a,0x9a,0xc5,0xc8,0xb5,0x67,0xdc,0x18,0x5a,0x75,0x6e,
        0x97,0xc9,0x82,0x16,0x4f,0xe2,0x58,0x59,0xe0,0xd1,0xdc,0xc1,0x47,0x5c,0x80,0xa6,
        0x15,0xb2,0x12,0x3a,0xf1,0xf5,0xf9,0x4c,0x11,0xe3,0xe9,0x40,0x2c,0x3a,0xc5,0x58,
        0xf5,0x00,0x19,0x9d,0x95,0xb6,0xd3,0xe3,0x01,0x75,0x85,0x86,0x28,0x1d,0xcd,0x26
    };
    static constexpr uint8_t kSha3_512_Abc[64] = {
        0xb7,0x51,0x85,0x0b,0x1a,0x57,0x16,0x8a,0x56,0x93,0xcd,0x92,0x4b,0x6b,0x09,0x6e,
        0x08,0xf6,0x21,0x82,0x74,0x44,0xf7,0x0d,0x88,0x4f,0x5d,0x02,0x40,0xd2,0x71,0x2e,
        0x10,0xe1,0x16,0xe9,0x19,0x2a,0xf3,0xc9,0x1a,0x7e,0xc5,0x76,0x47,0xe3,0x93,0x40,
        0x57,0x34,0x0b,0x4c,0xf4,0x08,0xd5,0xa5,0x65,0x92,0xf8,0x27,0x4e,0xec,0x53,0xf0
    };
    const uint8_t abc[3] = {'a', 'b', 'c'};

    tc_sha3_256(nullptr, 0, h256);
    if (tc_ct_memcmp(h256, kSha3_256_Empty, 32) != 0) return -1;
    tc_sha3_256(abc, 3, h256);
    if (tc_ct_memcmp(h256, kSha3_256_Abc, 32) != 0) return -2;
    tc_sha3_512(nullptr, 0, h512);
    if (tc_ct_memcmp(h512, kSha3_512_Empty, 64) != 0) return -3;
    tc_sha3_512(abc, 3, h512);
    if (tc_ct_memcmp(h512, kSha3_512_Abc, 64) != 0) return -4;
    return 0;
}

int tc_crypto_self_test(void) {
    if (tc_crypto_nist_kat() != 0) return -100;
    // 1. NIST SHA3-256("") KAT: a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a
    uint8_t h[32];
    tc_sha3_256(nullptr, 0, h);
    static constexpr uint8_t kEmptySha3[32] = {
        0xa7, 0xff, 0xc6, 0xf8, 0xbf, 0x1e, 0xd7, 0x66, 0x51, 0xc1, 0x47, 0x56, 0xa0, 0x61, 0xd6, 0x62,
        0xf5, 0x80, 0xff, 0x4d, 0xe4, 0x3b, 0x49, 0xfa, 0x82, 0xd8, 0x0a, 0x4b, 0x80, 0xf8, 0x43, 0x4a
    };
    if (tc_ct_memcmp(h, kEmptySha3, 32) != 0) return -1;

    // 2. ML-KEM-1024 Keygen -> Encaps -> Decaps + FO Implicit Rejection
    uint8_t pk[TC_MLKEM1024_PK_BYTES], sk[TC_MLKEM1024_SK_BYTES], ct[TC_MLKEM1024_CT_BYTES];
    uint8_t ss_enc[32], ss_dec[32], ss_bad[32];
    if (tc_mlkem1024_keygen(pk, sk) != 0) return -2;
    if (tc_mlkem1024_encaps(pk, ct, ss_enc) != 0) return -3;
    if (tc_mlkem1024_decaps(sk, ct, ss_dec) != 0) return -4;
    if (tc_ct_memcmp(ss_enc, ss_dec, 32) != 0) return -5;

    ct[17] ^= 0x42U;  // Tamper ciphertext
    if (tc_mlkem1024_decaps(sk, ct, ss_bad) != 0) return -6;
    if (tc_ct_memcmp(ss_enc, ss_bad, 32) == 0) return -7;  // Must implicitly reject

    // 3. NIBBLX-512 SIV AEAD with ML-KEM shared secret
    const uint8_t msg[] = "CLASSIFIED-TACTICAL-PAYLOAD-NIBBLX";
    const uint8_t aad[] = "CLEARANCE:TOP_SECRET:ZONE=3";
    uint8_t enc[sizeof(msg)], dec[sizeof(msg)], tag[32];
    if (tc_siv_seal(ss_enc, aad, sizeof(aad) - 1, msg, sizeof(msg) - 1, enc, tag) != 0) return -8;
    if (tc_siv_open(ss_dec, aad, sizeof(aad) - 1, enc, sizeof(msg) - 1, tag, dec) != 0) return -9;
    if (tc_ct_memcmp(msg, dec, sizeof(msg) - 1) != 0) return -10;

    // Tamper tag -> must fail closed & zeroize output
    tag[0] ^= 0x01U;
    if (tc_siv_open(ss_dec, aad, sizeof(aad) - 1, enc, sizeof(msg) - 1, tag, dec) == 0) return -11;

    tc_secure_zero(sk, sizeof(sk));
    tc_secure_zero(ss_enc, sizeof(ss_enc));
    tc_secure_zero(ss_dec, sizeof(ss_dec));
    return 0;
}

}  // extern "C"


/* ===================== XMSS-SHA3-256 (RFC 8391 / NIST SP 800-208) ===================== */
/* Parameters: n=32 bytes, w=16 (log2(w)=4), len1=64, len2=3, len=67, tree height H=6 (64 sigs) */

struct tc_xmss_keypair {
    uint8_t sk_seed[32];
    uint8_t sk_prf[32];
    uint8_t pub_seed[32];
    uint8_t root[32];
    uint32_t next_idx;
    /* Precomputed Merkle tree nodes: level 0 has 64 leaves, ..., level 6 has 1 root -> 127 nodes */
    uint8_t tree[(2U * TC_XMSS_MAX_SIGS - 1U) * 32U];
};

namespace {

static constexpr uint32_t kWotsLen1 = 64;
static constexpr uint32_t kWotsLen2 = 3;
static constexpr uint32_t kWotsLen  = 67;

inline void store32_be(uint8_t* p, uint32_t v) noexcept {
    p[0] = static_cast<uint8_t>((v >> 24) & 0xffu);
    p[1] = static_cast<uint8_t>((v >> 16) & 0xffu);
    p[2] = static_cast<uint8_t>((v >> 8) & 0xffu);
    p[3] = static_cast<uint8_t>(v & 0xffu);
}

inline uint32_t load32_be(const uint8_t* p) noexcept {
    return (static_cast<uint32_t>(p[0]) << 24) |
           (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) |
           static_cast<uint32_t>(p[3]);
}

/* Domain-separated SHA3-256 PRF / hash helpers */
void xmss_prf(const uint8_t key[32], uint8_t domain, uint32_t a, uint32_t b, uint32_t c, uint8_t out[32]) {
    uint8_t in[32 + 1 + 12];
    std::memcpy(in, key, 32);
    in[32] = domain;
    store32_be(in + 33, a);
    store32_be(in + 37, b);
    store32_be(in + 41, c);
    tc_sha3_256(in, sizeof(in), out);
    tc_secure_zero(in, sizeof(in));
}

void wots_chain(const uint8_t pub_seed[32], uint32_t leaf_idx, uint32_t chain_idx,
                uint8_t val[32], uint32_t start_step, uint32_t steps) {
    uint8_t in[1 + 32 + 12 + 32];
    in[0] = 0x11U; /* WOTS chain domain */
    std::memcpy(in + 1, pub_seed, 32);
    store32_be(in + 33, leaf_idx);
    store32_be(in + 37, chain_idx);
    for (uint32_t s = start_step; s < start_step + steps; ++s) {
        store32_be(in + 41, s);
        std::memcpy(in + 45, val, 32);
        tc_sha3_256(in, sizeof(in), val);
    }
    tc_secure_zero(in, sizeof(in));
}

void wots_base_w16_checksum(const uint8_t msg_hash[32], uint8_t digits[kWotsLen]) {
    uint32_t csum = 0;
    for (uint32_t i = 0; i < 32; ++i) {
        uint8_t hi = (msg_hash[i] >> 4) & 0x0fu;
        uint8_t lo = msg_hash[i] & 0x0fu;
        digits[2 * i] = hi;
        digits[2 * i + 1] = lo;
        csum += (15u - hi) + (15u - lo);
    }
    /* Encode 12-bit checksum in 3 base-16 digits */
    digits[64] = static_cast<uint8_t>((csum >> 8) & 0x0fu);
    digits[65] = static_cast<uint8_t>((csum >> 4) & 0x0fu);
    digits[66] = static_cast<uint8_t>(csum & 0x0fu);
}

void wots_pk_to_leaf(const uint8_t pub_seed[32], uint32_t leaf_idx,
                     const uint8_t wots_pk[kWotsLen * 32], uint8_t out_leaf[32]) {
    std::vector<uint8_t> buf(1 + 32 + 4 + kWotsLen * 32);
    buf[0] = 0x22U; /* L-tree leaf compression domain */
    std::memcpy(buf.data() + 1, pub_seed, 32);
    store32_be(buf.data() + 33, leaf_idx);
    std::memcpy(buf.data() + 37, wots_pk, kWotsLen * 32);
    tc_sha3_256(buf.data(), buf.size(), out_leaf);
    tc_secure_zero(buf.data(), buf.size());
}

void xmss_node_hash(const uint8_t pub_seed[32], uint32_t level, uint32_t index,
                    const uint8_t left[32], const uint8_t right[32], uint8_t out[32]) {
    uint8_t in[1 + 32 + 8 + 64];
    in[0] = 0x33U; /* Merkle internal node domain */
    std::memcpy(in + 1, pub_seed, 32);
    store32_be(in + 33, level);
    store32_be(in + 37, index);
    std::memcpy(in + 41, left, 32);
    std::memcpy(in + 73, right, 32);
    tc_sha3_256(in, sizeof(in), out);
}

void xmss_msg_digest(const uint8_t r[32], const uint8_t root[32], uint32_t leaf_idx,
                     const uint8_t* msg, size_t msg_len, uint8_t out[32]) {
    std::vector<uint8_t> buf(1 + 32 + 32 + 4 + msg_len);
    buf[0] = 0x44U; /* Randomized message hash domain */
    std::memcpy(buf.data() + 1, r, 32);
    std::memcpy(buf.data() + 33, root, 32);
    store32_be(buf.data() + 65, leaf_idx);
    if (msg && msg_len > 0) std::memcpy(buf.data() + 69, msg, msg_len);
    tc_sha3_256(buf.data(), buf.size(), out);
}

inline size_t xmss_level_offset(uint32_t level) noexcept {
    /* Level 0 starts at 0 (64 nodes), level 1 at 64 (32 nodes), ..., level 6 at 126 (1 node) */
    size_t off = 0;
    uint32_t cnt = TC_XMSS_MAX_SIGS;
    for (uint32_t l = 0; l < level; ++l) {
        off += cnt;
        cnt >>= 1;
    }
    return off;
}

}  // namespace

extern "C" {

tc_xmss_keypair_t* tc_xmss_keygen(uint8_t out_pk[TC_XMSS_PK_BYTES]) {
    if (!out_pk) return nullptr;
    auto* kp = new (std::nothrow) tc_xmss_keypair_t();
    if (!kp) return nullptr;
    std::memset(kp, 0, sizeof(*kp));
    (void)tc_mlock_secret(kp->sk_seed, sizeof(kp->sk_seed));
    (void)tc_mlock_secret(kp->sk_prf, sizeof(kp->sk_prf));

    if (tc_random_bytes(kp->sk_seed, 32) != 0 ||
        tc_random_bytes(kp->sk_prf, 32) != 0 ||
        tc_random_bytes(kp->pub_seed, 32) != 0) {
        tc_xmss_destroy(kp);
        return nullptr;
    }

    /* Compute all 64 WOTS+ leaf public keys */
    std::vector<uint8_t> wots_pk(kWotsLen * 32);
    for (uint32_t leaf = 0; leaf < TC_XMSS_MAX_SIGS; ++leaf) {
        for (uint32_t i = 0; i < kWotsLen; ++i) {
            uint8_t* slot = wots_pk.data() + i * 32;
            xmss_prf(kp->sk_seed, 0x01U, leaf, i, 0, slot);
            wots_chain(kp->pub_seed, leaf, i, slot, 0, 15);
        }
        wots_pk_to_leaf(kp->pub_seed, leaf, wots_pk.data(), kp->tree + leaf * 32);
    }
    tc_secure_zero(wots_pk.data(), wots_pk.size());

    /* Build Merkle tree upward to root */
    for (uint32_t lvl = 0; lvl < TC_XMSS_HEIGHT; ++lvl) {
        uint32_t count = TC_XMSS_MAX_SIGS >> lvl;
        size_t src_off = xmss_level_offset(lvl);
        size_t dst_off = xmss_level_offset(lvl + 1);
        for (uint32_t i = 0; i < count / 2; ++i) {
            xmss_node_hash(
                kp->pub_seed, lvl + 1, i,
                kp->tree + (src_off + 2 * i) * 32,
                kp->tree + (src_off + 2 * i + 1) * 32,
                kp->tree + (dst_off + i) * 32);
        }
    }

    size_t root_off = xmss_level_offset(TC_XMSS_HEIGHT);
    std::memcpy(kp->root, kp->tree + root_off * 32, 32);
    kp->next_idx = 0;

    std::memcpy(out_pk, kp->root, 32);
    std::memcpy(out_pk + 32, kp->pub_seed, 32);
    return kp;
}

void tc_xmss_destroy(tc_xmss_keypair_t* kp) {
    if (!kp) return;
    tc_munlock_secret(kp->sk_seed, sizeof(kp->sk_seed));
    tc_munlock_secret(kp->sk_prf, sizeof(kp->sk_prf));
    tc_secure_zero(kp, sizeof(*kp));
    delete kp;
}

uint32_t tc_xmss_remaining_sigs(const tc_xmss_keypair_t* kp) {
    if (!kp || kp->next_idx >= TC_XMSS_MAX_SIGS) return 0;
    return TC_XMSS_MAX_SIGS - kp->next_idx;
}

int tc_xmss_sign(tc_xmss_keypair_t* kp,
                 const uint8_t* msg, size_t msg_len,
                 uint8_t out_sig[TC_XMSS_SIG_BYTES]) {
    if (!kp || !out_sig) return -1;
    if (kp->next_idx >= TC_XMSS_MAX_SIGS) return -2; /* One-time leaf space exhausted */

    uint32_t idx = kp->next_idx++;
    store32_be(out_sig, idx);

    /* Randomized r = PRF(sk_prf, idx) */
    uint8_t* r = out_sig + 4;
    xmss_prf(kp->sk_prf, 0x02U, idx, 0, 0, r);

    uint8_t digest[32];
    xmss_msg_digest(r, kp->root, idx, msg, msg_len, digest);

    uint8_t digits[kWotsLen];
    wots_base_w16_checksum(digest, digits);

    uint8_t* wots_sig = out_sig + 4 + 32;
    for (uint32_t i = 0; i < kWotsLen; ++i) {
        uint8_t* slot = wots_sig + i * 32;
        xmss_prf(kp->sk_seed, 0x01U, idx, i, 0, slot);
        wots_chain(kp->pub_seed, idx, i, slot, 0, digits[i]);
    }

    /* Authentication path (sibling at each tree level) */
    uint8_t* auth = out_sig + 4 + 32 + kWotsLen * 32;
    uint32_t cur = idx;
    for (uint32_t lvl = 0; lvl < TC_XMSS_HEIGHT; ++lvl) {
        uint32_t sibling = cur ^ 1u;
        size_t off = xmss_level_offset(lvl) + sibling;
        std::memcpy(auth + lvl * 32, kp->tree + off * 32, 32);
        cur >>= 1;
    }

    tc_secure_zero(digest, sizeof(digest));
    tc_secure_zero(digits, sizeof(digits));
    return 0;
}

int tc_xmss_verify(const uint8_t pk[TC_XMSS_PK_BYTES],
                   const uint8_t* msg, size_t msg_len,
                   const uint8_t sig[TC_XMSS_SIG_BYTES]) {
    if (!pk || !sig) return -1;
    const uint8_t* root = pk;
    const uint8_t* pub_seed = pk + 32;

    uint32_t idx = load32_be(sig);
    if (idx >= TC_XMSS_MAX_SIGS) return -2;

    const uint8_t* r = sig + 4;
    const uint8_t* wots_sig = sig + 4 + 32;
    const uint8_t* auth = sig + 4 + 32 + kWotsLen * 32;

    uint8_t digest[32];
    xmss_msg_digest(r, root, idx, msg, msg_len, digest);

    uint8_t digits[kWotsLen];
    wots_base_w16_checksum(digest, digits);

    std::vector<uint8_t> wots_pk(kWotsLen * 32);
    for (uint32_t i = 0; i < kWotsLen; ++i) {
        uint8_t* slot = wots_pk.data() + i * 32;
        std::memcpy(slot, wots_sig + i * 32, 32);
        wots_chain(pub_seed, idx, i, slot, digits[i], 15u - digits[i]);
    }

    uint8_t node[32];
    wots_pk_to_leaf(pub_seed, idx, wots_pk.data(), node);

    uint32_t cur = idx;
    for (uint32_t lvl = 0; lvl < TC_XMSS_HEIGHT; ++lvl) {
        const uint8_t* sibling = auth + lvl * 32;
        uint8_t next_node[32];
        if ((cur & 1u) == 0u) {
            xmss_node_hash(pub_seed, lvl + 1, cur >> 1, node, sibling, next_node);
        } else {
            xmss_node_hash(pub_seed, lvl + 1, cur >> 1, sibling, node, next_node);
        }
        std::memcpy(node, next_node, 32);
        cur >>= 1;
    }

    return tc_ct_memcmp(node, root, 32);
}

int tc_xmss_export_state(const tc_xmss_keypair_t* kp, uint8_t out_state[TC_XMSS_STATE_BYTES]) {
    if (!kp || !out_state) return -1;
    std::memcpy(out_state, kp->sk_seed, 32);
    std::memcpy(out_state + 32, kp->sk_prf, 32);
    std::memcpy(out_state + 64, kp->pub_seed, 32);
    store32_be(out_state + 96, kp->next_idx);
    return 0;
}

tc_xmss_keypair_t* tc_xmss_import_state(const uint8_t in_state[TC_XMSS_STATE_BYTES],
                                        uint8_t out_pk[TC_XMSS_PK_BYTES]) {
    if (!in_state || !out_pk) return nullptr;
    uint32_t next_idx = load32_be(in_state + 96);
    if (next_idx > TC_XMSS_MAX_SIGS) return nullptr;

    auto* kp = new (std::nothrow) tc_xmss_keypair_t();
    if (!kp) return nullptr;
    std::memset(kp, 0, sizeof(*kp));
    (void)tc_mlock_secret(kp->sk_seed, sizeof(kp->sk_seed));
    (void)tc_mlock_secret(kp->sk_prf, sizeof(kp->sk_prf));

    std::memcpy(kp->sk_seed, in_state, 32);
    std::memcpy(kp->sk_prf, in_state + 32, 32);
    std::memcpy(kp->pub_seed, in_state + 64, 32);
    kp->next_idx = next_idx;

    std::vector<uint8_t> wots_pk(kWotsLen * 32);
    for (uint32_t leaf = 0; leaf < TC_XMSS_MAX_SIGS; ++leaf) {
        for (uint32_t i = 0; i < kWotsLen; ++i) {
            uint8_t* slot = wots_pk.data() + i * 32;
            xmss_prf(kp->sk_seed, 0x01U, leaf, i, 0, slot);
            wots_chain(kp->pub_seed, leaf, i, slot, 0, 15);
        }
        wots_pk_to_leaf(kp->pub_seed, leaf, wots_pk.data(), kp->tree + leaf * 32);
    }
    tc_secure_zero(wots_pk.data(), wots_pk.size());

    for (uint32_t lvl = 0; lvl < TC_XMSS_HEIGHT; ++lvl) {
        uint32_t count = TC_XMSS_MAX_SIGS >> lvl;
        size_t src_off = xmss_level_offset(lvl);
        size_t dst_off = xmss_level_offset(lvl + 1);
        for (uint32_t i = 0; i < count / 2; ++i) {
            xmss_node_hash(
                kp->pub_seed, lvl + 1, i,
                kp->tree + (src_off + 2 * i) * 32,
                kp->tree + (src_off + 2 * i + 1) * 32,
                kp->tree + (dst_off + i) * 32);
        }
    }

    size_t root_off = xmss_level_offset(TC_XMSS_HEIGHT);
    std::memcpy(kp->root, kp->tree + root_off * 32, 32);
    std::memcpy(out_pk, kp->root, 32);
    std::memcpy(out_pk + 32, kp->pub_seed, 32);
    return kp;
}

}  // extern "C"
