#include "engine_internal.hpp"

#include <algorithm>
#include <cstring>
#include <fcntl.h>
#include <sys/syscall.h>
#include <unistd.h>

namespace faultplane {

/* ============================================================================
 * 1. NIBBLX-ElasticCache: 16 KiB L1d Breakeven-Gated Ghost Ring
 * ============================================================================ */
ElasticGhostRing::ElasticGhostRing(uint64_t init_breakeven_ticks) noexcept
    : breakeven_ticks_(init_breakeven_ticks ? init_breakeven_ticks : 64) {}

void ElasticGhostRing::record_eviction(uint64_t key, uint64_t now_tick) noexcept {
    ring_[head_] = Slot{key, now_tick};
    head_ = (head_ + 1) & (kSlots - 1);
}

bool ElasticGhostRing::check_and_gate_promotion(uint64_t key, uint64_t now_tick,
                                                bool& was_ghost_hit) noexcept {
    was_ghost_hit = false;
    for (size_t i = 0; i < kSlots; ++i) {
        if (ring_[i].key == key && ring_[i].evict_tick != 0) {
            was_ghost_hit = true;
            uint64_t dt = (now_tick >= ring_[i].evict_tick) ? (now_tick - ring_[i].evict_tick) : 0;
            ring_[i].key = 0;
            ring_[i].evict_tick = 0;
            /* Breakeven-Gated Ghost Promotion: promote only when dt <= breakeven_ticks */
            if (dt <= breakeven_ticks_) {
                breakeven_ticks_ = std::min<uint64_t>(512, breakeven_ticks_ + 2);
                return true;
            }
            breakeven_ticks_ = std::max<uint64_t>(16, breakeven_ticks_ - 1);
            return false;
        }
    }
    return false;
}

/* ============================================================================
 * 2. 0xNB-KV Inspired Swiss-Style Control-Byte Hash Table (Cross-VM Dedup)
 * ============================================================================ */
namespace {
constexpr uint8_t kCtrlEmpty = 0x80U;
inline uint8_t h2_tag(uint64_t hash) noexcept {
    return static_cast<uint8_t>(hash & 0x7FU);
}
} // namespace

SwissDedupTable::SwissDedupTable(size_t initial_cap) {
    size_t cap = 64;
    while (cap < initial_cap) cap <<= 1;
    ctrl_.assign(cap, kCtrlEmpty);
    slots_.resize(cap);
    cap_ = cap;
    count_ = 0;
}

void SwissDedupTable::clear() noexcept {
    std::fill(ctrl_.begin(), ctrl_.end(), kCtrlEmpty);
    count_ = 0;
}

void SwissDedupTable::rehash(size_t new_cap) {
    std::vector<uint8_t> new_ctrl(new_cap, kCtrlEmpty);
    std::vector<DedupEntry> new_slots(new_cap);
    const size_t mask = new_cap - 1;

    for (size_t i = 0; i < cap_; ++i) {
        if (ctrl_[i] != kCtrlEmpty) {
            uint64_t h = slots_[i].content_hash;
            size_t idx = static_cast<size_t>(h >> 7) & mask;
            while (new_ctrl[idx] != kCtrlEmpty) {
                idx = (idx + 1) & mask;
            }
            new_ctrl[idx] = h2_tag(h);
            new_slots[idx] = slots_[i];
        }
    }
    ctrl_.swap(new_ctrl);
    slots_.swap(new_slots);
    cap_ = new_cap;
}

SwissDedupTable::DedupEntry* SwissDedupTable::find(uint64_t content_hash) noexcept {
    if (cap_ == 0) return nullptr;
    const size_t mask = cap_ - 1;
    const uint8_t tag = h2_tag(content_hash);
    size_t idx = static_cast<size_t>(content_hash >> 7) & mask;

    for (size_t probe = 0; probe < cap_; ++probe) {
        uint8_t c = ctrl_[idx];
        if (c == kCtrlEmpty) return nullptr;
        if (c == tag && slots_[idx].content_hash == content_hash) {
            /* Update 4-bit Morris LFU counter packed in upper nibble (0 extra bytes) */
            uint16_t cnt = (slots_[idx].morris_lfu >> 12) & 0x0FU;
            if (cnt < 15) cnt += 1;
            slots_[idx].morris_lfu = static_cast<uint16_t>((cnt << 12) | (slots_[idx].morris_lfu & 0x0FFFU));
            return &slots_[idx];
        }
        idx = (idx + 1) & mask;
    }
    return nullptr;
}

SwissDedupTable::DedupEntry* SwissDedupTable::insert_or_get(uint64_t content_hash,
                                                            const DedupEntry& val) {
    if ((count_ + 1) * 10 >= cap_ * 7) {
        rehash(cap_ * 2);
    }
    const size_t mask = cap_ - 1;
    const uint8_t tag = h2_tag(content_hash);
    size_t idx = static_cast<size_t>(content_hash >> 7) & mask;

    for (size_t probe = 0; probe < cap_; ++probe) {
        uint8_t c = ctrl_[idx];
        if (c == kCtrlEmpty) {
            ctrl_[idx] = tag;
            slots_[idx] = val;
            slots_[idx].content_hash = content_hash;
            ++count_;
            return &slots_[idx];
        }
        if (c == tag && slots_[idx].content_hash == content_hash) {
            return &slots_[idx];
        }
        idx = (idx + 1) & mask;
    }
    return nullptr;
}

/* ============================================================================
 * 3. NIBBLX-512 Inspired Branchless ARX-Chi 2-Pass SIV AEAD (Zero-Dep C++20)
 * ============================================================================ */
namespace {

inline uint64_t rotl64(uint64_t x, unsigned r) noexcept {
    return (x << r) | (x >> (64U - r));
}

/* 512-bit (8 x 64-bit) ARX-Chi Sponge Permutation (16 rounds, constant-time, 0 branches) */
void arx_chi_permute_p16(uint64_t st[8]) noexcept {
    static constexpr uint64_t kRC[16] = {
        0x243f6a8885a308d3ULL, 0x13198a2e03707344ULL, 0xa4093822299f31d0ULL, 0x082efa98ec4e6c89ULL,
        0x452821e638d01377ULL, 0xbe5466cf34e90c6cULL, 0xc0ac29b7c97c50ddULL, 0x3f84d5b5b5470917ULL,
        0x9216d5d98979fb1bULL, 0xd1310ba698dfb5acULL, 0x2ffd72dbd01adfb7ULL, 0xb8e1afed6a267e96ULL,
        0xba7c9045f12c7f99ULL, 0x24a19947b3916cf7ULL, 0x0801f2e2858efc16ULL, 0x636920d871574e69ULL
    };
    for (int r = 0; r < 16; ++r) {
        st[0] ^= kRC[r];
        /* ARX quarter-mix */
        st[0] += st[4]; st[4] = rotl64(st[4] ^ st[0], 17);
        st[1] += st[5]; st[5] = rotl64(st[5] ^ st[1], 29);
        st[2] += st[6]; st[6] = rotl64(st[6] ^ st[2], 41);
        st[3] += st[7]; st[7] = rotl64(st[7] ^ st[3], 53);

        /* Non-linear Chi layer across 8 lanes */
        uint64_t t[8];
        for (int i = 0; i < 8; ++i) {
            t[i] = st[i] ^ ((~st[(i + 1) & 7]) & st[(i + 2) & 7]);
        }
        /* Word rotation diffusion */
        for (int i = 0; i < 8; ++i) {
            st[i] = rotl64(t[(i + 3) & 7], static_cast<unsigned>((i * 7 + 5) & 63));
        }
    }
}

void sponge_init_keyed(uint64_t st[8], const uint8_t key[32], uint64_t aad, uint64_t domain) noexcept {
    for (int i = 0; i < 4; ++i) {
        std::memcpy(&st[i], key + i * 8, 8);
    }
    st[4] = aad;
    st[5] = domain;
    st[6] = 0x4e4942424c583531ULL; /* "NIBBLX51" */
    st[7] = 0x325f5349565f5633ULL; /* "2_SIV_V3" */
    arx_chi_permute_p16(st);
}

void compute_siv_tag(const uint8_t key[32], uint64_t aad,
                     const uint8_t* data, size_t len, uint8_t tag_out[16]) noexcept {
    uint64_t st[8];
    sponge_init_keyed(st, key, aad, 0x01ULL);
    size_t pos = 0;
    while (pos < len) {
        size_t chunk = std::min<size_t>(32, len - pos);
        uint8_t block[32]{};
        std::memcpy(block, data + pos, chunk);
        if (chunk < 32) block[chunk] = 0x80U;
        for (int i = 0; i < 4; ++i) {
            uint64_t w = 0;
            std::memcpy(&w, block + i * 8, 8);
            st[i] ^= w;
        }
        arx_chi_permute_p16(st);
        pos += chunk;
    }
    st[4] ^= static_cast<uint64_t>(len);
    arx_chi_permute_p16(st);
    std::memcpy(tag_out, &st[0], 8);
    std::memcpy(tag_out + 8, &st[1], 8);
}

void apply_keystream(const uint8_t key[32], uint64_t aad, const uint8_t tag[16],
                     const uint8_t* src, uint8_t* dst, size_t len) noexcept {
    uint64_t st[8];
    sponge_init_keyed(st, key, aad, 0x02ULL);
    uint64_t t0 = 0, t1 = 0;
    std::memcpy(&t0, tag, 8);
    std::memcpy(&t1, tag + 8, 8);
    st[0] ^= t0;
    st[1] ^= t1;
    arx_chi_permute_p16(st);

    size_t pos = 0;
    while (pos < len) {
        uint8_t ks[32];
        for (int i = 0; i < 4; ++i) {
            std::memcpy(ks + i * 8, &st[i], 8);
        }
        size_t chunk = std::min<size_t>(32, len - pos);
        for (size_t k = 0; k < chunk; ++k) {
            dst[pos + k] = src[pos + k] ^ ks[k];
        }
        pos += chunk;
        if (pos < len) {
            arx_chi_permute_p16(st);
        }
    }
}

} // namespace


void secure_zero(void* ptr, size_t len) noexcept {
    if (!ptr || len == 0) return;
    volatile uint8_t* p = static_cast<volatile uint8_t*>(ptr);
    for (size_t i = 0; i < len; ++i) {
        p[i] = 0;
    }
}

bool fill_os_csprng(uint8_t* dst, size_t len) noexcept {
    if (!dst || len == 0) return false;
    size_t got = 0;
#ifdef __NR_getrandom
    while (got < len) {
        long n = ::syscall(__NR_getrandom, dst + got, len - got, 0U);
        if (n > 0) {
            got += static_cast<size_t>(n);
        } else {
            break;
        }
    }
    if (got == len) return true;
#endif
    int fd = ::open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    while (got < len) {
        ssize_t n = ::read(fd, dst + got, len - got);
        if (n <= 0) {
            ::close(fd);
            return false;
        }
        got += static_cast<size_t>(n);
    }
    ::close(fd);
    return true;
}

void nibblx512_siv_seal(const uint8_t key[32], uint64_t aad_vm_vaddr,
                        const uint8_t* plaintext, size_t pt_len,
                        std::vector<uint8_t>& out_sealed) {
    out_sealed.resize(kSivTagBytes + pt_len);
    uint8_t tag[kSivTagBytes];
    compute_siv_tag(key, aad_vm_vaddr, plaintext, pt_len, tag);
    std::memcpy(out_sealed.data(), tag, kSivTagBytes);
    apply_keystream(key, aad_vm_vaddr, tag, plaintext, out_sealed.data() + kSivTagBytes, pt_len);
}

bool nibblx512_siv_open(const uint8_t key[32], uint64_t aad_vm_vaddr,
                        const uint8_t* sealed, size_t sealed_len,
                        std::vector<uint8_t>& out_plaintext) {
    if (!sealed || sealed_len < kSivTagBytes) return false;
    const size_t pt_len = sealed_len - kSivTagBytes;
    const uint8_t* tag = sealed;
    out_plaintext.resize(pt_len);
    apply_keystream(key, aad_vm_vaddr, tag, sealed + kSivTagBytes, out_plaintext.data(), pt_len);

    uint8_t expected[kSivTagBytes];
    compute_siv_tag(key, aad_vm_vaddr, out_plaintext.data(), pt_len, expected);

    /* Constant-time tag comparison (0 secret-dependent branches) */
    uint8_t diff = 0;
    for (size_t i = 0; i < kSivTagBytes; ++i) {
        diff |= static_cast<uint8_t>(tag[i] ^ expected[i]);
    }
    if (diff != 0) {
        std::fill(out_plaintext.begin(), out_plaintext.end(), 0);
        out_plaintext.clear();
        return false;
    }
    return true;
}

} // namespace faultplane
