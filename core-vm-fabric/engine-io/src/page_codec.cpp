#include "engine_internal.hpp"

#include <algorithm>
#include <array>
#include <cstring>

namespace faultplane {

bool is_zero_page(const uint8_t* page_4k) noexcept {
    uint64_t acc = 0;
    for (size_t i = 0; i < kPageSize; i += 8) {
        uint64_t word = 0;
        std::memcpy(&word, page_4k + i, sizeof(word));
        acc |= word;
        if (acc != 0) return false;
    }
    return true;
}

uint64_t hash_page_content(const uint8_t* page_4k) noexcept {
    uint64_t h = 0x9e3779b97f4a7c15ULL;
    for (size_t i = 0; i < kPageSize; i += 8) {
        uint64_t w = 0;
        std::memcpy(&w, page_4k + i, sizeof(w));
        h ^= w + 0x9e3779b97f4a7c15ULL + (h << 6) + (h >> 2);
    }
    h ^= h >> 30;
    h *= 0xbf58476d1ce4e5b9ULL;
    h ^= h >> 27;
    h *= 0x94d049bb133111ebULL;
    h ^= h >> 31;
    return h ? h : 1ULL;
}

namespace {

void encode_rle_body(const uint8_t* src, std::vector<uint8_t>& out) {
    out.clear();
    out.push_back(kCodecRle);
    size_t i = 0;
    while (i < kPageSize) {
        uint8_t val = src[i];
        size_t run = 1;
        while (i + run < kPageSize && src[i + run] == val && run < 255) {
            ++run;
        }
        if (run >= 4) {
            out.push_back(0x80U | static_cast<uint8_t>(run & 0x7FU));
            if (run > 127) {
                /* Split long run cleanly into <= 127 chunks */
                out.back() = 0xFFU;
                out.push_back(val);
                i += 127;
            } else {
                out.push_back(val);
                i += run;
            }
        } else {
            size_t lit_start = i;
            size_t lit_len = 0;
            while (i < kPageSize && lit_len < 127) {
                size_t look_run = 1;
                while (i + look_run < kPageSize && src[i + look_run] == src[i] && look_run < 4) {
                    ++look_run;
                }
                if (look_run >= 4 && lit_len > 0) break;
                ++i;
                ++lit_len;
            }
            out.push_back(static_cast<uint8_t>(lit_len));
            out.insert(out.end(), src + lit_start, src + lit_start + lit_len);
        }
    }
}

/* Zero-dependency LZ4-style 4-byte hash match encoder for structured / dense VM pages */
void encode_lz_fast_body(const uint8_t* src, std::vector<uint8_t>& out) {
    out.clear();
    out.push_back(kCodecLzFast);
    std::array<int16_t, 1024> ht{};
    ht.fill(-1);

    size_t i = 0;
    size_t anchor = 0;

    auto flush_literals = [&](size_t lit_end) {
        while (anchor < lit_end) {
            size_t chunk = std::min<size_t>(127, lit_end - anchor);
            out.push_back(static_cast<uint8_t>(chunk)); /* MSB=0 => literal run */
            out.insert(out.end(), src + anchor, src + anchor + chunk);
            anchor += chunk;
        }
    };

    while (i + 4 <= kPageSize) {
        uint32_t seq = 0;
        std::memcpy(&seq, src + i, sizeof(seq));
        uint32_t h = (seq * 2654435761U) >> 22;
        int16_t prev = ht[h];
        ht[h] = static_cast<int16_t>(i);

        if (prev >= 0 && (i - static_cast<size_t>(prev)) <= 4095) {
            size_t ref = static_cast<size_t>(prev);
            uint32_t ref_seq = 0;
            std::memcpy(&ref_seq, src + ref, sizeof(ref_seq));
            if (ref_seq == seq) {
                size_t mlen = 4;
                while (i + mlen < kPageSize && mlen < 130 && src[ref + mlen] == src[i + mlen]) {
                    ++mlen;
                }
                flush_literals(i);
                uint16_t dist = static_cast<uint16_t>(i - ref);
                out.push_back(static_cast<uint8_t>(0x80U | (mlen - 4)));
                out.push_back(static_cast<uint8_t>(dist & 0xFFU));
                out.push_back(static_cast<uint8_t>((dist >> 8) & 0xFFU));
                i += mlen;
                anchor = i;
                continue;
            }
        }
        ++i;
    }
    flush_literals(kPageSize);
}

} // namespace

size_t compress_page_hybrid(const uint8_t* page_4k, std::vector<uint8_t>& out) {
    out.clear();
    if (is_zero_page(page_4k)) {
        out.push_back(kCodecZero);
        return out.size();
    }

    std::vector<uint8_t> rle_buf;
    rle_buf.reserve(kPageSize / 2);
    encode_rle_body(page_4k, rle_buf);

    std::vector<uint8_t> lz_buf;
    lz_buf.reserve(kPageSize / 2);
    encode_lz_fast_body(page_4k, lz_buf);

    const std::vector<uint8_t>& best = (lz_buf.size() < rle_buf.size()) ? lz_buf : rle_buf;
    if (best.size() < kPageSize) {
        out = best;
        return out.size();
    }

    out.reserve(kPageSize + 1);
    out.push_back(kCodecRaw);
    out.insert(out.end(), page_4k, page_4k + kPageSize);
    return out.size();
}

bool decompress_page_hybrid(const uint8_t* in, size_t in_len, uint8_t* out_page_4k) {
    if (!in || in_len == 0 || !out_page_4k) return false;
    const uint8_t mode = in[0];

    if (mode == kCodecZero) {
        std::memset(out_page_4k, 0, kPageSize);
        return true;
    }
    if (mode == kCodecRaw) {
        if (in_len != kPageSize + 1) return false;
        std::memcpy(out_page_4k, in + 1, kPageSize);
        return true;
    }
    if (mode == kCodecRle) {
        size_t ip = 1;
        size_t op = 0;
        while (ip < in_len && op < kPageSize) {
            uint8_t hdr = in[ip++];
            if (hdr & 0x80U) {
                size_t run = static_cast<size_t>(hdr & 0x7FU);
                if (run == 0 || ip >= in_len || op + run > kPageSize) return false;
                uint8_t val = in[ip++];
                std::memset(out_page_4k + op, val, run);
                op += run;
            } else {
                size_t lit = static_cast<size_t>(hdr);
                if (lit == 0 || ip + lit > in_len || op + lit > kPageSize) return false;
                std::memcpy(out_page_4k + op, in + ip, lit);
                ip += lit;
                op += lit;
            }
        }
        return op == kPageSize && ip == in_len;
    }
    if (mode == kCodecLzFast) {
        size_t ip = 1;
        size_t op = 0;
        while (ip < in_len && op < kPageSize) {
            uint8_t hdr = in[ip++];
            if (hdr & 0x80U) {
                size_t mlen = static_cast<size_t>(hdr & 0x7FU) + 4;
                if (ip + 2 > in_len || op + mlen > kPageSize) return false;
                uint16_t dist = static_cast<uint16_t>(in[ip]) | (static_cast<uint16_t>(in[ip + 1]) << 8);
                ip += 2;
                if (dist == 0 || dist > op) return false;
                for (size_t k = 0; k < mlen; ++k) {
                    out_page_4k[op + k] = out_page_4k[op - dist + k];
                }
                op += mlen;
            } else {
                size_t lit = static_cast<size_t>(hdr);
                if (lit == 0 || ip + lit > in_len || op + lit > kPageSize) return false;
                std::memcpy(out_page_4k + op, in + ip, lit);
                ip += lit;
                op += lit;
            }
        }
        return op == kPageSize && ip == in_len;
    }
    return false;
}

uint64_t StridePrefetcher::observe_and_predict(uint32_t vm_id, uint64_t vaddr) {
    auto& s = state_[vm_id];
    uint64_t predicted = 0;
    if (s.has_prev) {
        int64_t delta = static_cast<int64_t>(vaddr) - static_cast<int64_t>(s.last_vaddr);
        if (delta != 0 && delta == s.last_stride) {
            int64_t next = static_cast<int64_t>(vaddr) + delta;
            if (next >= 0) {
                predicted = static_cast<uint64_t>(next);
            }
        }
        s.last_stride = delta;
    }
    s.last_vaddr = vaddr;
    s.has_prev = true;
    return predicted;
}

} // namespace faultplane
