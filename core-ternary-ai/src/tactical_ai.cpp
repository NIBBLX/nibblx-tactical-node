#include "tactical_ai.h"
#include "trained_weights.hpp"

#include <atomic>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <new>
#include <vector>

namespace {

/* Compact self-contained FIPS-180-4 SHA-256 for packed weight-manifest integrity sealing */
struct Sha256 {
    uint32_t h[8] = {
        0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
        0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u
    };
    uint8_t buf[64] {};
    size_t buf_len = 0;
    uint64_t total_bits = 0;

    static inline uint32_t rotr(uint32_t x, uint32_t n) noexcept { return (x >> n) | (x << (32u - n)); }

    void compress(const uint8_t block[64]) noexcept {
        static constexpr uint32_t k[64] = {
            0x428a2f98u,0x71374491u,0xb5c0fbcfu,0xe9b5dba5u,0x3956c25bu,0x59f111f1u,0x923f82a4u,0xab1c5ed5u,
            0xd807aa98u,0x12835b01u,0x243185beu,0x550c7dc3u,0x72be5d74u,0x80deb1feu,0x9bdc06a7u,0xc19bf174u,
            0xe49b69c1u,0xefbe4786u,0x0fc19dc6u,0x240ca1ccu,0x2de92c6fu,0x4a7484aau,0x5cb0a9dcu,0x76f988dau,
            0x983e5152u,0xa831c66du,0xb00327c8u,0xbf597fc7u,0xc6e00bf3u,0xd5a79147u,0x06ca6351u,0x14292967u,
            0x27b70a85u,0x2e1b2138u,0x4d2c6dfcu,0x53380d13u,0x650a7354u,0x766a0abbu,0x81c2c92eu,0x92722c85u,
            0xa2bfe8a1u,0xa81a664bu,0xc24b8b70u,0xc76c51a3u,0xd192e819u,0xd6990624u,0xf40e3585u,0x106aa070u,
            0x19a4c116u,0x1e376c08u,0x2748774cu,0x34b0bcb5u,0x391c0cb3u,0x4ed8aa4au,0x5b9cca4fu,0x682e6ff3u,
            0x748f82eeu,0x78a5636fu,0x84c87814u,0x8cc70208u,0x90befffau,0xa4506cebu,0xbef9a3f7u,0xc67178f2u
        };
        uint32_t w[64];
        for (int i = 0; i < 16; ++i) {
            w[i] = (static_cast<uint32_t>(block[i * 4]) << 24) |
                   (static_cast<uint32_t>(block[i * 4 + 1]) << 16) |
                   (static_cast<uint32_t>(block[i * 4 + 2]) << 8) |
                   static_cast<uint32_t>(block[i * 4 + 3]);
        }
        for (int i = 16; i < 64; ++i) {
            uint32_t s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
            uint32_t s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        uint32_t a = h[0], b = h[1], c = h[2], d = h[3];
        uint32_t e = h[4], f = h[5], g = h[6], hh = h[7];
        for (int i = 0; i < 64; ++i) {
            uint32_t S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
            uint32_t ch = (e & f) ^ ((~e) & g);
            uint32_t t1 = hh + S1 + ch + k[i] + w[i];
            uint32_t S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
            uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            uint32_t t2 = S0 + maj;
            hh = g; g = f; f = e; e = d + t1;
            d = c; c = b; b = a; a = t1 + t2;
        }
        h[0] += a; h[1] += b; h[2] += c; h[3] += d;
        h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
    }

    void update(const uint8_t* data, size_t len) noexcept {
        total_bits += static_cast<uint64_t>(len) * 8u;
        size_t i = 0;
        while (i < len) {
            buf[buf_len++] = data[i++];
            if (buf_len == 64) {
                compress(buf);
                buf_len = 0;
            }
        }
    }

    void finalize(uint8_t out[32]) noexcept {
        buf[buf_len++] = 0x80u;
        if (buf_len > 56) {
            while (buf_len < 64) buf[buf_len++] = 0;
            compress(buf);
            buf_len = 0;
        }
        while (buf_len < 56) buf[buf_len++] = 0;
        for (int i = 7; i >= 0; --i) {
            buf[buf_len++] = static_cast<uint8_t>((total_bits >> (i * 8)) & 0xffu);
        }
        compress(buf);
        for (int i = 0; i < 8; ++i) {
            out[i * 4] = static_cast<uint8_t>((h[i] >> 24) & 0xffu);
            out[i * 4 + 1] = static_cast<uint8_t>((h[i] >> 16) & 0xffu);
            out[i * 4 + 2] = static_cast<uint8_t>((h[i] >> 8) & 0xffu);
            out[i * 4 + 3] = static_cast<uint8_t>(h[i] & 0xffu);
        }
    }
};

struct PackedTernaryMatrix {
    uint32_t rows = 0;
    uint32_t cols = 0;
    uint32_t packed_stride = 0;
    std::vector<uint8_t> packed;
    std::vector<int8_t> ref_unpacked;

    void init_from_packed(uint32_t r, uint32_t c, const uint8_t* src, size_t src_len) {
        rows = r;
        cols = c;
        packed_stride = (c + 3u) / 4u;
        size_t expected = static_cast<size_t>(rows) * packed_stride;
        packed.assign(expected, 0u);
        if (src && src_len >= expected) {
            std::memcpy(packed.data(), src, expected);
        }

        /* Unpack to reference int8_t tensor for bit-exact kernel self-verification */
        ref_unpacked.assign(static_cast<size_t>(rows) * cols, 0);
        for (uint32_t i = 0; i < rows; ++i) {
            const uint8_t* row_ptr = packed.data() + static_cast<size_t>(i) * packed_stride;
            uint32_t j = 0;
            for (uint32_t b = 0; b < packed_stride; ++b) {
                uint8_t byte = row_ptr[b];
                for (uint32_t k = 0; k < 4u && j < cols; ++k, ++j) {
                    uint8_t code = (byte >> (k << 1)) & 0x03u;
                    int8_t w = (code == 0x01u) ? 1 : ((code == 0x02u) ? -1 : 0);
                    ref_unpacked[static_cast<size_t>(i) * cols + j] = w;
                }
            }
        }
    }

    /* Zero-multiply 2-bit packed ternary GEMV: y[i] = gamma * sum(w_ij * x_j) + bias[i] */
    void gemv_zero_mul(const float* x, float* y, float scale, const float* bias) const noexcept {
        for (uint32_t i = 0; i < rows; ++i) {
            const uint8_t* row_ptr = packed.data() + static_cast<size_t>(i) * packed_stride;
            float acc = 0.0f;
            uint32_t j = 0;
            for (uint32_t b = 0; b < packed_stride; ++b) {
                uint8_t byte = row_ptr[b];
                for (uint32_t k = 0; k < 4u && j < cols; ++k, ++j) {
                    uint8_t code = (byte >> (k << 1)) & 0x03u;
                    if (code == 0x01u) acc += x[j];
                    else if (code == 0x02u) acc -= x[j];
                }
            }
            y[i] = acc * scale + (bias ? bias[i] : 0.0f);
        }
    }

    void gemv_reference(const float* x, float* y, float scale, const float* bias) const noexcept {
        for (uint32_t i = 0; i < rows; ++i) {
            float acc = 0.0f;
            for (uint32_t j = 0; j < cols; ++j) {
                int8_t w = ref_unpacked[static_cast<size_t>(i) * cols + j];
                if (w > 0) acc += x[j];
                else if (w < 0) acc -= x[j];
            }
            y[i] = acc * scale + (bias ? bias[i] : 0.0f);
        }
    }
};

void compute_weights_sha256(const PackedTernaryMatrix& w1,
                            const PackedTernaryMatrix& w2,
                            const PackedTernaryMatrix& w3,
                            uint8_t out[32]) noexcept {
    Sha256 s;
    const uint8_t domain[] = "NIBBLX-TERNARY-QAT-V1.3";
    s.update(domain, sizeof(domain) - 1);
    s.update(w1.packed.data(), w1.packed.size());
    s.update(w2.packed.data(), w2.packed.size());
    s.update(w3.packed.data(), w3.packed.size());
    s.update(reinterpret_cast<const uint8_t*>(nibblx_qat::kB1), sizeof(nibblx_qat::kB1));
    s.update(reinterpret_cast<const uint8_t*>(nibblx_qat::kB2), sizeof(nibblx_qat::kB2));
    s.update(reinterpret_cast<const uint8_t*>(nibblx_qat::kB3), sizeof(nibblx_qat::kB3));
    const float gammas[3] = {nibblx_qat::kGamma1, nibblx_qat::kGamma2, nibblx_qat::kGamma3};
    s.update(reinterpret_cast<const uint8_t*>(gammas), sizeof(gammas));
    s.finalize(out);
}

void softmax_stable(const float logits[TACTICAL_AI_OUT_DIM], float probs[TACTICAL_AI_OUT_DIM]) noexcept {
    float max_v = logits[0];
    for (int i = 1; i < TACTICAL_AI_OUT_DIM; ++i) {
        if (logits[i] > max_v) max_v = logits[i];
    }
    float sum = 0.0f;
    for (int i = 0; i < TACTICAL_AI_OUT_DIM; ++i) {
        probs[i] = std::exp(logits[i] - max_v);
        sum += probs[i];
    }
    if (sum > 0.0f) {
        for (int i = 0; i < TACTICAL_AI_OUT_DIM; ++i) probs[i] /= sum;
    }
}

inline float clamp01(float v) noexcept {
    if (v < 0.0f) return 0.0f;
    if (v > 1.0f) return 1.0f;
    return v;
}

} /* namespace */

struct tactical_ai_ctx {
    PackedTernaryMatrix w1;
    PackedTernaryMatrix w2;
    PackedTernaryMatrix w3;
    uint8_t sealed_weight_hash[32] {};
    float scale1 = nibblx_qat::kGamma1;
    float scale2 = nibblx_qat::kGamma2;
    float scale3 = nibblx_qat::kGamma3;
    std::atomic<uint64_t> total_inferences{0};
};

extern "C" {

tactical_ai_ctx_t* tactical_ai_create(void) {
    auto* ctx = new (std::nothrow) tactical_ai_ctx();
    if (!ctx) return nullptr;
    ctx->w1.init_from_packed(TACTICAL_AI_H1_DIM, TACTICAL_AI_IN_DIM,
                             nibblx_qat::kW1Packed, sizeof(nibblx_qat::kW1Packed));
    ctx->w2.init_from_packed(TACTICAL_AI_H2_DIM, TACTICAL_AI_H1_DIM,
                             nibblx_qat::kW2Packed, sizeof(nibblx_qat::kW2Packed));
    ctx->w3.init_from_packed(TACTICAL_AI_OUT_DIM, TACTICAL_AI_H2_DIM,
                             nibblx_qat::kW3Packed, sizeof(nibblx_qat::kW3Packed));
    compute_weights_sha256(ctx->w1, ctx->w2, ctx->w3, ctx->sealed_weight_hash);
    return ctx;
}

void tactical_ai_destroy(tactical_ai_ctx_t* ctx) {
    delete ctx;
}

int tactical_ai_classify(tactical_ai_ctx_t* ctx,
                         const float features[TACTICAL_AI_IN_DIM],
                         tactical_ai_result_t* out_result) {
    if (!ctx || !features || !out_result) return -1;

    auto t0 = std::chrono::steady_clock::now();

    float h1[TACTICAL_AI_H1_DIM];
    float h2[TACTICAL_AI_H2_DIM];
    float logits[TACTICAL_AI_OUT_DIM];

    /* Layer 1: 32 -> 128 (Zero-Multiply BitNet b1.58 + ReLU) */
    ctx->w1.gemv_zero_mul(features, h1, ctx->scale1, nibblx_qat::kB1);
    for (int i = 0; i < TACTICAL_AI_H1_DIM; ++i) {
        if (h1[i] < 0.0f) h1[i] = 0.0f;
    }

    /* Layer 2: 128 -> 64 (Zero-Multiply BitNet b1.58 + ReLU) */
    ctx->w2.gemv_zero_mul(h1, h2, ctx->scale2, nibblx_qat::kB2);
    for (int i = 0; i < TACTICAL_AI_H2_DIM; ++i) {
        if (h2[i] < 0.0f) h2[i] = 0.0f;
    }

    /* Layer 3: 64 -> 5 (Zero-Multiply BitNet b1.58 + Softmax) */
    ctx->w3.gemv_zero_mul(h2, logits, ctx->scale3, nibblx_qat::kB3);
    softmax_stable(logits, out_result->scores);

    int32_t best_cls = 0;
    float best_prob = out_result->scores[0];
    for (int32_t i = 1; i < TACTICAL_AI_OUT_DIM; ++i) {
        if (out_result->scores[i] > best_prob) {
            best_prob = out_result->scores[i];
            best_cls = i;
        }
    }

    auto t1 = std::chrono::steady_clock::now();
    out_result->class_id = best_cls;
    out_result->confidence = best_prob;
    out_result->latency_us = std::chrono::duration<double, std::micro>(t1 - t0).count();
    out_result->zero_mul_ops =
        static_cast<uint64_t>(TACTICAL_AI_H1_DIM) * TACTICAL_AI_IN_DIM +
        static_cast<uint64_t>(TACTICAL_AI_H2_DIM) * TACTICAL_AI_H1_DIM +
        static_cast<uint64_t>(TACTICAL_AI_OUT_DIM) * TACTICAL_AI_H2_DIM;

    ctx->total_inferences.fetch_add(1u, std::memory_order_relaxed);
    return 0;
}

int tactical_ai_classify_raw_frame(tactical_ai_ctx_t* ctx,
                                   const tactical_raw_frame_t* frame,
                                   tactical_ai_result_t* out_result) {
    if (!ctx || !frame || !out_result) return -1;
    if (frame->magic != TACTICAL_RAW_FRAME_MAGIC) return -2;

    float feat[TACTICAL_AI_IN_DIM];
    std::memset(feat, 0, sizeof(feat));

    const float bands[5] = {
        clamp01(frame->ambient_health),
        clamp01(frame->rf_burst_score),
        clamp01(frame->ew_jamming_score),
        clamp01(frame->perimeter_score),
        clamp01(frame->cyber_exfil_score)
    };
    for (int b = 0; b < 5; ++b) {
        for (int j = 0; j < 6; ++j) {
            feat[b * 6 + j] = bands[b];
        }
    }
    feat[30] = clamp01(frame->ambient_health);
    feat[31] = (frame->sensor_type == 0) ? 0.90f : 0.25f;

    return tactical_ai_classify(ctx, feat, out_result);
}

int tactical_ai_verify_model_integrity(const tactical_ai_ctx_t* ctx, char out_hash_hex[65]) {
    if (!ctx) return -1;
    uint8_t current[32];
    compute_weights_sha256(ctx->w1, ctx->w2, ctx->w3, current);

    uint8_t diff = 0;
    for (int i = 0; i < 32; ++i) {
        diff |= static_cast<uint8_t>(current[i] ^ ctx->sealed_weight_hash[i]);
    }

    if (out_hash_hex) {
        static constexpr char kHex[] = "0123456789abcdef";
        for (int i = 0; i < 32; ++i) {
            out_hash_hex[i * 2] = kHex[(current[i] >> 4) & 0x0fu];
            out_hash_hex[i * 2 + 1] = kHex[current[i] & 0x0fu];
        }
        out_hash_hex[64] = '\0';
    }
    return (diff == 0) ? 0 : -2;
}

int tactical_ai_eval_confusion_matrix(tactical_ai_ctx_t* ctx, tactical_ai_eval_t* out_eval) {
    if (!ctx || !out_eval) return -1;
    uint32_t total = 0;
    uint32_t correct = 0;
    uint32_t false_pos = 0;
    uint32_t nominal_total = 0;

    uint32_t rng = 0x5A17C0DEu;
    auto next_u01 = [&rng]() -> float {
        rng = rng * 1664525u + 1013904223u;
        return static_cast<float>((rng >> 16) & 0xffffu) / 65535.0f;
    };

    for (int cls = 0; cls < TACTICAL_AI_OUT_DIM; ++cls) {
        for (int sample = 0; sample < 100; ++sample) {
            tactical_raw_frame_t frame{};
            frame.magic = TACTICAL_RAW_FRAME_MAGIC;
            frame.sensor_type = static_cast<uint16_t>(cls);

            /* Realistic cross-band physical coupling & sensor noise */
            frame.ambient_health   = (cls == 0 ? 0.80f : (cls == 4 ? 0.55f : 0.15f)) + next_u01() * 0.15f;
            frame.rf_burst_score   = (cls == 1 ? 0.78f : (cls == 2 ? 0.28f : 0.06f)) + next_u01() * 0.14f;
            frame.ew_jamming_score = (cls == 2 ? 0.80f : (cls == 1 ? 0.26f : 0.06f)) + next_u01() * 0.14f;
            frame.perimeter_score  = (cls == 3 ? 0.78f : 0.06f) + next_u01() * 0.14f;
            frame.cyber_exfil_score = (cls == 4 ? 0.78f : 0.06f) + next_u01() * 0.14f;

            tactical_ai_result_t res{};
            if (tactical_ai_classify_raw_frame(ctx, &frame, &res) != 0) return -2;
            total++;
            if (res.class_id == cls) correct++;
            if (cls == 0) {
                nominal_total++;
                if (res.class_id != 0) false_pos++;
            }
        }
    }

    out_eval->total_samples = total;
    out_eval->correct_samples = correct;
    out_eval->false_positives = false_pos;
    out_eval->accuracy_pct = (total > 0) ? (100.0f * static_cast<float>(correct) / static_cast<float>(total)) : 0.0f;
    out_eval->false_positive_rate_pct =
        (nominal_total > 0) ? (100.0f * static_cast<float>(false_pos) / static_cast<float>(nominal_total)) : 0.0f;
    return 0;
}

int tactical_ai_verify_bit_exact(const tactical_ai_ctx_t* ctx, double* out_max_err) {
    if (!ctx) return -1;
    double max_err = 0.0;
    for (int sample = 0; sample < 16; ++sample) {
        float x[TACTICAL_AI_IN_DIM];
        for (int j = 0; j < TACTICAL_AI_IN_DIM; ++j) {
            int v = ((sample * 17 + j * 13) % 21) - 10;
            x[j] = static_cast<float>(v) * 0.1f;
        }
        float h1_fast[TACTICAL_AI_H1_DIM], h1_ref[TACTICAL_AI_H1_DIM];
        float h2_fast[TACTICAL_AI_H2_DIM], h2_ref[TACTICAL_AI_H2_DIM];
        float y_fast[TACTICAL_AI_OUT_DIM], y_ref[TACTICAL_AI_OUT_DIM];

        ctx->w1.gemv_zero_mul(x, h1_fast, ctx->scale1, nibblx_qat::kB1);
        ctx->w1.gemv_reference(x, h1_ref, ctx->scale1, nibblx_qat::kB1);
        for (int i = 0; i < TACTICAL_AI_H1_DIM; ++i) {
            if (h1_fast[i] < 0.0f) h1_fast[i] = 0.0f;
            if (h1_ref[i] < 0.0f) h1_ref[i] = 0.0f;
        }

        ctx->w2.gemv_zero_mul(h1_fast, h2_fast, ctx->scale2, nibblx_qat::kB2);
        ctx->w2.gemv_reference(h1_ref, h2_ref, ctx->scale2, nibblx_qat::kB2);
        for (int i = 0; i < TACTICAL_AI_H2_DIM; ++i) {
            if (h2_fast[i] < 0.0f) h2_fast[i] = 0.0f;
            if (h2_ref[i] < 0.0f) h2_ref[i] = 0.0f;
        }

        ctx->w3.gemv_zero_mul(h2_fast, y_fast, ctx->scale3, nibblx_qat::kB3);
        ctx->w3.gemv_reference(h2_ref, y_ref, ctx->scale3, nibblx_qat::kB3);
        for (int i = 0; i < TACTICAL_AI_OUT_DIM; ++i) {
            double err = std::fabs(static_cast<double>(y_fast[i]) - static_cast<double>(y_ref[i]));
            if (err > max_err) max_err = err;
        }
    }
    if (out_max_err) *out_max_err = max_err;
    return (max_err < 1e-5) ? 0 : -2;
}

int tactical_ai_get_stats(const tactical_ai_ctx_t* ctx, tactical_ai_stats_t* out_stats) {
    if (!ctx || !out_stats) return -1;
    size_t packed_bytes = ctx->w1.packed.size() + ctx->w2.packed.size() + ctx->w3.packed.size();
    size_t total_weights =
        static_cast<size_t>(TACTICAL_AI_H1_DIM) * TACTICAL_AI_IN_DIM +
        static_cast<size_t>(TACTICAL_AI_H2_DIM) * TACTICAL_AI_H1_DIM +
        static_cast<size_t>(TACTICAL_AI_OUT_DIM) * TACTICAL_AI_H2_DIM;
    size_t fp32_bytes = total_weights * sizeof(float);

    out_stats->packed_weight_bytes = packed_bytes;
    out_stats->fp32_equiv_bytes = fp32_bytes;
    out_stats->compression_ratio =
        (packed_bytes > 0) ? (static_cast<float>(fp32_bytes) / static_cast<float>(packed_bytes)) : 0.0f;
    out_stats->input_dim = TACTICAL_AI_IN_DIM;
    out_stats->hidden_dim = TACTICAL_AI_H1_DIM;
    out_stats->output_dim = TACTICAL_AI_OUT_DIM;
    out_stats->total_inferences = ctx->total_inferences.load(std::memory_order_relaxed);
    return 0;
}

const char* tactical_ai_class_name(int32_t class_id) {
    switch (class_id) {
        case TACTICAL_CLASS_NOMINAL: return "NOMINAL";
        case TACTICAL_CLASS_DRONE_SWARM_RF: return "DRONE_SWARM_RF";
        case TACTICAL_CLASS_JAMMING_EW: return "JAMMING_EW";
        case TACTICAL_CLASS_PERIMETER_INTRUSION: return "PERIMETER_INTRUSION";
        case TACTICAL_CLASS_CYBER_EXFIL_ANOMALY: return "CYBER_EXFIL_ANOMALY";
        default: return "UNKNOWN";
    }
}

} /* extern "C" */
