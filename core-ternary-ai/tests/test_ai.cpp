#include "tactical_ai.h"

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#define CHECK(cond)                                                               \
    do {                                                                          \
        if (!(cond)) {                                                            \
            std::fprintf(stderr, "CHECK FAILED at %s:%d: %s\n", __FILE__, __LINE__, #cond); \
            std::exit(1);                                                         \
        }                                                                         \
    } while (0)

int main() {
    tactical_ai_ctx_t* ctx = tactical_ai_create();
    CHECK(ctx != nullptr);

    /* 1. Verify signed 3-layer QAT weight manifest integrity */
    char hash_hex[65];
    int rc = tactical_ai_verify_model_integrity(ctx, hash_hex);
    CHECK(rc == 0);
    CHECK(std::strlen(hash_hex) == 64);

    /* 2. Verify bit-exact parity against reference unpacked ternary matmul across all 3 layers */
    double max_err = 1.0;
    rc = tactical_ai_verify_bit_exact(ctx, &max_err);
    CHECK(rc == 0);
    CHECK(max_err < 1e-6);

    /* 3. Verify raw 64-byte tactical telemetry frame parsing + invalid magic rejection */
    tactical_raw_frame_t bad_frame{};
    tactical_ai_result_t res{};
    CHECK(tactical_ai_classify_raw_frame(ctx, &bad_frame, &res) == -2);

    tactical_raw_frame_t ew_frame{};
    ew_frame.magic = TACTICAL_RAW_FRAME_MAGIC;
    ew_frame.sensor_type = 2;
    ew_frame.ew_jamming_score = 0.96f;
    ew_frame.rf_burst_score = 0.25f;
    CHECK(tactical_ai_classify_raw_frame(ctx, &ew_frame, &res) == 0);
    CHECK(res.class_id == TACTICAL_CLASS_JAMMING_EW);
    CHECK(res.confidence > 0.90f);
    CHECK(res.zero_mul_ops == 12608u);

    /* 4. 500-sample noisy field telemetry confusion matrix evaluation */
    tactical_ai_eval_t ev{};
    CHECK(tactical_ai_eval_confusion_matrix(ctx, &ev) == 0);
    CHECK(ev.total_samples == 500);
    CHECK(ev.accuracy_pct >= 98.0f);
    CHECK(ev.false_positive_rate_pct <= 1.0f);

    /* 5. Throughput benchmark: 50,000 inferences on 3-layer 12,608-param BitNet b1.58 */
    float probe[TACTICAL_AI_IN_DIM];
    std::memset(probe, 0, sizeof(probe));
    for (int j = 6; j < 12; ++j) probe[j] = 0.92f;
    probe[31] = 0.25f;

    constexpr int kIters = 50000;
    auto t0 = std::chrono::steady_clock::now();
    tactical_ai_result_t last{};
    for (int i = 0; i < kIters; ++i) {
        probe[6] = 0.88f + static_cast<float>(i & 7) * 0.01f;
        CHECK(tactical_ai_classify(ctx, probe, &last) == 0);
        CHECK(last.class_id == TACTICAL_CLASS_DRONE_SWARM_RF);
    }
    auto t1 = std::chrono::steady_clock::now();
    double elapsed_ms = std::chrono::duration<double, std::milli>(t1 - t0).count();
    double qps = (elapsed_ms > 0.0) ? (static_cast<double>(kIters) / (elapsed_ms / 1000.0)) : 0.0;

    tactical_ai_stats_t stats{};
    CHECK(tactical_ai_get_stats(ctx, &stats) == 0);
    CHECK(stats.packed_weight_bytes == 3152u);
    CHECK(stats.fp32_equiv_bytes == 50432u);
    CHECK(stats.compression_ratio >= 15.9f);

    std::printf(
        "[PASS] core-ternary-ai v1.3.0 (BitNet b1.58 QAT 32->128->64->5, 12,608 params): "
        "sha256=%.12s.. bit-exact err=%.2e, noisy-500 acc=%.1f%% fpr=%.1f%%, "
        "packed=%zuB (%.1fx), %.0f inf/s\n",
        hash_hex, max_err, ev.accuracy_pct, ev.false_positive_rate_pct,
        stats.packed_weight_bytes, stats.compression_ratio, qps);

    tactical_ai_destroy(ctx);
    return 0;
}
