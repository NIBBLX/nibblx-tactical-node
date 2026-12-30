#ifndef NIBBLX_TACTICAL_AI_H
#define NIBBLX_TACTICAL_AI_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define TACTICAL_AI_IN_DIM  32
#define TACTICAL_AI_H1_DIM  128
#define TACTICAL_AI_H2_DIM  64
#define TACTICAL_AI_HID_DIM TACTICAL_AI_H1_DIM
#define TACTICAL_AI_OUT_DIM 5
#define TACTICAL_RAW_FRAME_MAGIC 0x4E425446U /* "NBTF" */

typedef enum {
    TACTICAL_CLASS_NOMINAL = 0,
    TACTICAL_CLASS_DRONE_SWARM_RF = 1,
    TACTICAL_CLASS_JAMMING_EW = 2,
    TACTICAL_CLASS_PERIMETER_INTRUSION = 3,
    TACTICAL_CLASS_CYBER_EXFIL_ANOMALY = 4
} tactical_threat_class_t;

typedef struct {
    uint32_t magic;            /* Must equal TACTICAL_RAW_FRAME_MAGIC */
    uint16_t sensor_type;      /* 0=ambient, 1=RF, 2=EW, 3=perimeter, 4=network */
    uint16_t flags;
    float ambient_health;      /* [0..1] nominal baseline */
    float rf_burst_score;      /* [0..1] 2.4/5.8 GHz micro-Doppler / hopping */
    float ew_jamming_score;    /* [0..1] wideband noise floor / SNR collapse */
    float perimeter_score;     /* [0..1] seismic + IR thermal plume */
    float cyber_exfil_score;   /* [0..1] bus/packet entropy & exfil burst */
} tactical_raw_frame_t;

typedef struct {
    int32_t class_id;
    float confidence;
    float scores[TACTICAL_AI_OUT_DIM];
    double latency_us;
    uint64_t zero_mul_ops;
} tactical_ai_result_t;

typedef struct {
    size_t packed_weight_bytes;
    size_t fp32_equiv_bytes;
    float compression_ratio;
    uint32_t input_dim;
    uint32_t hidden_dim;
    uint32_t output_dim;
    uint64_t total_inferences;
} tactical_ai_stats_t;

typedef struct {
    uint32_t total_samples;
    uint32_t correct_samples;
    uint32_t false_positives;
    float accuracy_pct;
    float false_positive_rate_pct;
} tactical_ai_eval_t;

typedef struct tactical_ai_ctx tactical_ai_ctx_t;

tactical_ai_ctx_t* tactical_ai_create(void);
void tactical_ai_destroy(tactical_ai_ctx_t* ctx);

/* Runs 3-layer BitNet b1.58 QAT bit-packed ternary inference (zero float multiplications in GEMV). */
int tactical_ai_classify(tactical_ai_ctx_t* ctx,
                         const float features[TACTICAL_AI_IN_DIM],
                         tactical_ai_result_t* out_result);

/* Extracts normalized 32-dim features from a structured raw sensor/network frame and classifies it. */
int tactical_ai_classify_raw_frame(tactical_ai_ctx_t* ctx,
                                   const tactical_raw_frame_t* frame,
                                   tactical_ai_result_t* out_result);

/* Verifies packed weight buffer cryptographic integrity against sealed manifest hash (64-char hex). */
int tactical_ai_verify_model_integrity(const tactical_ai_ctx_t* ctx, char out_hash_hex[65]);

/* Runs 500-sample noisy field evaluation (100/class) and computes Accuracy & False-Positive Rate. */
int tactical_ai_eval_confusion_matrix(tactical_ai_ctx_t* ctx, tactical_ai_eval_t* out_eval);

/* Verifies bit-packed ternary kernel matches unpacked reference within 1e-5. Returns 0 on PASS. */
int tactical_ai_verify_bit_exact(const tactical_ai_ctx_t* ctx, double* out_max_err);

/* Returns model memory footprint and inference statistics. */
int tactical_ai_get_stats(const tactical_ai_ctx_t* ctx, tactical_ai_stats_t* out_stats);

/* Returns static human-readable class label. */
const char* tactical_ai_class_name(int32_t class_id);

#ifdef __cplusplus
}
#endif

#endif /* NIBBLX_TACTICAL_AI_H */
