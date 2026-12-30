/*
 * nibblx-tactical-node v1.3.1 — 2-Shard XOR-PIR + SQ8 Vector Search C ABI
 * Zero-Dependency Pure C++20:
 *   - 2-Shard Information-Theoretic XOR PIR (0 bits of query leakage to either shard)
 *   - Constant-Time Oblivious Single-Server Cluster Retrieval (no secret-dependent branches)
 *   - SQ8 Quantized Dot-Product Reranking for Classified Dossiers
 */
#ifndef TACTICAL_PIR_H
#define TACTICAL_PIR_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define TPIR_DIM           64U
#define TPIR_MAX_PAYLOAD   128U

typedef struct tpir_index tpir_index_t;

typedef struct tpir_result {
    uint32_t doc_id;
    uint32_t clearance_level;
    int32_t  score;
    char     title[TPIR_MAX_PAYLOAD];
} tpir_result_t;

typedef struct tpir_stats {
    uint64_t total_docs;
    uint64_t total_clusters;
    uint64_t pir_queries_served;
    uint64_t bytes_transferred_total;
    uint64_t last_query_us;
} tpir_stats_t;

tpir_index_t *tpir_create(uint32_t num_clusters);
void          tpir_destroy(tpir_index_t *idx);

int tpir_insert_doc(tpir_index_t *idx,
                    uint32_t doc_id,
                    uint32_t cluster_id,
                    uint32_t clearance_level,
                    const int8_t vec[TPIR_DIM],
                    const char *title);

/* Oblivious PIR Search: retrieves target cluster via 2-shard XOR PIR + constant-time scan,
   then scores locally without revealing the queried cluster or vector to the server. */
int tpir_oblivious_search(tpir_index_t *idx,
                          uint32_t target_cluster,
                          const int8_t query_vec[TPIR_DIM],
                          uint32_t caller_clearance,
                          tpir_result_t *out_best);

void tpir_get_stats(const tpir_index_t *idx, tpir_stats_t *out_stats);
int  tpir_self_test(void);

#ifdef __cplusplus
}
#endif

#endif /* TACTICAL_PIR_H */
