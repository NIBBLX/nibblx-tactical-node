#include "tactical_pir.h"

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <new>
#include <sys/random.h>
#include <vector>

namespace {

struct DossierRecord {
    uint32_t doc_id = 0;
    uint32_t clearance_level = 1;
    int8_t   vec[TPIR_DIM] {};
    char     title[TPIR_MAX_PAYLOAD] {};
};

constexpr size_t kSlotsPerCluster = 8;
constexpr size_t kClusterBytes = kSlotsPerCluster * sizeof(DossierRecord);

struct ClusterBucket {
    uint32_t count = 0;
    DossierRecord slots[kSlotsPerCluster] {};
};

inline void secure_zero(void* ptr, size_t len) noexcept {
    if (!ptr || len == 0) return;
    volatile uint8_t* p = static_cast<volatile uint8_t*>(ptr);
    for (size_t i = 0; i < len; ++i) p[i] = 0;
}

inline int32_t sq8_dot(const int8_t a[TPIR_DIM], const int8_t b[TPIR_DIM]) noexcept {
    int32_t acc = 0;
    for (uint32_t i = 0; i < TPIR_DIM; ++i) {
        acc += static_cast<int32_t>(a[i]) * static_cast<int32_t>(b[i]);
    }
    return acc;
}

/* Fail-closed OS CSPRNG mask generator with EINTR retry */
bool random_mask(std::vector<uint8_t>& mask) noexcept {
    size_t done = 0;
    while (done < mask.size()) {
        ssize_t n = ::getrandom(mask.data() + done, mask.size() - done, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (n == 0) return false;
        done += static_cast<size_t>(n);
    }
    return true;
}

/* Constant-time shard XOR evaluation: processes EVERY cluster regardless of bit value */
void eval_pir_shard(const std::vector<ClusterBucket>& clusters,
                    const std::vector<uint8_t>& bitmask,
                    uint8_t out_buf[kClusterBytes]) noexcept {
    std::memset(out_buf, 0, kClusterBytes);
    for (size_t c = 0; c < clusters.size(); ++c) {
        uint8_t bit = (bitmask[c >> 3] >> (c & 7U)) & 1U;
        uint8_t mask = static_cast<uint8_t>(-static_cast<int8_t>(bit));
        const uint8_t* src = reinterpret_cast<const uint8_t*>(clusters[c].slots);
        for (size_t b = 0; b < kClusterBytes; ++b) {
            out_buf[b] ^= static_cast<uint8_t>(src[b] & mask);
        }
    }
}

}  // namespace

struct tpir_index {
    std::vector<ClusterBucket> clusters;
    uint64_t total_docs = 0;
    uint64_t pir_queries_served = 0;
    uint64_t bytes_transferred_total = 0;
    uint64_t last_query_us = 0;
};

extern "C" {

tpir_index_t* tpir_create(uint32_t num_clusters) {
    if (num_clusters == 0 || num_clusters > 4096) return nullptr;
    auto* idx = new (std::nothrow) tpir_index();
    if (!idx) return nullptr;
    idx->clusters.resize(num_clusters);
    return idx;
}

void tpir_destroy(tpir_index_t* idx) {
    if (!idx) return;
    if (!idx->clusters.empty()) {
        secure_zero(idx->clusters.data(), idx->clusters.size() * sizeof(ClusterBucket));
    }
    delete idx;
}

int tpir_insert_doc(tpir_index_t* idx,
                    uint32_t doc_id,
                    uint32_t cluster_id,
                    uint32_t clearance_level,
                    const int8_t vec[TPIR_DIM],
                    const char* title) {
    /* doc_id == 0 is reserved as empty-slot sentinel */
    if (!idx || !vec || !title || doc_id == 0 || cluster_id >= idx->clusters.size()) return -1;
    ClusterBucket& bucket = idx->clusters[cluster_id];
    if (bucket.count >= kSlotsPerCluster) return -2;

    DossierRecord& rec = bucket.slots[bucket.count++];
    rec.doc_id = doc_id;
    rec.clearance_level = clearance_level;
    std::memcpy(rec.vec, vec, TPIR_DIM);
    std::strncpy(rec.title, title, TPIR_MAX_PAYLOAD - 1);
    rec.title[TPIR_MAX_PAYLOAD - 1] = '\0';
    ++idx->total_docs;
    return 0;
}

int tpir_oblivious_search(tpir_index_t* idx,
                          uint32_t target_cluster,
                          const int8_t query_vec[TPIR_DIM],
                          uint32_t caller_clearance,
                          tpir_result_t* out_best) {
    if (!idx || !query_vec || !out_best || target_cluster >= idx->clusters.size()) return -1;

    auto t0 = std::chrono::steady_clock::now();
    const size_t num_c = idx->clusters.size();
    const size_t mask_bytes = (num_c + 7U) / 8U;

    // 2-Shard Information-Theoretic XOR PIR:
    // Share 0 is uniformly random; Share 1 = Share 0 XOR e_{target_cluster}.
    // Neither shard alone learns ANY bit of information about target_cluster.
    std::vector<uint8_t> share0(mask_bytes, 0);
    if (!random_mask(share0)) {
        return -3; /* Fail closed on CSPRNG error */
    }
    std::vector<uint8_t> share1 = share0;
    share1[target_cluster >> 3] ^= static_cast<uint8_t>(1U << (target_cluster & 7U));

    uint8_t resp0[kClusterBytes];
    uint8_t resp1[kClusterBytes];
    eval_pir_shard(idx->clusters, share0, resp0);
    eval_pir_shard(idx->clusters, share1, resp1);

    // Client-side XOR reconstruction of the target cluster
    DossierRecord recovered[kSlotsPerCluster];
    uint8_t* dst = reinterpret_cast<uint8_t*>(recovered);
    for (size_t b = 0; b < kClusterBytes; ++b) {
        dst[b] = static_cast<uint8_t>(resp0[b] ^ resp1[b]);
    }

    // Client-side SQ8 dot-product scoring with clearance enforcement
    bool found = false;
    tpir_result_t best {};
    best.score = INT32_MIN;
    for (size_t s = 0; s < kSlotsPerCluster; ++s) {
        if (recovered[s].doc_id == 0) continue;
        if (recovered[s].clearance_level > caller_clearance) continue;
        int32_t sc = sq8_dot(query_vec, recovered[s].vec);
        if (!found || sc > best.score) {
            found = true;
            best.doc_id = recovered[s].doc_id;
            best.clearance_level = recovered[s].clearance_level;
            best.score = sc;
            std::memcpy(best.title, recovered[s].title, TPIR_MAX_PAYLOAD);
        }
    }

    /* Explicitly scrub all reconstructed classified cluster bytes & PIR shares from stack/heap */
    secure_zero(recovered, sizeof(recovered));
    secure_zero(resp0, sizeof(resp0));
    secure_zero(resp1, sizeof(resp1));
    secure_zero(share0.data(), share0.size());
    secure_zero(share1.data(), share1.size());

    auto t1 = std::chrono::steady_clock::now();
    idx->last_query_us = static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::microseconds>(t1 - t0).count());
    ++idx->pir_queries_served;
    idx->bytes_transferred_total += 2 * mask_bytes + 2 * kClusterBytes;

    if (!found) return -2;
    *out_best = best;
    return 0;
}

void tpir_get_stats(const tpir_index_t* idx, tpir_stats_t* out_stats) {
    if (!idx || !out_stats) return;
    out_stats->total_docs = idx->total_docs;
    out_stats->total_clusters = idx->clusters.size();
    out_stats->pir_queries_served = idx->pir_queries_served;
    out_stats->bytes_transferred_total = idx->bytes_transferred_total;
    out_stats->last_query_us = idx->last_query_us;
}

int tpir_self_test(void) {
    tpir_index_t* idx = tpir_create(64);
    if (!idx) return -1;

    int8_t v_target[TPIR_DIM] {};
    int8_t v_other[TPIR_DIM] {};
    for (uint32_t i = 0; i < TPIR_DIM; ++i) {
        v_target[i] = static_cast<int8_t>((i % 2 == 0) ? 10 : -5);
        v_other[i] = static_cast<int8_t>((i % 2 == 0) ? -10 : 5);
    }

    /* Forensic check: doc_id == 0 (empty-slot sentinel) must be rejected */
    if (tpir_insert_doc(idx, 0, 0, 1, v_other, "INVALID-ZERO-ID") == 0) {
        tpir_destroy(idx);
        return -6;
    }

    for (uint32_t c = 0; c < 64; ++c) {
        if (tpir_insert_doc(idx, 1000 + c, c, 1, v_other, "ROUTINE-SECTOR-LOG") != 0) {
            tpir_destroy(idx);
            return -2;
        }
    }
    if (tpir_insert_doc(idx, 9001, 37, 3, v_target, "SAT-INTEL-GRID-ALPHA-TOP-SECRET") != 0) {
        tpir_destroy(idx);
        return -3;
    }

    // Top-Secret caller (level 3) must recover exact doc 9001 obliviously
    tpir_result_t res {};
    if (tpir_oblivious_search(idx, 37, v_target, 3, &res) != 0 || res.doc_id != 9001) {
        tpir_destroy(idx);
        return -4;
    }

    // Field-Ops caller (level 1) must NOT see level-3 doc 9001
    tpir_result_t low {};
    if (tpir_oblivious_search(idx, 37, v_target, 1, &low) != 0 || low.doc_id == 9001) {
        tpir_destroy(idx);
        return -5;
    }

    tpir_destroy(idx);
    return 0;
}

}  // extern "C"
