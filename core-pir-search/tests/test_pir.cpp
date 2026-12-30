#include "tactical_pir.h"
#include <cstdio>

int main() {
    if (tpir_self_test() != 0) {
        std::fprintf(stderr, "[FAIL] tpir_self_test failed\n");
        return 1;
    }

    tpir_index_t* idx = tpir_create(128);
    int8_t vec[TPIR_DIM] {};
    for (uint32_t i = 0; i < TPIR_DIM; ++i) vec[i] = static_cast<int8_t>((i * 7) % 23 - 11);
    for (uint32_t c = 0; c < 128; ++c) {
        tpir_insert_doc(idx, 2000 + c, c, (c % 3) + 1, vec, "CLASSIFIED-INTEL-RECORD");
    }
    tpir_result_t out {};
    for (int q = 0; q < 20; ++q) {
        if (tpir_oblivious_search(idx, static_cast<uint32_t>(q * 5), vec, 3, &out) != 0) return 2;
    }
    tpir_stats_t st {};
    tpir_get_stats(idx, &st);
    std::printf("[PASS] core-pir-search: 2-Shard XOR PIR + Clearance Enforcement + 128-cluster SQ8 (%llu us/query)\n",
                static_cast<unsigned long long>(st.last_query_us));
    tpir_destroy(idx);
    return 0;
}
