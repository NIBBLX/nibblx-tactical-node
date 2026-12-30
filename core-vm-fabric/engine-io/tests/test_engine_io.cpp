#include "engine_internal.hpp"
#include "faultplane_engine.h"

#include <atomic>
#include <cassert>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <random>
#include <sys/stat.h>
#include <thread>
#include <unistd.h>
#include <vector>

using namespace faultplane;

static void test_hybrid_codec_zero_rle_lz_raw() {
    uint8_t zero[kPageSize]{};
    std::vector<uint8_t> cz;
    assert(compress_page_hybrid(zero, cz) == 1 && cz[0] == kCodecZero);
    uint8_t out[kPageSize];
    std::memset(out, 0xAA, kPageSize);
    assert(decompress_page_hybrid(cz.data(), cz.size(), out) && std::memcmp(zero, out, kPageSize) == 0);

    uint8_t sparse[kPageSize]{};
    for (size_t i = 0; i < 256; ++i) sparse[i] = static_cast<uint8_t>(i & 0xFFU);
    for (size_t i = 1024; i < 1200; ++i) sparse[i] = 0x5A;
    std::vector<uint8_t> cs;
    size_t cs_len = compress_page_hybrid(sparse, cs);
    assert((cs[0] == kCodecRle || cs[0] == kCodecLzFast) && cs_len < 600);
    assert(decompress_page_hybrid(cs.data(), cs.size(), out) && std::memcmp(sparse, out, kPageSize) == 0);

    uint8_t structured[kPageSize]{};
    const char* pattern = "{\"tenant\":\"nibblx-prod\",\"region\":\"in-south-1\",\"mem_tier\":\"zpool-nvme\",\"status\":\"ok\"}";
    const size_t pat_len = std::strlen(pattern);
    for (size_t pos = 0; pos < kPageSize; pos += pat_len) {
        size_t chunk = std::min(pat_len, kPageSize - pos);
        std::memcpy(structured + pos, pattern, chunk);
    }
    std::vector<uint8_t> clz;
    size_t clz_len = compress_page_hybrid(structured, clz);
    assert(clz[0] == kCodecLzFast && clz_len < 512);
    std::memset(out, 0, kPageSize);
    assert(decompress_page_hybrid(clz.data(), clz.size(), out) && std::memcmp(structured, out, kPageSize) == 0);

    uint8_t rnd[kPageSize]{};
    std::mt19937 rng(42);
    for (size_t i = 0; i < kPageSize; ++i) rnd[i] = static_cast<uint8_t>(rng() & 0xFFU);
    std::vector<uint8_t> cr;
    size_t cr_len = compress_page_hybrid(rnd, cr);
    assert(cr[0] == kCodecRaw && cr_len == kPageSize + 1);
    assert(decompress_page_hybrid(cr.data(), cr.size(), out) && std::memcmp(rnd, out, kPageSize) == 0);

    cr[0] = 0xFE;
    assert(!decompress_page_hybrid(cr.data(), cr.size(), out));
    std::printf("[PASS] test_hybrid_codec_zero_rle_lz_raw (json_lz=%zuB)\n", clz_len);
}

static void test_lockfree_ring_spsc_concurrency() {
    constexpr uint32_t kTotal = 2000;
    LockFreePageRing ring(128);
    std::atomic<uint32_t> popped{0};

    std::thread producer([&]() {
        uint8_t buf[kPageSize]{};
        for (uint32_t i = 0; i < kTotal; ++i) {
            std::memcpy(buf, &i, sizeof(i));
            while (!ring.try_push(7, static_cast<uint64_t>(i) * kPageSize, 3, buf)) {
                std::this_thread::yield();
            }
        }
    });

    std::thread consumer([&]() {
        RingSlot slot;
        for (uint32_t expected = 0; expected < kTotal; ++expected) {
            while (!ring.try_pop(slot)) {
                std::this_thread::yield();
            }
            uint32_t tag = 0;
            std::memcpy(&tag, slot.page, sizeof(tag));
            assert(slot.vm_id == 7 && slot.vaddr == static_cast<uint64_t>(expected) * kPageSize && tag == expected);
            popped.fetch_add(1, std::memory_order_relaxed);
        }
    });

    producer.join();
    consumer.join();
    assert(popped.load() == kTotal && ring.size() == 0);
    std::printf("[PASS] test_lockfree_ring_spsc_concurrency (%u pages)\n", kTotal);
}

static void test_backpressure_lru_ghost_and_compaction() {
    const char* backing = "/tmp/fp_v4_test_tier.bin";
    /* zpool_capacity_pages = 0 -> direct L2 NVMe mode to verify online compaction */
    fp_engine_config_t cfg{16, 75, 4, 0, 1, 1, 1, 0, backing, nullptr};
    fp_engine_t* eng = fp_engine_create(&cfg);
    assert(eng != nullptr);

    uint8_t page[kPageSize]{};
    for (uint32_t i = 0; i < 16; ++i) {
        std::memset(page, static_cast<int>(i + 1), 128);
        assert(fp_engine_ingest_page(eng, 10, static_cast<uint64_t>(i) * kPageSize, 3, page) == 0);
    }

    fp_engine_stats_t st{};
    fp_engine_get_stats(eng, &st);
    assert(st.ring_occupancy_pct == 100 && st.backpressure_active == 1);
    assert(fp_engine_ingest_page(eng, 10, 16ULL * kPageSize, 3, page) == -2);

    assert(fp_engine_drain_batch(eng, 32) == 16);

    for (uint32_t i = 0; i < 8; ++i) {
        std::memset(page, static_cast<int>(i + 100), 128);
        assert(fp_engine_evict_cold(eng, 10, static_cast<uint64_t>(i) * kPageSize, page) == 0);
    }
    uint64_t reclaimed = fp_engine_compact_tier(eng);
    assert(reclaimed > 0);

    fp_engine_get_stats(eng, &st);
    assert(st.pages_lru_auto_evicted >= 12);
    assert(st.compaction_runs == 1 && st.compaction_bytes_reclaimed == reclaimed);
    assert(st.encryption_active == 1 && st.dedup_active == 1);

    uint8_t out[kPageSize]{};
    for (uint32_t i = 0; i < 16; ++i) {
        assert(fp_engine_fault_in(eng, 10, static_cast<uint64_t>(i) * kPageSize, out) == 0);
        uint8_t expected = static_cast<uint8_t>(i < 8 ? (i + 100) : (i + 1));
        for (size_t b = 0; b < 128; ++b) assert(out[b] == expected);
    }

    fp_engine_get_stats(eng, &st);
    assert((st.ghost_reentries + st.scan_bypasses) > 0);

    fp_engine_destroy(eng);
    assert(fp_engine_self_test("/tmp/fp_v4_self_test.bin") == 0);
    std::printf("[PASS] test_backpressure_lru_ghost_and_compaction (io_uring=%u reclaimed=%lluB ghost=%llu bypass=%llu)\n",
                st.io_uring_active,
                static_cast<unsigned long long>(reclaimed),
                static_cast<unsigned long long>(st.ghost_reentries),
                static_cast<unsigned long long>(st.scan_bypasses));
}

static void test_cross_vm_dedup_tenant_isolation_siv_tamper_and_prefetch() {
    const char* backing = "/tmp/fp_v4_dedup_crypto.bin";
    fp_engine_config_t cfg{64, 80, 2, 0, 1, 1, 1, 0, backing, nullptr};
    fp_engine_t* eng = fp_engine_create(&cfg);
    assert(eng != nullptr);

    /* Tenant 10 owns VMs 101..104; Tenant 20 owns VM 201 (must be isolated!) */
    for (uint32_t vm = 101; vm <= 104; ++vm) {
        assert(fp_engine_set_vm_tenant(eng, vm, 10) == 0);
    }
    assert(fp_engine_set_vm_tenant(eng, 201, 20) == 0);

    uint8_t shared_page[kPageSize]{};
    for (size_t i = 0; i < kPageSize; ++i) {
        shared_page[i] = static_cast<uint8_t>((i * 29U + 17U) & 0xFFU);
    }

    /* Same-tenant VMs 101..104 deduplicate aggressively (3 dedup hits, 1 encrypted write) */
    for (uint32_t vm = 101; vm <= 104; ++vm) {
        assert(fp_engine_evict_cold(eng, vm, 0x400000ULL, shared_page) == 0);
    }
    /* Cross-tenant VM 201 with IDENTICAL page MUST NOT dedup against Tenant 10! */
    assert(fp_engine_evict_cold(eng, 201, 0x400000ULL, shared_page) == 0);

    fp_engine_stats_t st{};
    fp_engine_get_stats(eng, &st);
    assert(st.dedup_hits == 3);
    assert(st.dedup_bytes_saved == 3ULL * kPageSize);
    assert(st.tenant_isolation_blocks >= 1);
    assert(st.encrypted_pages_written == 2); /* 1 for Tenant 10, 1 separate ciphertext for Tenant 20 */

    /* Fault-in across all VMs must decrypt & authenticate identically */
    uint8_t out[kPageSize]{};
    for (uint32_t vm : {101U, 102U, 103U, 104U, 201U}) {
        std::memset(out, 0, kPageSize);
        assert(fp_engine_fault_in(eng, vm, 0x400000ULL, out) == 0);
        assert(std::memcmp(out, shared_page, kPageSize) == 0);
    }

    fp_engine_get_stats(eng, &st);
    assert(st.crypto_auth_verified >= 3 && st.crypto_auth_failures == 0);

    /* Hostile cold-tier bit-flip tamper test on first encrypted block (Tenant 10) */
    int fd = ::open(backing, O_RDWR);
    assert(fd >= 0);
    uint8_t b = 0;
    assert(::pread(fd, &b, 1, 20) == 1);
    b ^= 0x01U;
    assert(::pwrite(fd, &b, 1, 20) == 1);
    ::close(fd);

    int rc = fp_engine_fault_in(eng, 101, 0x400000ULL, out);
    assert(rc == -129);
    fp_engine_get_stats(eng, &st);
    assert(st.crypto_auth_failures >= 1);

    /* Adaptive Stride Prefetcher lock & prediction test */
    assert(fp_engine_predict_next_vaddr(eng, 200, 0x10000ULL) == 0);
    assert(fp_engine_predict_next_vaddr(eng, 200, 0x11000ULL) == 0);
    uint64_t pred = fp_engine_predict_next_vaddr(eng, 200, 0x12000ULL);
    assert(pred == 0x13000ULL);
    fp_engine_get_stats(eng, &st);
    assert(st.prefetch_predictions >= 1);

    fp_engine_destroy(eng);
    std::printf("[PASS] test_cross_vm_dedup_tenant_isolation_siv_tamper_and_prefetch (dedup=%llu tenant_blocks=%llu tamper_blocked=%llu)\n",
                static_cast<unsigned long long>(st.dedup_hits),
                static_cast<unsigned long long>(st.tenant_isolation_blocks),
                static_cast<unsigned long long>(st.crypto_auth_failures));
}

static void test_v4_l1_zpool_reap_prefetch_and_persistent_manifest() {
    const char* backing = "/tmp/fp_v4_persist_tier.bin";
    const char* manifest = "/tmp/fp_v4_persist_tier.bin.manifest";
    ::unlink(backing);
    ::unlink(manifest);

    uint8_t kms_key[FP_SIV_KEY_BYTES];
    for (size_t i = 0; i < FP_SIV_KEY_BYTES; ++i) kms_key[i] = static_cast<uint8_t>(0xA0U + i);

    /* Tier-0 Hot-LRU = 8 pages, Tier-1 L1 ZPool = 16 pages, Tier-2 L2 SIV-Encrypted NVMe */
    fp_engine_config_t cfg{64, 80, 8, 16, 1, 1, 1, 1, backing, kms_key};
    fp_engine_t* eng = fp_engine_create(&cfg);
    assert(eng != nullptr);
    fp_engine_set_vm_tenant(eng, 55, 777);

    /* Evict 24 unique pages -> 8 stay in Hot-LRU, 16 in L1 ZPool, 8 spill to L2 NVMe */
    uint8_t page[kPageSize]{};
    const char* pattern = "{\"tier\":\"l1-zpool\",\"engine\":\"nibblx-v4\"}";
    for (size_t pos = 0; pos < kPageSize; pos += std::strlen(pattern)) {
        std::memcpy(page + pos, pattern, std::min(std::strlen(pattern), kPageSize - pos));
    }
    for (uint32_t i = 0; i < 24; ++i) {
        page[0] = static_cast<uint8_t>(i);
        page[1] = static_cast<uint8_t>(i ^ 0x5AU);
        assert(fp_engine_evict_cold(eng, 55, 0x100000ULL + static_cast<uint64_t>(i) * kPageSize, page) == 0);
    }

    fp_engine_stats_t st{};
    fp_engine_get_stats(eng, &st);
    assert(st.zpool_pages_resident == 16);
    assert(st.zpool_bytes_used > 0 && st.zpool_bytes_used < 16ULL * kPageSize);
    assert(st.l2_nvme_spills >= 8);

    /* Fault in a page sitting in L1 ZPool (e.g., index 12 -> evicted from Hot-LRU, still in ZPool) */
    uint8_t out[kPageSize]{};
    assert(fp_engine_fault_in(eng, 55, 0x100000ULL + 12ULL * kPageSize, out) == 0);
    assert(out[0] == 12 && out[1] == (12 ^ 0x5AU));
    fp_engine_get_stats(eng, &st);
    assert(st.zpool_hits >= 1);

    /* REAP-style Batch Working-Set Prefetch: warm 8 contiguous pages in one call */
    uint32_t pref = fp_engine_prefetch_batch(eng, 55, 0x100000ULL, 8);
    assert(pref == 8);
    fp_engine_get_stats(eng, &st);
    assert(st.reap_prefetched_pages == 8);

    /* Save crash-safe SIV-authenticated manifest checkpoint & destroy engine */
    assert(fp_engine_save_manifest(eng) == 0);
    fp_engine_get_stats(eng, &st);
    assert(st.manifest_saves == 1);
    fp_engine_destroy(eng);

    /* Wrong KMS key MUST fail closed when reloading manifest! */
    uint8_t wrong_key[FP_SIV_KEY_BYTES];
    std::memcpy(wrong_key, kms_key, FP_SIV_KEY_BYTES);
    wrong_key[0] ^= 0xFFU;
    fp_engine_config_t bad_cfg = cfg;
    bad_cfg.siv_master_key = wrong_key;
    assert(fp_engine_create(&bad_cfg) == nullptr);

    /* Restart with correct KMS key -> MUST reload all 24 cold pages cleanly! */
    fp_engine_t* eng2 = fp_engine_create(&cfg);
    assert(eng2 != nullptr);
    fp_engine_stats_t st2{};
    fp_engine_get_stats(eng2, &st2);
    assert(st2.manifest_reloaded_pages == 24);

    for (uint32_t i = 0; i < 24; ++i) {
        std::memset(out, 0, kPageSize);
        assert(fp_engine_fault_in(eng2, 55, 0x100000ULL + static_cast<uint64_t>(i) * kPageSize, out) == 0);
        assert(out[0] == static_cast<uint8_t>(i) && out[1] == static_cast<uint8_t>(i ^ 0x5AU));
    }
    fp_engine_destroy(eng2);
    std::printf("[PASS] test_v4_l1_zpool_reap_prefetch_and_persistent_manifest (zpool_hits=%llu l2_spills=%llu reap=%llu reloaded=%llu)\n",
                static_cast<unsigned long long>(st.zpool_hits),
                static_cast<unsigned long long>(st.l2_nvme_spills),
                static_cast<unsigned long long>(st.reap_prefetched_pages),
                static_cast<unsigned long long>(st2.manifest_reloaded_pages));
}

static void test_csprng_and_kms_key_isolation() {
    fp_engine_config_t c1{32, 80, 1, 0, 1, 1, 1, 0, "/tmp/fp_v4_csprng_1.bin", nullptr};
    fp_engine_config_t c2{32, 80, 1, 0, 1, 1, 1, 0, "/tmp/fp_v4_csprng_2.bin", nullptr};
    fp_engine_t* e1 = fp_engine_create(&c1);
    fp_engine_t* e2 = fp_engine_create(&c2);
    assert(e1 && e2);

    uint8_t page[kPageSize];
    for (size_t i = 0; i < kPageSize; ++i) page[i] = static_cast<uint8_t>((i * 37U + 9U) & 0xFFU);
    assert(fp_engine_evict_cold(e1, 1, 0x1000, page) == 0);
    assert(fp_engine_evict_cold(e2, 1, 0x1000, page) == 0);

    fp_engine_stats_t s1{}, s2{};
    fp_engine_get_stats(e1, &s1);
    fp_engine_get_stats(e2, &s2);
    assert(s1.key_source == FP_KEY_SOURCE_KERNEL_CSPRNG);
    assert(s2.key_source == FP_KEY_SOURCE_KERNEL_CSPRNG);

    uint8_t b1[32]{}, b2[32]{};
    int fd1 = ::open("/tmp/fp_v4_csprng_1.bin", O_RDONLY);
    int fd2 = ::open("/tmp/fp_v4_csprng_2.bin", O_RDONLY);
    assert(fd1 >= 0 && fd2 >= 0);
    assert(::pread(fd1, b1, 32, 0) == 32 && ::pread(fd2, b2, 32, 0) == 32);
    ::close(fd1);
    ::close(fd2);
    assert(std::memcmp(b1, b2, 32) != 0);
    fp_engine_destroy(e1);
    fp_engine_destroy(e2);

    uint8_t kms_key[FP_SIV_KEY_BYTES];
    for (size_t i = 0; i < FP_SIV_KEY_BYTES; ++i) kms_key[i] = static_cast<uint8_t>(0xC0U + i);
    fp_engine_config_t ck{32, 80, 1, 0, 1, 1, 1, 0, "/tmp/fp_v4_kms.bin", kms_key};
    fp_engine_t* ek = fp_engine_create(&ck);
    assert(ek != nullptr);
    fp_engine_stats_t sk{};
    fp_engine_get_stats(ek, &sk);
    assert(sk.key_source == FP_KEY_SOURCE_KMS_ENV);
    assert(fp_engine_evict_cold(ek, 5, 0x2000, page) == 0);
    fp_engine_destroy(ek);
    std::printf("[PASS] test_csprng_and_kms_key_isolation (csprng_unique=1 kms_env=1)\n");
}

static void test_firecracker_uds_scm_rights_handshake() {
    assert(fp_test_firecracker_uds_scm_rights("/tmp/fp_v4_fc_uds.sock") == 0);
    int uffd_ok = fp_probe_userfaultfd();
    std::printf("[PASS] test_firecracker_uds_scm_rights_handshake (uffd_syscall=%d)\n", uffd_ok);
}

int main() {
    test_hybrid_codec_zero_rle_lz_raw();
    test_lockfree_ring_spsc_concurrency();
    test_backpressure_lru_ghost_and_compaction();
    test_cross_vm_dedup_tenant_isolation_siv_tamper_and_prefetch();
    test_v4_l1_zpool_reap_prefetch_and_persistent_manifest();
    test_csprng_and_kms_key_isolation();
    test_firecracker_uds_scm_rights_handshake();
    std::printf("=== ALL NIBBLX FAULTPLANE v4.1.0 C++20 ENGINE-IO TESTS PASSED (7/7) ===\n");
    return 0;
}
