#include "engine_internal.hpp"

#include <chrono>
#include <cstring>
#include <vector>

extern "C" {

fp_engine_t* fp_engine_create(const fp_engine_config_t* cfg) {
    if (!cfg || !cfg->tier_backing_path) return nullptr;
    auto* eng = new (std::nothrow) fp_engine(
        cfg->ring_capacity_pages ? cfg->ring_capacity_pages : 1024U,
        cfg->backpressure_pct ? cfg->backpressure_pct : 80U,
        cfg->hot_lru_capacity,
        cfg->zpool_capacity_pages,
        cfg->enable_io_uring != 0,
        cfg->enable_encryption != 0,
        cfg->enable_cross_vm_dedup != 0,
        cfg->enable_persistent_reload != 0,
        std::string(cfg->tier_backing_path),
        cfg->siv_master_key);
    if (!eng || !eng->store.is_open()) {
        delete eng;
        return nullptr;
    }
    return eng;
}

void fp_engine_destroy(fp_engine_t* eng) {
    delete eng;
}

int fp_engine_set_vm_tenant(fp_engine_t* eng, uint32_t vm_id, uint32_t tenant_id) {
    if (!eng) return -1;
    eng->store.set_vm_tenant(vm_id, tenant_id);
    return 0;
}

int fp_engine_ingest_page(fp_engine_t* eng, uint32_t vm_id, uint64_t vaddr, uint32_t fault_type, const uint8_t* page_4k) {
    if (!eng || !page_4k) return -1;
    if (!eng->ring.try_push(vm_id, vaddr, fault_type, page_4k)) {
        eng->ring_drops.fetch_add(1, std::memory_order_relaxed);
        return -2;
    }
    eng->pages_ingested.fetch_add(1, std::memory_order_relaxed);
    return 0;
}

uint32_t fp_engine_drain_batch(fp_engine_t* eng, uint32_t max_pages) {
    if (!eng || max_pages == 0) return 0;
    auto t0 = std::chrono::steady_clock::now();
    uint32_t drained = 0;
    faultplane::RingSlot slot{};

    while (drained < max_pages && eng->ring.try_pop(slot)) {
        faultplane::EvictOutcome ev{};
        if (eng->store.evict_page(slot.vm_id, slot.vaddr, slot.page, ev) == 0) {
            eng->pages_drained.fetch_add(1, std::memory_order_relaxed);
            eng->raw_bytes_in.fetch_add(FP_ENGINE_PAGE_SIZE, std::memory_order_relaxed);
            eng->compressed_bytes_out.fetch_add(ev.compressed_len, std::memory_order_relaxed);
            if (ev.zero_skipped) eng->pages_zero_skipped.fetch_add(1, std::memory_order_relaxed);
            if (ev.lru_auto_evicted) eng->pages_lru_auto_evicted.fetch_add(ev.lru_auto_evicted, std::memory_order_relaxed);
            if (ev.dedup_hit) {
                eng->dedup_hits.fetch_add(1, std::memory_order_relaxed);
                eng->dedup_bytes_saved.fetch_add(FP_ENGINE_PAGE_SIZE, std::memory_order_relaxed);
            }
            if (ev.encrypted) eng->encrypted_pages_written.fetch_add(1, std::memory_order_relaxed);
            if (ev.l2_spills) eng->l2_nvme_spills.fetch_add(ev.l2_spills, std::memory_order_relaxed);
            if (ev.tenant_isolation_block) eng->tenant_isolation_blocks.fetch_add(1, std::memory_order_relaxed);
            ++drained;
        }
    }

    auto t1 = std::chrono::steady_clock::now();
    uint64_t ns = static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(t1 - t0).count());
    eng->drain_time_ns_total.fetch_add(ns, std::memory_order_relaxed);
    return drained;
}

int fp_engine_evict_cold(fp_engine_t* eng, uint32_t vm_id, uint64_t vaddr, const uint8_t* page_4k) {
    if (!eng || !page_4k) return -1;
    faultplane::EvictOutcome ev{};
    int rc = eng->store.evict_page(vm_id, vaddr, page_4k, ev);
    if (rc == 0) {
        eng->pages_evicted_cold.fetch_add(1, std::memory_order_relaxed);
        eng->raw_bytes_in.fetch_add(FP_ENGINE_PAGE_SIZE, std::memory_order_relaxed);
        eng->compressed_bytes_out.fetch_add(ev.compressed_len, std::memory_order_relaxed);
        if (ev.zero_skipped) eng->pages_zero_skipped.fetch_add(1, std::memory_order_relaxed);
        if (ev.lru_auto_evicted) eng->pages_lru_auto_evicted.fetch_add(ev.lru_auto_evicted, std::memory_order_relaxed);
        if (ev.dedup_hit) {
            eng->dedup_hits.fetch_add(1, std::memory_order_relaxed);
            eng->dedup_bytes_saved.fetch_add(FP_ENGINE_PAGE_SIZE, std::memory_order_relaxed);
        }
        if (ev.encrypted) eng->encrypted_pages_written.fetch_add(1, std::memory_order_relaxed);
        if (ev.l2_spills) eng->l2_nvme_spills.fetch_add(ev.l2_spills, std::memory_order_relaxed);
        if (ev.tenant_isolation_block) eng->tenant_isolation_blocks.fetch_add(1, std::memory_order_relaxed);
    }
    return rc;
}

int fp_engine_fault_in(fp_engine_t* eng, uint32_t vm_id, uint64_t vaddr, uint8_t* out_page_4k) {
    if (!eng || !out_page_4k) return -1;
    faultplane::FaultInOutcome fo{};
    int rc = eng->store.fault_in_page(vm_id, vaddr, out_page_4k, fo);
    if (fo.zpool_hit) eng->zpool_hits.fetch_add(1, std::memory_order_relaxed);
    if (fo.ghost_reentry) eng->ghost_reentries.fetch_add(1, std::memory_order_relaxed);
    if (fo.scan_bypass) eng->scan_bypasses.fetch_add(1, std::memory_order_relaxed);
    if (fo.crypto_verified) eng->crypto_auth_verified.fetch_add(1, std::memory_order_relaxed);
    if (fo.crypto_failed) eng->crypto_auth_failures.fetch_add(1, std::memory_order_relaxed);
    if (rc == 0) {
        eng->pages_faulted_in.fetch_add(1, std::memory_order_relaxed);
    }
    return rc;
}

uint32_t fp_engine_prefetch_batch(fp_engine_t* eng, uint32_t vm_id, uint64_t base_vaddr, uint32_t page_count) {
    if (!eng || page_count == 0) return 0;
    uint64_t zh = 0, cv = 0, cf = 0;
    uint32_t n = eng->store.prefetch_batch(vm_id, base_vaddr, page_count, zh, cv, cf);
    if (zh) eng->zpool_hits.fetch_add(zh, std::memory_order_relaxed);
    if (cv) eng->crypto_auth_verified.fetch_add(cv, std::memory_order_relaxed);
    if (cf) eng->crypto_auth_failures.fetch_add(cf, std::memory_order_relaxed);
    if (n) eng->reap_prefetched_pages.fetch_add(n, std::memory_order_relaxed);
    return n;
}

uint32_t fp_engine_flush_zpool(fp_engine_t* eng) {
    if (!eng) return 0;
    uint64_t spills = 0, enc = 0;
    uint32_t flushed = eng->store.flush_zpool(spills, enc);
    if (spills) eng->l2_nvme_spills.fetch_add(spills, std::memory_order_relaxed);
    if (enc) eng->encrypted_pages_written.fetch_add(enc, std::memory_order_relaxed);
    return flushed;
}

int fp_engine_save_manifest(fp_engine_t* eng) {
    if (!eng) return -1;
    uint64_t spills = 0, enc = 0;
    int rc = eng->store.save_manifest(spills, enc);
    if (spills) eng->l2_nvme_spills.fetch_add(spills, std::memory_order_relaxed);
    if (enc) eng->encrypted_pages_written.fetch_add(enc, std::memory_order_relaxed);
    if (rc == 0) eng->manifest_saves.fetch_add(1, std::memory_order_relaxed);
    return rc;
}

uint64_t fp_engine_compact_tier(fp_engine_t* eng) {
    if (!eng) return 0;
    uint64_t runs = 0;
    uint64_t reclaimed = eng->store.compact(runs);
    if (runs > 0) {
        eng->compaction_runs.fetch_add(runs, std::memory_order_relaxed);
        eng->compaction_bytes_reclaimed.fetch_add(reclaimed, std::memory_order_relaxed);
    }
    return reclaimed;
}

uint64_t fp_engine_predict_next_vaddr(fp_engine_t* eng, uint32_t vm_id, uint64_t current_vaddr) {
    if (!eng) return 0;
    std::lock_guard<std::mutex> lock(eng->pref_mu);
    uint64_t pred = eng->prefetcher.observe_and_predict(vm_id, current_vaddr);
    if (pred != 0) {
        eng->prefetch_predictions.fetch_add(1, std::memory_order_relaxed);
    }
    return pred;
}

void fp_engine_get_stats(const fp_engine_t* eng, fp_engine_stats_t* out_stats) {
    if (!eng || !out_stats) return;
    out_stats->pages_ingested             = eng->pages_ingested.load(std::memory_order_relaxed);
    out_stats->pages_drained              = eng->pages_drained.load(std::memory_order_relaxed);
    out_stats->pages_zero_skipped         = eng->pages_zero_skipped.load(std::memory_order_relaxed);
    out_stats->pages_evicted_cold         = eng->pages_evicted_cold.load(std::memory_order_relaxed);
    out_stats->pages_faulted_in           = eng->pages_faulted_in.load(std::memory_order_relaxed);
    out_stats->pages_lru_auto_evicted     = eng->pages_lru_auto_evicted.load(std::memory_order_relaxed);
    out_stats->compaction_runs            = eng->compaction_runs.load(std::memory_order_relaxed);
    out_stats->compaction_bytes_reclaimed = eng->compaction_bytes_reclaimed.load(std::memory_order_relaxed);
    out_stats->ring_drops                 = eng->ring_drops.load(std::memory_order_relaxed);
    out_stats->raw_bytes_in               = eng->raw_bytes_in.load(std::memory_order_relaxed);
    out_stats->compressed_bytes_out       = eng->compressed_bytes_out.load(std::memory_order_relaxed);
    out_stats->drain_time_ns_total        = eng->drain_time_ns_total.load(std::memory_order_relaxed);
    out_stats->dedup_hits                 = eng->dedup_hits.load(std::memory_order_relaxed);
    out_stats->dedup_bytes_saved          = eng->dedup_bytes_saved.load(std::memory_order_relaxed);
    out_stats->ghost_reentries            = eng->ghost_reentries.load(std::memory_order_relaxed);
    out_stats->scan_bypasses              = eng->scan_bypasses.load(std::memory_order_relaxed);
    out_stats->prefetch_predictions       = eng->prefetch_predictions.load(std::memory_order_relaxed);
    out_stats->encrypted_pages_written    = eng->encrypted_pages_written.load(std::memory_order_relaxed);
    out_stats->crypto_auth_verified       = eng->crypto_auth_verified.load(std::memory_order_relaxed);
    out_stats->crypto_auth_failures       = eng->crypto_auth_failures.load(std::memory_order_relaxed);
    out_stats->zpool_hits                 = eng->zpool_hits.load(std::memory_order_relaxed);
    out_stats->zpool_pages_resident       = eng->store.zpool_pages_resident();
    out_stats->zpool_bytes_used           = eng->store.zpool_bytes_used();
    out_stats->l2_nvme_spills             = eng->l2_nvme_spills.load(std::memory_order_relaxed);
    out_stats->tenant_isolation_blocks    = eng->tenant_isolation_blocks.load(std::memory_order_relaxed);
    out_stats->reap_prefetched_pages      = eng->reap_prefetched_pages.load(std::memory_order_relaxed);
    out_stats->manifest_saves             = eng->manifest_saves.load(std::memory_order_relaxed);
    out_stats->manifest_reloaded_pages    = eng->store.reloaded_pages();
    out_stats->ring_occupancy_pct         = eng->ring.occupancy_pct();
    out_stats->backpressure_active        = eng->ring.backpressure_active() ? 1U : 0U;
    out_stats->io_uring_active            = eng->store.is_io_uring_active() ? 1U : 0U;
    out_stats->uffd_syscall_available     = eng->uffd_available;
    out_stats->encryption_active          = eng->store.is_encryption_active() ? 1U : 0U;
    out_stats->dedup_active               = eng->store.is_dedup_active() ? 1U : 0U;
    out_stats->key_source                 = eng->store.key_source();
}

int fp_engine_self_test(const char* tmp_backing_path) {
    fp_engine_config_t cfg{
        64, 80, 2, 16, 1, 1, 1, 0,
        tmp_backing_path ? tmp_backing_path : "/tmp/fp_selftest.bin",
        nullptr
    };
    fp_engine_t* eng = fp_engine_create(&cfg);
    if (!eng) return -1;

    fp_engine_set_vm_tenant(eng, 1, 100);
    fp_engine_set_vm_tenant(eng, 2, 100); /* Same tenant -> dedup allowed */
    fp_engine_set_vm_tenant(eng, 3, 200); /* Different tenant -> dedup cryptographically blocked */

    std::vector<uint8_t> zero_page(FP_ENGINE_PAGE_SIZE, 0);
    std::vector<uint8_t> shared_runtime_page(FP_ENGINE_PAGE_SIZE, 0);
    for (size_t i = 0; i < FP_ENGINE_PAGE_SIZE; ++i) {
        shared_runtime_page[i] = static_cast<uint8_t>((i * 13U + (i / 64U)) & 0xFFU);
    }

    if (fp_engine_ingest_page(eng, 1, 0x1000, 3, zero_page.data()) != 0) { fp_engine_destroy(eng); return -2; }
    if (fp_engine_ingest_page(eng, 1, 0x2000, 3, shared_runtime_page.data()) != 0) { fp_engine_destroy(eng); return -3; }
    if (fp_engine_ingest_page(eng, 2, 0x2000, 3, shared_runtime_page.data()) != 0) { fp_engine_destroy(eng); return -4; }
    if (fp_engine_ingest_page(eng, 3, 0x2000, 3, shared_runtime_page.data()) != 0) { fp_engine_destroy(eng); return -5; }
    if (fp_engine_drain_batch(eng, 8) != 4) { fp_engine_destroy(eng); return -6; }

    /* Flush L1 ZPool -> L2 SIV-Encrypted NVMe and verify fault-in */
    fp_engine_flush_zpool(eng);

    std::vector<uint8_t> restored(FP_ENGINE_PAGE_SIZE, 0);
    if (fp_engine_fault_in(eng, 2, 0x2000, restored.data()) != 0) { fp_engine_destroy(eng); return -7; }
    if (std::memcmp(restored.data(), shared_runtime_page.data(), FP_ENGINE_PAGE_SIZE) != 0) {
        fp_engine_destroy(eng); return -8;
    }

    fp_engine_stats_t st{};
    fp_engine_get_stats(eng, &st);
    int rc = (st.pages_zero_skipped == 1 && st.dedup_hits == 1 &&
              st.tenant_isolation_blocks >= 1 && st.encrypted_pages_written >= 1) ? 0 : -9;
    fp_engine_destroy(eng);
    return rc;
}

} // extern "C"
