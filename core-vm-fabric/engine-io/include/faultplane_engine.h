/*
 * NIBBLX FaultPlane v4.0.0 — Multi-Tier Memory Fabric C ABI
 * Integrates:
 *   - bpf_fault / userfaultfd Firecracker bridge + REAP-style Batch Working-Set Prefetch
 *   - 3-Tier Memory Hierarchy: Tier-0 Hot-LRU DRAM -> Tier-1 L1 Compressed-RAM ZPool (sub-5us) -> Tier-2 L2 SIV-Encrypted NVMe
 *   - Linux io_uring + POSIX fallback
 *   - NIBBLX-ElasticCache (16 KiB L1d Breakeven-Gated Ghost Ring)
 *   - 0xNB-KV (Swiss-style Control-Byte Hash Index + Cryptographic Per-Tenant Isolated Cross-VM Dedup)
 *   - Hybrid Zero + RLE + LZ-Fast Codec & Adaptive Stride Prefetcher
 *   - NIBBLX-512 ARX-Chi 2-Pass SIV Cold-Tier AEAD (Kernel CSPRNG / KMS Key + Zeroization + Persistent SIV Manifest)
 */
#ifndef FAULTPLANE_ENGINE_H
#define FAULTPLANE_ENGINE_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define FP_ENGINE_PAGE_SIZE     4096U
#define FP_ENGINE_HUGEPAGE_SIZE 2097152U
#define FP_SIV_KEY_BYTES        32U

/* Key source telemetry values */
#define FP_KEY_SOURCE_NONE          0U
#define FP_KEY_SOURCE_KERNEL_CSPRNG 1U
#define FP_KEY_SOURCE_KMS_ENV       2U

typedef struct fp_engine fp_engine_t;

typedef struct fp_engine_config {
    uint32_t ring_capacity_pages;      /* Power-of-two ring capacity (e.g. 4096) */
    uint32_t backpressure_pct;         /* Watermark % (e.g. 80) to trigger uffd fallback */
    uint32_t hot_lru_capacity;         /* Tier-0: Bounded DRAM hot-LRU pages */
    uint32_t zpool_capacity_pages;     /* Tier-1: Bounded L1 Compressed-RAM ZPool pages (0 = bypass straight to L2 NVMe) */
    uint32_t enable_io_uring;          /* 1 = probe & use Linux io_uring syscalls with pread/pwrite fallback */
    uint32_t enable_encryption;        /* 1 = NIBBLX-512 2-Pass SIV AEAD encryption for L2 NVMe cold pages */
    uint32_t enable_cross_vm_dedup;    /* 1 = 0xNB-KV SwissTable tenant-isolated cross-VM dedup */
    uint32_t enable_persistent_reload; /* 1 = reload SIV-authenticated cold manifest on startup when KMS key is provided */
    const char *tier_backing_path;     /* L2 NVMe / file path for cold-page tier store */
    const uint8_t *siv_master_key;     /* Optional 32-byte KMS/Env key; NULL => Linux kernel CSPRNG (getrandom) */
} fp_engine_config_t;

typedef struct fp_engine_stats {
    uint64_t pages_ingested;
    uint64_t pages_drained;
    uint64_t pages_zero_skipped;
    uint64_t pages_evicted_cold;
    uint64_t pages_faulted_in;
    uint64_t pages_lru_auto_evicted;
    uint64_t compaction_runs;
    uint64_t compaction_bytes_reclaimed;
    uint64_t ring_drops;
    uint64_t raw_bytes_in;
    uint64_t compressed_bytes_out;
    uint64_t drain_time_ns_total;
    /* v3.1.0 NIBBLX Fabric Telemetry */
    uint64_t dedup_hits;
    uint64_t dedup_bytes_saved;
    uint64_t ghost_reentries;
    uint64_t scan_bypasses;
    uint64_t prefetch_predictions;
    uint64_t encrypted_pages_written;
    uint64_t crypto_auth_verified;
    uint64_t crypto_auth_failures;
    /* v4.0.0 Multi-Tier ZPool, Tenant Isolation, REAP Prefetch & Manifest Telemetry */
    uint64_t zpool_hits;
    uint64_t zpool_pages_resident;
    uint64_t zpool_bytes_used;
    uint64_t l2_nvme_spills;
    uint64_t tenant_isolation_blocks;
    uint64_t reap_prefetched_pages;
    uint64_t manifest_saves;
    uint64_t manifest_reloaded_pages;
    /* Status flags */
    uint32_t ring_occupancy_pct;
    uint32_t backpressure_active;
    uint32_t io_uring_active;
    uint32_t uffd_syscall_available;
    uint32_t encryption_active;
    uint32_t dedup_active;
    uint32_t key_source;               /* FP_KEY_SOURCE_* */
} fp_engine_stats_t;

/* Firecracker UDS memory region descriptor */
typedef struct fp_fc_region {
    uint64_t base_host_virt_addr;
    uint64_t size_bytes;
    uint64_t file_offset;
    uint32_t page_size_kib;
} fp_fc_region_t;

/* Lifecycle */
fp_engine_t *fp_engine_create(const fp_engine_config_t *cfg);
void         fp_engine_destroy(fp_engine_t *eng);

/* Multi-tenant trust-zone binding (cryptographically isolates dedup & SIV AAD per tenant_id) */
int      fp_engine_set_vm_tenant(fp_engine_t *eng, uint32_t vm_id, uint32_t tenant_id);

/* Zero-copy ring ingestion & batch draining */
int      fp_engine_ingest_page(fp_engine_t *eng, uint32_t vm_id, uint64_t vaddr, uint32_t fault_type, const uint8_t *page_4k);
uint32_t fp_engine_drain_batch(fp_engine_t *eng, uint32_t max_pages);

/* Cold-page eviction, L1 ZPool, ElasticCache Ghost Ring, Tenant-Isolated Dedup, SIV-encrypted fault-in & compaction */
int      fp_engine_evict_cold(fp_engine_t *eng, uint32_t vm_id, uint64_t vaddr, const uint8_t *page_4k);
int      fp_engine_fault_in(fp_engine_t *eng, uint32_t vm_id, uint64_t vaddr, uint8_t *out_page_4k);
uint32_t fp_engine_flush_zpool(fp_engine_t *eng);
uint64_t fp_engine_compact_tier(fp_engine_t *eng);

/* REAP-style Batch Working-Set Prefetch (warms contiguous pages into Tier-0 Hot-LRU in one locked pass) */
uint32_t fp_engine_prefetch_batch(fp_engine_t *eng, uint32_t vm_id, uint64_t base_vaddr, uint32_t page_count);

/* Crash-safe SIV-authenticated cold-tier manifest checkpoint (flushes L1 ZPool -> L2 NVMe + fsync + atomic rename) */
int      fp_engine_save_manifest(fp_engine_t *eng);

/* Adaptive stride prefetcher hint query (returns predicted next vaddr, or 0 if no stride lock) */
uint64_t fp_engine_predict_next_vaddr(fp_engine_t *eng, uint32_t vm_id, uint64_t current_vaddr);

/* Firecracker UDS SCM_RIGHTS handshake parser + Linux userfaultfd capability check */
int fp_probe_userfaultfd(void);
int fp_parse_firecracker_regions_json(const char *json, fp_fc_region_t *out_regions, uint32_t max_regions);
int fp_test_firecracker_uds_scm_rights(const char *uds_path);

/* Telemetry & full enterprise v4.0.0 self-test */
void fp_engine_get_stats(const fp_engine_t *eng, fp_engine_stats_t *out_stats);
int  fp_engine_self_test(const char *tmp_backing_path);

#ifdef __cplusplus
}
#endif

#endif /* FAULTPLANE_ENGINE_H */
