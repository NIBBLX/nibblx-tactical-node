#ifndef FAULTPLANE_ENGINE_INTERNAL_HPP
#define FAULTPLANE_ENGINE_INTERNAL_HPP

#include "faultplane_engine.h"
#include <array>
#include <atomic>
#include <cstdint>
#include <list>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

namespace faultplane {

constexpr uint32_t kPageSize = FP_ENGINE_PAGE_SIZE;

/* Hybrid Page Codec modes */
constexpr uint8_t kCodecZero   = 0x00;
constexpr uint8_t kCodecRle    = 0x01;
constexpr uint8_t kCodecLzFast = 0x02;
constexpr uint8_t kCodecRaw    = 0x03;

bool   is_zero_page(const uint8_t* page_4k) noexcept;
size_t compress_page_hybrid(const uint8_t* page_4k, std::vector<uint8_t>& out);
bool   decompress_page_hybrid(const uint8_t* in, size_t in_len, uint8_t* out_page_4k);

/* Fast 64-bit avalanche hash for Cross-VM Content-Hash Deduplication */
uint64_t hash_page_content(const uint8_t* page_4k) noexcept;

/* NIBBLX-512 Inspired Branchless ARX-Chi 2-Pass SIV AEAD (16-byte Tag + Ciphertext) */
constexpr size_t kSivTagBytes = 16;
void secure_zero(void* ptr, size_t len) noexcept;
bool fill_os_csprng(uint8_t* dst, size_t len) noexcept;
void nibblx512_siv_seal(const uint8_t key[32], uint64_t aad_vm_vaddr,
                        const uint8_t* plaintext, size_t pt_len,
                        std::vector<uint8_t>& out_sealed);
bool nibblx512_siv_open(const uint8_t key[32], uint64_t aad_vm_vaddr,
                        const uint8_t* sealed, size_t sealed_len,
                        std::vector<uint8_t>& out_plaintext);

/* NIBBLX-ElasticCache: 16 KiB L1d Breakeven-Gated Ghost Ring (1024 x 16B entries) */
class ElasticGhostRing {
public:
    static constexpr size_t kSlots = 1024;
    struct Slot {
        uint64_t key = 0;
        uint64_t evict_tick = 0;
    };

    explicit ElasticGhostRing(uint64_t init_breakeven_ticks = 64) noexcept;
    void record_eviction(uint64_t key, uint64_t now_tick) noexcept;
    bool check_and_gate_promotion(uint64_t key, uint64_t now_tick, bool& was_ghost_hit) noexcept;

private:
    std::array<Slot, kSlots> ring_{};
    size_t head_ = 0;
    uint64_t breakeven_ticks_ = 64;
};

/* 0xNB-KV Inspired Open-Addressed Swiss-Style Control-Byte Hash Table for Content Dedup */
class SwissDedupTable {
public:
    struct DedupEntry {
        uint64_t content_hash = 0; /* Tenant-domain-separated scoped hash */
        uint64_t file_offset  = 0;
        uint32_t stored_len   = 0;
        uint32_t ref_count    = 0;
        uint16_t morris_lfu   = 0;
        uint8_t  encrypted    = 0;
        uint8_t  codec_mode   = 0;
    };

    explicit SwissDedupTable(size_t initial_cap = 2048);
    DedupEntry* find(uint64_t content_hash) noexcept;
    DedupEntry* insert_or_get(uint64_t content_hash, const DedupEntry& val);
    void clear() noexcept;

private:
    void rehash(size_t new_cap);
    std::vector<uint8_t> ctrl_;
    std::vector<DedupEntry> slots_;
    size_t cap_ = 0;
    size_t count_ = 0;
};

/* Adaptive Per-VM Stride Prefetcher */
class StridePrefetcher {
public:
    uint64_t observe_and_predict(uint32_t vm_id, uint64_t vaddr);
private:
    struct VmStride {
        uint64_t last_vaddr = 0;
        int64_t  last_stride = 0;
        bool     has_prev = false;
    };
    std::unordered_map<uint32_t, VmStride> state_;
};

/* Lock-free SPSC page ring buffer */
struct alignas(64) RingSlot {
    uint32_t vm_id;
    uint32_t fault_type;
    uint64_t vaddr;
    uint8_t  page[kPageSize];
};

class LockFreePageRing {
public:
    explicit LockFreePageRing(uint32_t capacity_pages, uint32_t backpressure_pct = 80);
    uint32_t size() const noexcept;
    bool     try_push(uint32_t vm_id, uint64_t vaddr, uint32_t fault_type, const uint8_t* page_4k) noexcept;
    bool     try_pop(RingSlot& out) noexcept;
    uint32_t occupancy_pct() const noexcept;
    bool     backpressure_active() const noexcept;

private:
    uint32_t cap_;
    uint32_t mask_;
    uint32_t bp_pct_;
    std::vector<RingSlot> slots_;
    alignas(64) std::atomic<uint64_t> head_{0};
    alignas(64) std::atomic<uint64_t> tail_{0};
};

/* Raw Linux io_uring async I/O backend with automatic POSIX pread/pwrite fallback */
class IoBackend {
public:
    IoBackend();
    ~IoBackend();
    IoBackend(const IoBackend&) = delete;
    IoBackend& operator=(const IoBackend&) = delete;

    bool init(bool enable_io_uring);
    bool is_io_uring_active() const noexcept { return uring_active_; }
    ssize_t write_at(int fd, const void* buf, size_t len, uint64_t offset);
    ssize_t read_at(int fd, void* buf, size_t len, uint64_t offset);

private:
    void teardown();
    bool uring_active_ = false;
    int  ring_fd_ = -1;
    void* sq_ptr_ = nullptr;
    size_t sq_map_len_ = 0;
    void* sqes_ptr_ = nullptr;
    size_t sqes_map_len_ = 0;
    void* cq_ptr_ = nullptr;
    size_t cq_map_len_ = 0;
    uint32_t* sq_head_ = nullptr;
    uint32_t* sq_tail_ = nullptr;
    uint32_t* sq_ring_mask_ = nullptr;
    uint32_t* sq_array_ = nullptr;
    uint32_t* cq_head_ = nullptr;
    uint32_t* cq_tail_ = nullptr;
    uint32_t* cq_ring_mask_ = nullptr;
    void* cqes_ptr_ = nullptr;
};

struct PageKey {
    uint32_t vm_id;
    uint64_t vaddr;
    bool operator==(const PageKey& o) const noexcept { return vm_id == o.vm_id && vaddr == o.vaddr; }
};

struct PageKeyHash {
    size_t operator()(const PageKey& k) const noexcept {
        return (static_cast<size_t>(k.vm_id) << 32) ^ static_cast<size_t>(k.vaddr >> 12);
    }
};

struct TierRecord {
    uint64_t file_offset;
    uint32_t stored_len;
    uint64_t content_hash; /* Tenant-domain-separated scoped hash */
    uint32_t tenant_id;
    uint8_t  is_zero;
    uint8_t  encrypted;
    uint8_t  deduped;
};

/* Tier-1 L1 Compressed-RAM ZPool shared block (supports same-tenant zero-copy dedup in RAM) */
struct ZPoolBlock {
    std::vector<uint8_t> comp_bytes;
    uint64_t scoped_hash = 0;
    uint64_t raw_hash = 0;
    uint32_t tenant_id = 0;
};

struct EvictOutcome {
    bool zero_skipped = false;
    bool dedup_hit = false;
    bool encrypted = false;
    bool tenant_isolation_block = false;
    size_t compressed_len = 0;
    uint64_t lru_auto_evicted = 0;
    uint64_t l2_spills = 0;
};

struct FaultInOutcome {
    bool zpool_hit = false;
    bool ghost_reentry = false;
    bool scan_bypass = false;
    bool crypto_verified = false;
    bool crypto_failed = false;
};

class ColdTierStore {
public:
    ColdTierStore(std::string backing_path, uint32_t hot_lru_capacity, uint32_t zpool_capacity_pages,
                  bool enable_io_uring, bool enable_encryption, bool enable_cross_vm_dedup,
                  bool enable_persistent_reload, const uint8_t* siv_master_key);
    ~ColdTierStore();

    bool     is_open() const noexcept { return fd_ >= 0; }
    bool     is_io_uring_active() const noexcept { return io_.is_io_uring_active(); }
    bool     is_encryption_active() const noexcept { return enable_encryption_; }
    bool     is_dedup_active() const noexcept { return enable_dedup_; }
    uint32_t key_source() const noexcept { return key_source_; }
    uint64_t reloaded_pages() const noexcept { return reloaded_pages_; }
    uint64_t zpool_pages_resident() const noexcept { return zpool_pages_resident_.load(std::memory_order_relaxed); }
    uint64_t zpool_bytes_used() const noexcept { return zpool_bytes_used_.load(std::memory_order_relaxed); }

    void     set_vm_tenant(uint32_t vm_id, uint32_t tenant_id);
    int      evict_page(uint32_t vm_id, uint64_t vaddr, const uint8_t* page_4k, EvictOutcome& out);
    int      fault_in_page(uint32_t vm_id, uint64_t vaddr, uint8_t* out_page_4k, FaultInOutcome& out);
    uint32_t prefetch_batch(uint32_t vm_id, uint64_t base_vaddr, uint32_t page_count,
                            uint64_t& out_zpool_hits, uint64_t& out_crypto_verified,
                            uint64_t& out_crypto_failed);
    uint32_t flush_zpool(uint64_t& out_l2_spills, uint64_t& out_encrypted);
    int      save_manifest(uint64_t& out_l2_spills, uint64_t& out_encrypted);
    uint64_t compact(uint64_t& out_runs);

private:
    uint32_t get_tenant_locked(uint32_t vm_id) const noexcept;
    int      store_cold_page_locked(const PageKey& key, const uint8_t* page_4k, EvictOutcome& out);
    int      write_l2_nvme_locked(const PageKey& key, uint32_t tenant_id, uint64_t raw_hash,
                                  uint64_t scoped_hash, const uint8_t* page_4k,
                                  const std::vector<uint8_t>* precompressed,
                                  bool& out_dedup_hit, bool& out_encrypted,
                                  bool& out_tenant_block, size_t& out_stored_len);
    int      spill_one_zpool_victim_locked(uint64_t& out_l2_spills, uint64_t& out_encrypted);
    void     erase_from_zpool_locked(const PageKey& key);
    int      read_cold_record_locked(const PageKey& key, const TierRecord& rec,
                                     uint8_t* out_page_4k, bool& out_crypto_verified,
                                     bool& out_crypto_failed);
    void     touch_hot_lru_locked(const PageKey& key, const uint8_t* page_4k, EvictOutcome& out);
    bool     try_reload_manifest_locked();

    std::string backing_path_;
    uint32_t hot_lru_cap_;
    uint32_t zpool_cap_;
    bool enable_encryption_;
    bool enable_dedup_;
    uint8_t siv_key_[32]{};
    uint32_t key_source_ = FP_KEY_SOURCE_NONE;
    int fd_ = -1;
    uint64_t write_offset_ = 0;
    uint64_t tick_ = 0;
    uint64_t reloaded_pages_ = 0;
    IoBackend io_;
    ElasticGhostRing ghost_ring_;
    SwissDedupTable dedup_table_;
    std::mutex mu_;

    /* Per-VM tenant trust-zone map & cross-tenant isolation telemetry map */
    std::unordered_map<uint32_t, uint32_t> vm_tenants_;
    std::unordered_map<uint64_t, uint32_t> raw_hash_first_tenant_;

    /* Tier-2: L2 NVMe index */
    std::unordered_map<PageKey, TierRecord, PageKeyHash> index_;

    /* Tier-1: L1 Compressed-RAM ZPool (LRU + scoped_hash dedup index) */
    std::list<std::pair<PageKey, std::shared_ptr<ZPoolBlock>>> zpool_lru_;
    std::unordered_map<PageKey, std::list<std::pair<PageKey, std::shared_ptr<ZPoolBlock>>>::iterator, PageKeyHash> zpool_map_;
    std::unordered_map<uint64_t, std::weak_ptr<ZPoolBlock>> zpool_dedup_;
    std::atomic<uint64_t> zpool_pages_resident_{0};
    std::atomic<uint64_t> zpool_bytes_used_{0};

    /* Tier-0: Hot-LRU DRAM cache */
    std::list<std::pair<PageKey, std::array<uint8_t, kPageSize>>> hot_lru_;
    std::unordered_map<PageKey, std::list<std::pair<PageKey, std::array<uint8_t, kPageSize>>>::iterator, PageKeyHash> hot_map_;
};

} // namespace faultplane

struct fp_engine {
    faultplane::LockFreePageRing ring;
    faultplane::ColdTierStore    store;
    faultplane::StridePrefetcher prefetcher;
    std::mutex                   pref_mu;
    std::atomic<uint64_t> pages_ingested{0};
    std::atomic<uint64_t> pages_drained{0};
    std::atomic<uint64_t> pages_zero_skipped{0};
    std::atomic<uint64_t> pages_evicted_cold{0};
    std::atomic<uint64_t> pages_faulted_in{0};
    std::atomic<uint64_t> pages_lru_auto_evicted{0};
    std::atomic<uint64_t> compaction_runs{0};
    std::atomic<uint64_t> compaction_bytes_reclaimed{0};
    std::atomic<uint64_t> ring_drops{0};
    std::atomic<uint64_t> raw_bytes_in{0};
    std::atomic<uint64_t> compressed_bytes_out{0};
    std::atomic<uint64_t> drain_time_ns_total{0};
    std::atomic<uint64_t> dedup_hits{0};
    std::atomic<uint64_t> dedup_bytes_saved{0};
    std::atomic<uint64_t> ghost_reentries{0};
    std::atomic<uint64_t> scan_bypasses{0};
    std::atomic<uint64_t> prefetch_predictions{0};
    std::atomic<uint64_t> encrypted_pages_written{0};
    std::atomic<uint64_t> crypto_auth_verified{0};
    std::atomic<uint64_t> crypto_auth_failures{0};
    std::atomic<uint64_t> zpool_hits{0};
    std::atomic<uint64_t> l2_nvme_spills{0};
    std::atomic<uint64_t> tenant_isolation_blocks{0};
    std::atomic<uint64_t> reap_prefetched_pages{0};
    std::atomic<uint64_t> manifest_saves{0};
    uint32_t uffd_available{0};

    fp_engine(uint32_t cap, uint32_t bp_pct, uint32_t hot_lru_cap, uint32_t zpool_cap,
              bool enable_io_uring, bool enable_enc, bool enable_dedup, bool enable_reload,
              const std::string& path, const uint8_t* siv_master_key)
        : ring(cap, bp_pct),
          store(path, hot_lru_cap, zpool_cap, enable_io_uring, enable_enc, enable_dedup, enable_reload, siv_master_key),
          uffd_available(fp_probe_userfaultfd() == 1 ? 1U : 0U) {}
};

#endif /* FAULTPLANE_ENGINE_INTERNAL_HPP */
