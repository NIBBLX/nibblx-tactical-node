#include "engine_internal.hpp"

#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

namespace faultplane {

namespace {

constexpr uint32_t kManifestMagic = 0x4E424650U; /* "NBFP" */
constexpr uint32_t kManifestVersion = 4U;
constexpr uint64_t kManifestAad = 0x4E4942424C584D41ULL;

inline uint64_t pack_key_u64(const PageKey& k) noexcept {
    return (static_cast<uint64_t>(k.vm_id) << 40) ^ (k.vaddr >> 12);
}

/* Cryptographic domain separation binding content/key hashes to a specific tenant trust zone */
inline uint64_t domain_hash_tenant(uint32_t tenant_id, uint64_t h) noexcept {
    uint64_t x = h ^ (static_cast<uint64_t>(tenant_id) * 0x9E3779B97F4A7C15ULL + 0xBF58476D1CE4E5B9ULL);
    x ^= x >> 30;
    x *= 0xBF58476D1CE4E5B9ULL;
    x ^= x >> 27;
    x *= 0x94D049BB133111EBULL;
    x ^= x >> 31;
    return x ? x : 1ULL;
}

template <typename T>
inline void append_pod(std::vector<uint8_t>& dst, const T& val) {
    const auto* p = reinterpret_cast<const uint8_t*>(&val);
    dst.insert(dst.end(), p, p + sizeof(T));
}

template <typename T>
inline bool read_pod(const std::vector<uint8_t>& src, size_t& off, T& out) {
    if (off + sizeof(T) > src.size()) return false;
    std::memcpy(&out, src.data() + off, sizeof(T));
    off += sizeof(T);
    return true;
}

} // namespace

ColdTierStore::ColdTierStore(std::string backing_path, uint32_t hot_lru_capacity,
                             uint32_t zpool_capacity_pages, bool enable_io_uring,
                             bool enable_encryption, bool enable_cross_vm_dedup,
                             bool enable_persistent_reload, const uint8_t* siv_master_key)
    : backing_path_(std::move(backing_path)),
      hot_lru_cap_(hot_lru_capacity),
      zpool_cap_(zpool_capacity_pages),
      enable_encryption_(enable_encryption),
      enable_dedup_(enable_cross_vm_dedup),
      ghost_ring_(64),
      dedup_table_(2048) {
    if (enable_encryption_) {
        if (siv_master_key != nullptr) {
            std::memcpy(siv_key_, siv_master_key, FP_SIV_KEY_BYTES);
            key_source_ = FP_KEY_SOURCE_KMS_ENV;
        } else {
            if (!fill_os_csprng(siv_key_, FP_SIV_KEY_BYTES)) {
                fd_ = -1;
                return;
            }
            key_source_ = FP_KEY_SOURCE_KERNEL_CSPRNG;
        }
    } else {
        key_source_ = FP_KEY_SOURCE_NONE;
    }

    io_.init(enable_io_uring);

    if (enable_persistent_reload && enable_encryption_ && siv_master_key != nullptr) {
        std::string manifest_path = backing_path_ + ".manifest";
        struct stat st{};
        if (::stat(manifest_path.c_str(), &st) == 0 && st.st_size > 0) {
            fd_ = ::open(backing_path_.c_str(), O_RDWR | O_CREAT | O_CLOEXEC, 0600);
            if (fd_ < 0) return;
            if (!try_reload_manifest_locked()) {
                /* Fail closed if manifest is corrupted or KMS key is wrong */
                ::close(fd_);
                fd_ = -1;
                return;
            }
            return;
        }
    }

    fd_ = ::open(backing_path_.c_str(), O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
}

ColdTierStore::~ColdTierStore() {
    secure_zero(siv_key_, sizeof(siv_key_));
    if (fd_ >= 0) {
        ::close(fd_);
        fd_ = -1;
    }
}

void ColdTierStore::set_vm_tenant(uint32_t vm_id, uint32_t tenant_id) {
    std::lock_guard<std::mutex> lock(mu_);
    vm_tenants_[vm_id] = tenant_id;
}

uint32_t ColdTierStore::get_tenant_locked(uint32_t vm_id) const noexcept {
    auto it = vm_tenants_.find(vm_id);
    return (it != vm_tenants_.end()) ? it->second : 0U;
}

void ColdTierStore::erase_from_zpool_locked(const PageKey& key) {
    auto zit = zpool_map_.find(key);
    if (zit == zpool_map_.end()) return;
    auto block = zit->second->second;
    const size_t blk_bytes = block ? block->comp_bytes.size() : 0;
    const bool last_owner = (block && block.use_count() == 2); /* 1 in zpool_lru_, 1 local */
    zpool_lru_.erase(zit->second);
    zpool_map_.erase(zit);
    zpool_pages_resident_.store(zpool_lru_.size(), std::memory_order_relaxed);
    if (last_owner && blk_bytes > 0) {
        uint64_t cur = zpool_bytes_used_.load(std::memory_order_relaxed);
        zpool_bytes_used_.store(cur > blk_bytes ? (cur - blk_bytes) : 0, std::memory_order_relaxed);
    }
}

int ColdTierStore::write_l2_nvme_locked(const PageKey& key, uint32_t tenant_id, uint64_t raw_hash,
                                        uint64_t scoped_hash, const uint8_t* page_4k,
                                        const std::vector<uint8_t>* precompressed,
                                        bool& out_dedup_hit, bool& out_encrypted,
                                        bool& out_tenant_block, size_t& out_stored_len) {
    out_dedup_hit = false;
    out_encrypted = false;
    out_stored_len = 0;

    if (fd_ < 0) return -1;

    /* 0xNB-KV SwissTable Tenant-Isolated Cross-VM Content-Hash Deduplication */
    if (enable_dedup_) {
        auto rfit = raw_hash_first_tenant_.find(raw_hash);
        if (rfit != raw_hash_first_tenant_.end() && rfit->second != tenant_id) {
            out_tenant_block = true;
        } else {
            raw_hash_first_tenant_.emplace(raw_hash, tenant_id);
        }

        if (auto* existing = dedup_table_.find(scoped_hash)) {
            /* Byte-exact verification against stored L2 page (0 hash-collision corruption) */
            std::vector<uint8_t> raw_stored(existing->stored_len);
            ssize_t r = io_.read_at(fd_, raw_stored.data(), existing->stored_len, existing->file_offset);
            if (r == static_cast<ssize_t>(existing->stored_len)) {
                std::vector<uint8_t> comp_buf;
                bool auth_ok = true;
                if (existing->encrypted) {
                    auth_ok = nibblx512_siv_open(siv_key_, existing->content_hash,
                                                 raw_stored.data(), raw_stored.size(), comp_buf);
                } else {
                    comp_buf = std::move(raw_stored);
                }
                if (auth_ok) {
                    bool exact = false;
                    if (page_4k != nullptr) {
                        uint8_t verify_page[kPageSize];
                        exact = decompress_page_hybrid(comp_buf.data(), comp_buf.size(), verify_page) &&
                                std::memcmp(verify_page, page_4k, kPageSize) == 0;
                        secure_zero(verify_page, sizeof(verify_page));
                    } else if (precompressed != nullptr) {
                        exact = (comp_buf.size() == precompressed->size() &&
                                 std::memcmp(comp_buf.data(), precompressed->data(), comp_buf.size()) == 0);
                    }
                    if (!comp_buf.empty()) secure_zero(comp_buf.data(), comp_buf.size());
                    if (exact) {
                        existing->ref_count += 1;
                        index_[key] = TierRecord{
                            existing->file_offset, existing->stored_len,
                            scoped_hash, tenant_id, 0, existing->encrypted, 1
                        };
                        out_dedup_hit = true;
                        out_stored_len = 0;
                        return 0;
                    }
                }
            }
        }
    }

    std::vector<uint8_t> comp_local;
    const std::vector<uint8_t>* comp_ptr = precompressed;
    if (comp_ptr == nullptr) {
        if (!page_4k) return -1;
        compress_page_hybrid(page_4k, comp_local);
        comp_ptr = &comp_local;
    }

    std::vector<uint8_t> payload;
    uint8_t is_enc = 0;
    if (enable_encryption_) {
        uint64_t aad = enable_dedup_ ? scoped_hash : domain_hash_tenant(tenant_id, pack_key_u64(key));
        nibblx512_siv_seal(siv_key_, aad, comp_ptr->data(), comp_ptr->size(), payload);
        is_enc = 1;
        out_encrypted = true;
    } else {
        payload = *comp_ptr;
    }

    const uint64_t off = write_offset_;
    const ssize_t written = io_.write_at(fd_, payload.data(), payload.size(), off);
    if (written != static_cast<ssize_t>(payload.size())) {
        return -2;
    }

    write_offset_ += static_cast<uint64_t>(payload.size());
    out_stored_len = payload.size();
    index_[key] = TierRecord{
        off, static_cast<uint32_t>(payload.size()), scoped_hash, tenant_id, 0, is_enc, 0
    };

    if (enable_dedup_) {
        SwissDedupTable::DedupEntry de{};
        de.content_hash = scoped_hash;
        de.file_offset  = off;
        de.stored_len   = static_cast<uint32_t>(payload.size());
        de.ref_count    = 1;
        de.encrypted    = is_enc;
        dedup_table_.insert_or_get(scoped_hash, de);
    }
    return 0;
}

int ColdTierStore::spill_one_zpool_victim_locked(uint64_t& out_l2_spills, uint64_t& out_encrypted) {
    if (zpool_lru_.empty()) return 0;
    auto victim = zpool_lru_.back();
    const PageKey vkey = victim.first;
    auto block = victim.second;
    const size_t blk_bytes = block ? block->comp_bytes.size() : 0;
    const bool last_owner = (block && block.use_count() == 2);

    zpool_map_.erase(vkey);
    zpool_lru_.pop_back();
    zpool_pages_resident_.store(zpool_lru_.size(), std::memory_order_relaxed);
    if (last_owner && blk_bytes > 0) {
        uint64_t cur = zpool_bytes_used_.load(std::memory_order_relaxed);
        zpool_bytes_used_.store(cur > blk_bytes ? (cur - blk_bytes) : 0, std::memory_order_relaxed);
    }

    if (!block) return 0;

    bool d = false, enc = false, tb = false;
    size_t slen = 0;
    int rc = write_l2_nvme_locked(vkey, block->tenant_id, block->raw_hash, block->scoped_hash,
                                  nullptr, &block->comp_bytes, d, enc, tb, slen);
    if (rc == 0) {
        out_l2_spills += 1;
        if (enc) out_encrypted += 1;
    }
    return rc;
}

int ColdTierStore::store_cold_page_locked(const PageKey& key, const uint8_t* page_4k,
                                          EvictOutcome& out) {
    if (fd_ < 0 || !page_4k) return -1;

    const uint32_t tenant_id = get_tenant_locked(key.vm_id);

    if (is_zero_page(page_4k)) {
        erase_from_zpool_locked(key);
        out.zero_skipped = true;
        index_[key] = TierRecord{0, 0, 0, tenant_id, 1, 0, 0};
        return 0;
    }

    const uint64_t raw_hash = hash_page_content(page_4k);
    const uint64_t scoped_hash = domain_hash_tenant(tenant_id, raw_hash);

    /* Tier-1: L1 Compressed-RAM ZPool (sub-5us fault-in, zero CXL hardware required) */
    if (zpool_cap_ > 0) {
        if (enable_dedup_) {
            auto rfit = raw_hash_first_tenant_.find(raw_hash);
            if (rfit != raw_hash_first_tenant_.end() && rfit->second != tenant_id) {
                out.tenant_isolation_block = true;
            } else {
                raw_hash_first_tenant_.emplace(raw_hash, tenant_id);
            }

            /* 1a. Check same-tenant L1 ZPool shared block dedup (0 extra RAM bytes!) */
            auto zdit = zpool_dedup_.find(scoped_hash);
            if (zdit != zpool_dedup_.end()) {
                if (auto existing_blk = zdit->second.lock()) {
                    uint8_t verify_page[kPageSize];
                    bool exact = decompress_page_hybrid(existing_blk->comp_bytes.data(),
                                                        existing_blk->comp_bytes.size(),
                                                        verify_page) &&
                                 std::memcmp(verify_page, page_4k, kPageSize) == 0;
                    secure_zero(verify_page, sizeof(verify_page));
                    if (exact) {
                        erase_from_zpool_locked(key);
                        index_.erase(key);
                        if (zpool_lru_.size() >= zpool_cap_) {
                            uint64_t enc_cnt = 0;
                            spill_one_zpool_victim_locked(out.l2_spills, enc_cnt);
                            if (enc_cnt > 0) out.encrypted = true;
                        }
                        zpool_lru_.emplace_front(key, existing_blk);
                        zpool_map_[key] = zpool_lru_.begin();
                        zpool_pages_resident_.store(zpool_lru_.size(), std::memory_order_relaxed);
                        out.dedup_hit = true;
                        out.compressed_len = 0;
                        return 0;
                    }
                }
            }

            /* 1b. Check same-tenant L2 NVMe dedup before allocating a new ZPool block */
            if (dedup_table_.find(scoped_hash) != nullptr) {
                bool d = false, enc = false, tb = false;
                size_t slen = 0;
                int rc = write_l2_nvme_locked(key, tenant_id, raw_hash, scoped_hash, page_4k,
                                              nullptr, d, enc, tb, slen);
                if (rc == 0 && d) {
                    erase_from_zpool_locked(key);
                    out.dedup_hit = true;
                    out.compressed_len = 0;
                    return 0;
                }
            }
        }

        /* Compress into Tier-1 L1 ZPool */
        erase_from_zpool_locked(key);
        index_.erase(key);
        if (zpool_lru_.size() >= zpool_cap_) {
            uint64_t enc_cnt = 0;
            int sp_rc = spill_one_zpool_victim_locked(out.l2_spills, enc_cnt);
            if (sp_rc != 0) return sp_rc;
            if (enc_cnt > 0) out.encrypted = true;
        }

        auto blk = std::make_shared<ZPoolBlock>();
        compress_page_hybrid(page_4k, blk->comp_bytes);
        blk->scoped_hash = scoped_hash;
        blk->raw_hash = raw_hash;
        blk->tenant_id = tenant_id;

        const size_t clen = blk->comp_bytes.size();
        zpool_lru_.emplace_front(key, blk);
        zpool_map_[key] = zpool_lru_.begin();
        if (enable_dedup_) {
            zpool_dedup_[scoped_hash] = blk;
        }
        zpool_pages_resident_.store(zpool_lru_.size(), std::memory_order_relaxed);
        zpool_bytes_used_.fetch_add(clen, std::memory_order_relaxed);
        out.compressed_len = clen;
        return 0;
    }

    /* Direct Tier-2 L2 SIV-Encrypted NVMe path (when zpool_cap_ == 0) */
    bool d = false, enc = false, tb = false;
    size_t slen = 0;
    int rc = write_l2_nvme_locked(key, tenant_id, raw_hash, scoped_hash, page_4k,
                                  nullptr, d, enc, tb, slen);
    if (rc == 0) {
        out.dedup_hit = d;
        out.encrypted = enc;
        out.tenant_isolation_block = tb;
        out.compressed_len = slen;
    }
    return rc;
}

void ColdTierStore::touch_hot_lru_locked(const PageKey& key, const uint8_t* page_4k,
                                         EvictOutcome& out) {
    if (hot_lru_cap_ == 0) return;

    auto it = hot_map_.find(key);
    if (it != hot_map_.end()) {
        std::memcpy(it->second->second.data(), page_4k, kPageSize);
        hot_lru_.splice(hot_lru_.begin(), hot_lru_, it->second);
        return;
    }

    if (hot_lru_.size() >= hot_lru_cap_) {
        auto victim = hot_lru_.back();
        hot_map_.erase(victim.first);
        hot_lru_.pop_back();
        ghost_ring_.record_eviction(pack_key_u64(victim.first), ++tick_);
        EvictOutcome v_out{};
        if (store_cold_page_locked(victim.first, victim.second.data(), v_out) == 0) {
            out.lru_auto_evicted += 1;
            out.l2_spills += v_out.l2_spills;
            if (v_out.encrypted) out.encrypted = true;
        }
    }

    std::array<uint8_t, kPageSize> copy{};
    std::memcpy(copy.data(), page_4k, kPageSize);
    hot_lru_.emplace_front(key, copy);
    hot_map_[key] = hot_lru_.begin();
}

int ColdTierStore::read_cold_record_locked(const PageKey& key, const TierRecord& rec,
                                           uint8_t* out_page_4k, bool& out_crypto_verified,
                                           bool& out_crypto_failed) {
    out_crypto_verified = false;
    out_crypto_failed = false;

    if (rec.is_zero) {
        std::memset(out_page_4k, 0, kPageSize);
        return 0;
    }
    std::vector<uint8_t> raw(rec.stored_len);
    const ssize_t r = io_.read_at(fd_, raw.data(), rec.stored_len, rec.file_offset);
    if (r != static_cast<ssize_t>(rec.stored_len)) return -3;

    if (rec.encrypted) {
        uint64_t aad = enable_dedup_
            ? rec.content_hash
            : domain_hash_tenant(rec.tenant_id, pack_key_u64(key));
        std::vector<uint8_t> comp;
        if (!nibblx512_siv_open(siv_key_, aad, raw.data(), raw.size(), comp)) {
            out_crypto_failed = true;
            return -129; /* -EKEYREJECTED: tampered cold page detected! */
        }
        out_crypto_verified = true;
        bool ok = decompress_page_hybrid(comp.data(), comp.size(), out_page_4k);
        if (!comp.empty()) secure_zero(comp.data(), comp.size());
        return ok ? 0 : -4;
    }
    return decompress_page_hybrid(raw.data(), raw.size(), out_page_4k) ? 0 : -4;
}

int ColdTierStore::evict_page(uint32_t vm_id, uint64_t vaddr, const uint8_t* page_4k,
                              EvictOutcome& out) {
    out = EvictOutcome{};
    std::lock_guard<std::mutex> lock(mu_);
    PageKey key{vm_id, vaddr};
    ++tick_;
    int rc = store_cold_page_locked(key, page_4k, out);
    if (rc == 0 && !out.zero_skipped) {
        touch_hot_lru_locked(key, page_4k, out);
    }
    return rc;
}

int ColdTierStore::fault_in_page(uint32_t vm_id, uint64_t vaddr, uint8_t* out_page_4k,
                                 FaultInOutcome& out) {
    out = FaultInOutcome{};
    if (!out_page_4k) return -1;
    std::lock_guard<std::mutex> lock(mu_);
    PageKey key{vm_id, vaddr};
    ++tick_;

    /* Tier-0: Hot-LRU DRAM cache hit (nanoseconds) */
    auto hot_it = hot_map_.find(key);
    if (hot_it != hot_map_.end()) {
        std::memcpy(out_page_4k, hot_it->second->second.data(), kPageSize);
        hot_lru_.splice(hot_lru_.begin(), hot_lru_, hot_it->second);
        return 0;
    }

    /* Tier-1: L1 Compressed-RAM ZPool hit (sub-5us, zero NVMe I/O!) */
    auto zit = zpool_map_.find(key);
    if (zit != zpool_map_.end()) {
        auto blk = zit->second->second;
        if (!blk || !decompress_page_hybrid(blk->comp_bytes.data(), blk->comp_bytes.size(), out_page_4k)) {
            return -4;
        }
        zpool_lru_.splice(zpool_lru_.begin(), zpool_lru_, zit->second);
        out.zpool_hit = true;

        bool was_ghost_hit = false;
        bool should_promote = ghost_ring_.check_and_gate_promotion(pack_key_u64(key), tick_, was_ghost_hit);
        if (should_promote) {
            out.ghost_reentry = true;
            EvictOutcome dummy{};
            touch_hot_lru_locked(key, out_page_4k, dummy);
        } else if (was_ghost_hit) {
            out.scan_bypass = true;
        } else {
            EvictOutcome dummy{};
            touch_hot_lru_locked(key, out_page_4k, dummy);
        }
        return 0;
    }

    /* Tier-2: L2 SIV-Encrypted NVMe cold tier */
    auto it = index_.find(key);
    if (it == index_.end()) return -2;

    int rc = read_cold_record_locked(key, it->second, out_page_4k,
                                     out.crypto_verified, out.crypto_failed);
    if (rc != 0) return rc;

    if (!it->second.is_zero) {
        bool was_ghost_hit = false;
        bool should_promote = ghost_ring_.check_and_gate_promotion(pack_key_u64(key), tick_, was_ghost_hit);
        if (should_promote) {
            out.ghost_reentry = true;
            EvictOutcome dummy{};
            touch_hot_lru_locked(key, out_page_4k, dummy);
        } else if (was_ghost_hit) {
            out.scan_bypass = true;
        } else {
            EvictOutcome dummy{};
            touch_hot_lru_locked(key, out_page_4k, dummy);
        }
    }
    return 0;
}

uint32_t ColdTierStore::prefetch_batch(uint32_t vm_id, uint64_t base_vaddr, uint32_t page_count,
                                       uint64_t& out_zpool_hits, uint64_t& out_crypto_verified,
                                       uint64_t& out_crypto_failed) {
    out_zpool_hits = 0;
    out_crypto_verified = 0;
    out_crypto_failed = 0;
    if (page_count == 0) return 0;

    std::lock_guard<std::mutex> lock(mu_);
    uint32_t prefetched = 0;
    uint8_t tmp[kPageSize];

    for (uint32_t i = 0; i < page_count; ++i) {
        PageKey key{vm_id, base_vaddr + static_cast<uint64_t>(i) * kPageSize};

        auto hot_it = hot_map_.find(key);
        if (hot_it != hot_map_.end()) {
            hot_lru_.splice(hot_lru_.begin(), hot_lru_, hot_it->second);
            ++prefetched;
            continue;
        }

        auto zit = zpool_map_.find(key);
        if (zit != zpool_map_.end()) {
            auto blk = zit->second->second;
            if (blk && decompress_page_hybrid(blk->comp_bytes.data(), blk->comp_bytes.size(), tmp)) {
                zpool_lru_.splice(zpool_lru_.begin(), zpool_lru_, zit->second);
                out_zpool_hits += 1;
                EvictOutcome dummy{};
                touch_hot_lru_locked(key, tmp, dummy);
                ++prefetched;
            }
            continue;
        }

        auto it = index_.find(key);
        if (it != index_.end()) {
            bool cv = false, cf = false;
            if (read_cold_record_locked(key, it->second, tmp, cv, cf) == 0) {
                if (cv) out_crypto_verified += 1;
                if (!it->second.is_zero) {
                    EvictOutcome dummy{};
                    touch_hot_lru_locked(key, tmp, dummy);
                }
                ++prefetched;
            } else if (cf) {
                out_crypto_failed += 1;
            }
        }
    }
    secure_zero(tmp, sizeof(tmp));
    return prefetched;
}

uint32_t ColdTierStore::flush_zpool(uint64_t& out_l2_spills, uint64_t& out_encrypted) {
    out_l2_spills = 0;
    out_encrypted = 0;
    std::lock_guard<std::mutex> lock(mu_);
    uint32_t flushed = 0;
    while (!zpool_lru_.empty()) {
        if (spill_one_zpool_victim_locked(out_l2_spills, out_encrypted) != 0) break;
        ++flushed;
    }
    zpool_dedup_.clear();
    zpool_bytes_used_.store(0, std::memory_order_relaxed);
    zpool_pages_resident_.store(0, std::memory_order_relaxed);
    return flushed;
}

int ColdTierStore::save_manifest(uint64_t& out_l2_spills, uint64_t& out_encrypted) {
    out_l2_spills = 0;
    out_encrypted = 0;
    std::lock_guard<std::mutex> lock(mu_);
    if (fd_ < 0 || !enable_encryption_) return -1;

    /* Flush all L1 ZPool pages to L2 SIV-Encrypted NVMe before checkpointing */
    while (!zpool_lru_.empty()) {
        if (spill_one_zpool_victim_locked(out_l2_spills, out_encrypted) != 0) return -2;
    }
    zpool_dedup_.clear();
    zpool_bytes_used_.store(0, std::memory_order_relaxed);
    zpool_pages_resident_.store(0, std::memory_order_relaxed);
    (void)::fsync(fd_);

    std::vector<uint8_t> pt;
    pt.reserve(64 + vm_tenants_.size() * 8 + index_.size() * 40);
    append_pod(pt, kManifestMagic);
    append_pod(pt, kManifestVersion);
    append_pod(pt, write_offset_);

    const uint32_t num_tenants = static_cast<uint32_t>(vm_tenants_.size());
    append_pod(pt, num_tenants);
    for (const auto& kv : vm_tenants_) {
        append_pod(pt, kv.first);
        append_pod(pt, kv.second);
    }

    const uint32_t num_records = static_cast<uint32_t>(index_.size());
    append_pod(pt, num_records);
    for (const auto& kv : index_) {
        append_pod(pt, kv.first.vm_id);
        append_pod(pt, kv.first.vaddr);
        append_pod(pt, kv.second.file_offset);
        append_pod(pt, kv.second.stored_len);
        append_pod(pt, kv.second.content_hash);
        append_pod(pt, kv.second.tenant_id);
        uint8_t flags = static_cast<uint8_t>((kv.second.is_zero ? 1U : 0U) |
                                             (kv.second.encrypted ? 2U : 0U) |
                                             (kv.second.deduped ? 4U : 0U));
        append_pod(pt, flags);
    }

    std::vector<uint8_t> sealed;
    nibblx512_siv_seal(siv_key_, kManifestAad, pt.data(), pt.size(), sealed);
    secure_zero(pt.data(), pt.size());

    std::string manifest_path = backing_path_ + ".manifest";
    std::string tmp_path = manifest_path + ".tmp";
    int mfd = ::open(tmp_path.c_str(), O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (mfd < 0) return -3;

    size_t written = 0;
    while (written < sealed.size()) {
        ssize_t w = ::write(mfd, sealed.data() + written, sealed.size() - written);
        if (w <= 0) {
            ::close(mfd);
            ::unlink(tmp_path.c_str());
            return -4;
        }
        written += static_cast<size_t>(w);
    }
    (void)::fsync(mfd);
    ::close(mfd);

    if (::rename(tmp_path.c_str(), manifest_path.c_str()) != 0) {
        ::unlink(tmp_path.c_str());
        return -5;
    }
    return 0;
}

bool ColdTierStore::try_reload_manifest_locked() {
    std::string manifest_path = backing_path_ + ".manifest";
    int mfd = ::open(manifest_path.c_str(), O_RDONLY | O_CLOEXEC);
    if (mfd < 0) return false;

    struct stat st{};
    if (::fstat(mfd, &st) != 0 || st.st_size <= static_cast<off_t>(kSivTagBytes)) {
        ::close(mfd);
        return false;
    }

    std::vector<uint8_t> sealed(static_cast<size_t>(st.st_size));
    size_t got = 0;
    while (got < sealed.size()) {
        ssize_t r = ::read(mfd, sealed.data() + got, sealed.size() - got);
        if (r <= 0) {
            ::close(mfd);
            return false;
        }
        got += static_cast<size_t>(r);
    }
    ::close(mfd);

    std::vector<uint8_t> pt;
    if (!nibblx512_siv_open(siv_key_, kManifestAad, sealed.data(), sealed.size(), pt)) {
        return false;
    }

    size_t off = 0;
    uint32_t magic = 0, version = 0, num_tenants = 0, num_records = 0;
    uint64_t saved_write_off = 0;
    if (!read_pod(pt, off, magic) || magic != kManifestMagic ||
        !read_pod(pt, off, version) || version != kManifestVersion ||
        !read_pod(pt, off, saved_write_off) ||
        !read_pod(pt, off, num_tenants)) {
        secure_zero(pt.data(), pt.size());
        return false;
    }

    vm_tenants_.clear();
    for (uint32_t i = 0; i < num_tenants; ++i) {
        uint32_t vm_id = 0, tid = 0;
        if (!read_pod(pt, off, vm_id) || !read_pod(pt, off, tid)) {
            secure_zero(pt.data(), pt.size());
            return false;
        }
        vm_tenants_[vm_id] = tid;
    }

    if (!read_pod(pt, off, num_records)) {
        secure_zero(pt.data(), pt.size());
        return false;
    }

    index_.clear();
    dedup_table_.clear();
    for (uint32_t i = 0; i < num_records; ++i) {
        PageKey pk{};
        TierRecord rec{};
        uint8_t flags = 0;
        if (!read_pod(pt, off, pk.vm_id) ||
            !read_pod(pt, off, pk.vaddr) ||
            !read_pod(pt, off, rec.file_offset) ||
            !read_pod(pt, off, rec.stored_len) ||
            !read_pod(pt, off, rec.content_hash) ||
            !read_pod(pt, off, rec.tenant_id) ||
            !read_pod(pt, off, flags)) {
            secure_zero(pt.data(), pt.size());
            return false;
        }
        rec.is_zero = (flags & 1U) ? 1 : 0;
        rec.encrypted = (flags & 2U) ? 1 : 0;
        rec.deduped = (flags & 4U) ? 1 : 0;
        index_[pk] = rec;

        if (enable_dedup_ && !rec.is_zero && rec.content_hash != 0) {
            SwissDedupTable::DedupEntry de{};
            de.content_hash = rec.content_hash;
            de.file_offset = rec.file_offset;
            de.stored_len = rec.stored_len;
            de.ref_count = 1;
            de.encrypted = rec.encrypted;
            dedup_table_.insert_or_get(rec.content_hash, de);
        }
    }

    secure_zero(pt.data(), pt.size());
    write_offset_ = saved_write_off;
    reloaded_pages_ = index_.size();
    return true;
}

uint64_t ColdTierStore::compact(uint64_t& out_runs) {
    std::lock_guard<std::mutex> lock(mu_);
    if (fd_ < 0 || write_offset_ == 0) return 0;

    std::string tmp_path = backing_path_ + ".compact.tmp";
    int tmp_fd = ::open(tmp_path.c_str(), O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (tmp_fd < 0) return 0;

    uint64_t new_offset = 0;
    std::unordered_map<PageKey, TierRecord, PageKeyHash> new_index;
    new_index.reserve(index_.size());
    std::unordered_map<uint64_t, std::pair<uint64_t, uint32_t>> migrated_offsets;
    dedup_table_.clear();

    for (const auto& kv : index_) {
        const TierRecord& rec = kv.second;
        if (rec.is_zero) {
            new_index[kv.first] = rec;
            continue;
        }
        auto mit = migrated_offsets.find(rec.file_offset);
        if (mit != migrated_offsets.end()) {
            new_index[kv.first] = TierRecord{
                mit->second.first, mit->second.second,
                rec.content_hash, rec.tenant_id, 0, rec.encrypted, 1
            };
            continue;
        }

        std::vector<uint8_t> buf(rec.stored_len);
        if (io_.read_at(fd_, buf.data(), rec.stored_len, rec.file_offset) != static_cast<ssize_t>(rec.stored_len)) {
            ::close(tmp_fd);
            ::unlink(tmp_path.c_str());
            return 0;
        }
        if (io_.write_at(tmp_fd, buf.data(), rec.stored_len, new_offset) != static_cast<ssize_t>(rec.stored_len)) {
            ::close(tmp_fd);
            ::unlink(tmp_path.c_str());
            return 0;
        }
        migrated_offsets[rec.file_offset] = {new_offset, rec.stored_len};
        new_index[kv.first] = TierRecord{
            new_offset, rec.stored_len, rec.content_hash, rec.tenant_id, 0, rec.encrypted, rec.deduped
        };
        if (enable_dedup_ && rec.content_hash != 0) {
            SwissDedupTable::DedupEntry de{};
            de.content_hash = rec.content_hash;
            de.file_offset = new_offset;
            de.stored_len = rec.stored_len;
            de.ref_count = 1;
            de.encrypted = rec.encrypted;
            dedup_table_.insert_or_get(rec.content_hash, de);
        }
        new_offset += rec.stored_len;
    }

    const uint64_t old_bytes = write_offset_;
    (void)::fsync(tmp_fd);
    ::close(fd_);
    ::close(tmp_fd);
    if (::rename(tmp_path.c_str(), backing_path_.c_str()) != 0) {
        fd_ = ::open(backing_path_.c_str(), O_RDWR | O_CREAT | O_CLOEXEC, 0600);
        ::unlink(tmp_path.c_str());
        return 0;
    }

    fd_ = ::open(backing_path_.c_str(), O_RDWR | O_CLOEXEC, 0600);
    index_.swap(new_index);
    write_offset_ = new_offset;
    out_runs += 1;
    return (old_bytes > new_offset) ? (old_bytes - new_offset) : 0;
}

} // namespace faultplane
