#include "engine_internal.hpp"

#include <cstring>

namespace faultplane {

namespace {
uint32_t next_pow2(uint32_t v) noexcept {
    if (v < 16U) return 16U;
    --v;
    v |= v >> 1;
    v |= v >> 2;
    v |= v >> 4;
    v |= v >> 8;
    v |= v >> 16;
    return v + 1U;
}
} // namespace

LockFreePageRing::LockFreePageRing(uint32_t capacity_pages, uint32_t backpressure_pct)
    : cap_(next_pow2(capacity_pages)),
      mask_(cap_ - 1U),
      bp_pct_(backpressure_pct > 100U ? 100U : backpressure_pct),
      slots_(cap_) {}

bool LockFreePageRing::try_push(uint32_t vm_id,
                                uint64_t vaddr,
                                uint32_t fault_type,
                                const uint8_t* page_4k) noexcept {
    const uint64_t tail = tail_.load(std::memory_order_relaxed);
    const uint64_t head = head_.load(std::memory_order_acquire);
    if (tail - head >= cap_) {
        return false;
    }

    RingSlot& slot = slots_[tail & mask_];
    slot.vm_id = vm_id;
    slot.vaddr = vaddr;
    slot.fault_type = fault_type;
    std::memcpy(slot.page, page_4k, kPageSize);

    tail_.store(tail + 1U, std::memory_order_release);
    return true;
}

bool LockFreePageRing::try_pop(RingSlot& out) noexcept {
    const uint64_t head = head_.load(std::memory_order_relaxed);
    const uint64_t tail = tail_.load(std::memory_order_acquire);
    if (head == tail) {
        return false;
    }

    const RingSlot& slot = slots_[head & mask_];
    out.vm_id = slot.vm_id;
    out.vaddr = slot.vaddr;
    out.fault_type = slot.fault_type;
    std::memcpy(out.page, slot.page, kPageSize);

    head_.store(head + 1U, std::memory_order_release);
    return true;
}

uint32_t LockFreePageRing::size() const noexcept {
    const uint64_t tail = tail_.load(std::memory_order_acquire);
    const uint64_t head = head_.load(std::memory_order_acquire);
    return static_cast<uint32_t>(tail >= head ? (tail - head) : 0ULL);
}

uint32_t LockFreePageRing::occupancy_pct() const noexcept {
    return static_cast<uint32_t>((static_cast<uint64_t>(size()) * 100ULL) / cap_);
}

bool LockFreePageRing::backpressure_active() const noexcept {
    return occupancy_pct() >= bp_pct_;
}

} // namespace faultplane
