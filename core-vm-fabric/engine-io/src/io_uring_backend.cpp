#include "engine_internal.hpp"

#include <linux/io_uring.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <atomic>
#include <cstring>

namespace faultplane {

namespace {
inline int sys_io_uring_setup(uint32_t entries, struct io_uring_params* p) {
    return static_cast<int>(::syscall(__NR_io_uring_setup, entries, p));
}
inline int sys_io_uring_enter(int fd, uint32_t to_submit, uint32_t min_complete, uint32_t flags) {
    return static_cast<int>(::syscall(__NR_io_uring_enter, fd, to_submit, min_complete, flags, nullptr, 0));
}
} // namespace

IoBackend::IoBackend() = default;

IoBackend::~IoBackend() {
    teardown();
}

void IoBackend::teardown() {
    if (sqes_ptr_) {
        ::munmap(sqes_ptr_, sqes_map_len_);
        sqes_ptr_ = nullptr;
    }
    if (cq_ptr_ && cq_ptr_ != sq_ptr_) {
        ::munmap(cq_ptr_, cq_map_len_);
    }
    cq_ptr_ = nullptr;
    if (sq_ptr_) {
        ::munmap(sq_ptr_, sq_map_len_);
        sq_ptr_ = nullptr;
    }
    if (ring_fd_ >= 0) {
        ::close(ring_fd_);
        ring_fd_ = -1;
    }
    uring_active_ = false;
}

bool IoBackend::init(bool enable_io_uring) {
    teardown();
    if (!enable_io_uring) return false;

    struct io_uring_params p{};
    int fd = sys_io_uring_setup(32, &p);
    if (fd < 0) {
        return false;
    }

    size_t sring_sz = p.sq_off.array + p.sq_entries * sizeof(uint32_t);
    size_t cring_sz = p.cq_off.cqes + p.cq_entries * sizeof(struct io_uring_cqe);
    const bool single_mmap = (p.features & IORING_FEAT_SINGLE_MMAP) != 0;
    if (single_mmap) {
        if (cring_sz > sring_sz) sring_sz = cring_sz;
        cring_sz = sring_sz;
    }

    void* sq_ptr = ::mmap(nullptr, sring_sz, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE, fd, IORING_OFF_SQ_RING);
    if (sq_ptr == MAP_FAILED) {
        ::close(fd);
        return false;
    }

    void* cq_ptr = sq_ptr;
    if (!single_mmap) {
        cq_ptr = ::mmap(nullptr, cring_sz, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE, fd, IORING_OFF_CQ_RING);
        if (cq_ptr == MAP_FAILED) {
            ::munmap(sq_ptr, sring_sz);
            ::close(fd);
            return false;
        }
    }

    size_t sqes_sz = p.sq_entries * sizeof(struct io_uring_sqe);
    void* sqes = ::mmap(nullptr, sqes_sz, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE, fd, IORING_OFF_SQES);
    if (sqes == MAP_FAILED) {
        if (!single_mmap) ::munmap(cq_ptr, cring_sz);
        ::munmap(sq_ptr, sring_sz);
        ::close(fd);
        return false;
    }

    auto* sq_base = static_cast<uint8_t*>(sq_ptr);
    auto* cq_base = static_cast<uint8_t*>(cq_ptr);

    ring_fd_      = fd;
    sq_ptr_       = sq_ptr;
    sq_map_len_   = sring_sz;
    cq_ptr_       = cq_ptr;
    cq_map_len_   = cring_sz;
    sqes_ptr_     = sqes;
    sqes_map_len_ = sqes_sz;

    sq_head_      = reinterpret_cast<uint32_t*>(sq_base + p.sq_off.head);
    sq_tail_      = reinterpret_cast<uint32_t*>(sq_base + p.sq_off.tail);
    sq_ring_mask_ = reinterpret_cast<uint32_t*>(sq_base + p.sq_off.ring_mask);
    sq_array_     = reinterpret_cast<uint32_t*>(sq_base + p.sq_off.array);

    cq_head_      = reinterpret_cast<uint32_t*>(cq_base + p.cq_off.head);
    cq_tail_      = reinterpret_cast<uint32_t*>(cq_base + p.cq_off.tail);
    cq_ring_mask_ = reinterpret_cast<uint32_t*>(cq_base + p.cq_off.ring_mask);
    cqes_ptr_     = cq_base + p.cq_off.cqes;

    uring_active_ = true;
    return true;
}

ssize_t IoBackend::write_at(int fd, const void* buf, size_t len, uint64_t offset) {
    if (uring_active_ && len <= 1048576U) {
        auto* sq_tail_atom = reinterpret_cast<std::atomic<uint32_t>*>(sq_tail_);
        uint32_t tail  = sq_tail_atom->load(std::memory_order_relaxed);
        uint32_t index = tail & (*sq_ring_mask_);

        auto* sqes = static_cast<struct io_uring_sqe*>(sqes_ptr_);
        struct io_uring_sqe& sqe = sqes[index];
        std::memset(&sqe, 0, sizeof(sqe));
        sqe.opcode    = IORING_OP_WRITE;
        sqe.fd        = fd;
        sqe.off       = offset;
        sqe.addr      = reinterpret_cast<uint64_t>(buf);
        sqe.len       = static_cast<uint32_t>(len);
        sqe.user_data = 0xFA017ULL;

        sq_array_[index] = index;
        sq_tail_atom->store(tail + 1U, std::memory_order_release);

        if (sys_io_uring_enter(ring_fd_, 1, 1, IORING_ENTER_GETEVENTS) >= 0) {
            auto* cq_head_atom = reinterpret_cast<std::atomic<uint32_t>*>(cq_head_);
            auto* cq_tail_atom = reinterpret_cast<std::atomic<uint32_t>*>(cq_tail_);
            uint32_t head = cq_head_atom->load(std::memory_order_relaxed);
            if (head != cq_tail_atom->load(std::memory_order_acquire)) {
                auto* cqes = static_cast<struct io_uring_cqe*>(cqes_ptr_);
                int32_t res = cqes[head & (*cq_ring_mask_)].res;
                cq_head_atom->store(head + 1U, std::memory_order_release);
                if (res == static_cast<int32_t>(len)) {
                    return static_cast<ssize_t>(res);
                }
            }
        }
    }

    const auto* p = static_cast<const uint8_t*>(buf);
    size_t written = 0;
    while (written < len) {
        ssize_t n = ::pwrite(fd, p + written, len - written, static_cast<off_t>(offset + written));
        if (n <= 0) return -1;
        written += static_cast<size_t>(n);
    }
    return static_cast<ssize_t>(written);
}

ssize_t IoBackend::read_at(int fd, void* buf, size_t len, uint64_t offset) {
    if (uring_active_ && len <= 1048576U) {
        auto* sq_tail_atom = reinterpret_cast<std::atomic<uint32_t>*>(sq_tail_);
        uint32_t tail  = sq_tail_atom->load(std::memory_order_relaxed);
        uint32_t index = tail & (*sq_ring_mask_);

        auto* sqes = static_cast<struct io_uring_sqe*>(sqes_ptr_);
        struct io_uring_sqe& sqe = sqes[index];
        std::memset(&sqe, 0, sizeof(sqe));
        sqe.opcode    = IORING_OP_READ;
        sqe.fd        = fd;
        sqe.off       = offset;
        sqe.addr      = reinterpret_cast<uint64_t>(buf);
        sqe.len       = static_cast<uint32_t>(len);
        sqe.user_data = 0xFA018ULL;

        sq_array_[index] = index;
        sq_tail_atom->store(tail + 1U, std::memory_order_release);

        if (sys_io_uring_enter(ring_fd_, 1, 1, IORING_ENTER_GETEVENTS) >= 0) {
            auto* cq_head_atom = reinterpret_cast<std::atomic<uint32_t>*>(cq_head_);
            auto* cq_tail_atom = reinterpret_cast<std::atomic<uint32_t>*>(cq_tail_);
            uint32_t head = cq_head_atom->load(std::memory_order_relaxed);
            if (head != cq_tail_atom->load(std::memory_order_acquire)) {
                auto* cqes = static_cast<struct io_uring_cqe*>(cqes_ptr_);
                int32_t res = cqes[head & (*cq_ring_mask_)].res;
                cq_head_atom->store(head + 1U, std::memory_order_release);
                if (res == static_cast<int32_t>(len)) {
                    return static_cast<ssize_t>(res);
                }
            }
        }
    }

    auto* p = static_cast<uint8_t*>(buf);
    size_t got = 0;
    while (got < len) {
        ssize_t n = ::pread(fd, p + got, len - got, static_cast<off_t>(offset + got));
        if (n <= 0) return -1;
        got += static_cast<size_t>(n);
    }
    return static_cast<ssize_t>(got);
}

} // namespace faultplane
