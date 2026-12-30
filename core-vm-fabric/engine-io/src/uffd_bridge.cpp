#include "faultplane_engine.h"

#include <fcntl.h>
#include <linux/userfaultfd.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <unistd.h>

#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <thread>

namespace {

bool extract_u64_field(const std::string& obj, const char* key, uint64_t& out) {
    std::string needle = std::string("\"") + key + "\"";
    size_t pos = obj.find(needle);
    if (pos == std::string::npos) return false;
    pos = obj.find(':', pos + needle.size());
    if (pos == std::string::npos) return false;
    ++pos;
    while (pos < obj.size() && (obj[pos] == ' ' || obj[pos] == '\t')) ++pos;
    if (pos >= obj.size() || obj[pos] < '0' || obj[pos] > '9') return false;
    char* end = nullptr;
    out = std::strtoull(obj.c_str() + pos, &end, 10);
    return end != (obj.c_str() + pos);
}

} // namespace

extern "C" {

int fp_probe_userfaultfd(void) {
    long fd = ::syscall(__NR_userfaultfd, O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) return 0;

    struct uffdio_api api{};
    api.api = UFFD_API;
    api.features = 0;
    int ok = (::ioctl(static_cast<int>(fd), UFFDIO_API, &api) == 0) ? 1 : 0;
    ::close(static_cast<int>(fd));
    return ok;
}

/*
 * Parses Firecracker UDS memory-mapping JSON payload:
 * [{"base_host_virt_addr":140000000,"size":134217728,"offset":0,"page_size_kib":4}, ...]
 */
int fp_parse_firecracker_regions_json(const char* json,
                                      fp_fc_region_t* out_regions,
                                      uint32_t max_regions) {
    if (!json || !out_regions || max_regions == 0) return -1;
    std::string s(json);
    uint32_t count = 0;
    size_t pos = 0;

    while (count < max_regions) {
        size_t l = s.find('{', pos);
        if (l == std::string::npos) break;
        size_t r = s.find('}', l);
        if (r == std::string::npos) return -2;

        std::string obj = s.substr(l, r - l + 1);
        uint64_t base = 0, sz = 0, off = 0, psz = 4;
        if (!extract_u64_field(obj, "base_host_virt_addr", base) ||
            !extract_u64_field(obj, "size", sz)) {
            return -3;
        }
        (void)extract_u64_field(obj, "offset", off);
        (void)extract_u64_field(obj, "page_size_kib", psz);

        out_regions[count].base_host_virt_addr = base;
        out_regions[count].size_bytes          = sz;
        out_regions[count].file_offset         = off;
        out_regions[count].page_size_kib       = static_cast<uint32_t>(psz);
        ++count;
        pos = r + 1;
    }
    return static_cast<int>(count);
}

/*
 * Real AF_UNIX + SCM_RIGHTS file-descriptor passing & JSON handshake self-test
 * matching Firecracker's exact UDS snapshot-resume protocol.
 */
int fp_test_firecracker_uds_scm_rights(const char* uds_path) {
    if (!uds_path) return -1;
    ::unlink(uds_path);

    int srv = ::socket(AF_UNIX, SOCK_STREAM, 0);
    if (srv < 0) return -2;

    struct sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    if (std::strlen(uds_path) >= sizeof(addr.sun_path)) {
        ::close(srv);
        return -3;
    }
    std::strncpy(addr.sun_path, uds_path, sizeof(addr.sun_path) - 1);

    if (::bind(srv, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) < 0 ||
        ::listen(srv, 1) < 0) {
        ::close(srv);
        return -4;
    }

    int client_rc = 0;
    std::thread mock_firecracker([&]() {
        int cli = ::socket(AF_UNIX, SOCK_STREAM, 0);
        if (cli < 0) { client_rc = -10; return; }
        if (::connect(cli, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) < 0) {
            ::close(cli);
            client_rc = -11;
            return;
        }

        int pipefds[2]{-1, -1};
        if (::pipe(pipefds) < 0) {
            ::close(cli);
            client_rc = -12;
            return;
        }

        const char* payload =
            "[{\"base_host_virt_addr\":140737488355328,\"size\":67108864,\"offset\":0,\"page_size_kib\":4}]";
        struct iovec iov{};
        iov.iov_base = const_cast<char*>(payload);
        iov.iov_len  = std::strlen(payload);

        alignas(struct cmsghdr) char cbuf[CMSG_SPACE(sizeof(int))]{};
        struct msghdr msg{};
        msg.msg_iov        = &iov;
        msg.msg_iovlen     = 1;
        msg.msg_control    = cbuf;
        msg.msg_controllen = sizeof(cbuf);

        struct cmsghdr* cmsg = CMSG_FIRSTHDR(&msg);
        cmsg->cmsg_level = SOL_SOCKET;
        cmsg->cmsg_type  = SCM_RIGHTS;
        cmsg->cmsg_len   = CMSG_LEN(sizeof(int));
        std::memcpy(CMSG_DATA(cmsg), &pipefds[0], sizeof(int));

        if (::sendmsg(cli, &msg, 0) < 0) client_rc = -13;
        ::close(pipefds[0]);
        ::close(pipefds[1]);
        ::close(cli);
    });

    int conn = ::accept(srv, nullptr, nullptr);
    int srv_rc = 0;
    if (conn < 0) {
        srv_rc = -5;
    } else {
        char buf[512]{};
        struct iovec iov{buf, sizeof(buf) - 1};
        alignas(struct cmsghdr) char cbuf[CMSG_SPACE(sizeof(int))]{};
        struct msghdr msg{};
        msg.msg_iov        = &iov;
        msg.msg_iovlen     = 1;
        msg.msg_control    = cbuf;
        msg.msg_controllen = sizeof(cbuf);

        ssize_t n = ::recvmsg(conn, &msg, 0);
        if (n <= 0) {
            srv_rc = -6;
        } else {
            int received_fd = -1;
            for (struct cmsghdr* cmsg = CMSG_FIRSTHDR(&msg); cmsg; cmsg = CMSG_NXTHDR(&msg, cmsg)) {
                if (cmsg->cmsg_level == SOL_SOCKET && cmsg->cmsg_type == SCM_RIGHTS) {
                    std::memcpy(&received_fd, CMSG_DATA(cmsg), sizeof(int));
                }
            }
            fp_fc_region_t regs[4]{};
            int parsed = fp_parse_firecracker_regions_json(buf, regs, 4);
            if (received_fd < 0 || parsed != 1 || regs[0].size_bytes != 67108864ULL || regs[0].page_size_kib != 4U) {
                srv_rc = -7;
            }
            if (received_fd >= 0) ::close(received_fd);
        }
        ::close(conn);
    }

    mock_firecracker.join();
    ::close(srv);
    ::unlink(uds_path);
    return (srv_rc == 0 && client_rc == 0) ? 0 : (srv_rc != 0 ? srv_rc : client_rc);
}

} // extern "C"
