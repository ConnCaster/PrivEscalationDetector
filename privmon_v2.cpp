// SPDX-License-Identifier: GPL-2.0
#include <bpf/libbpf.h>
#include <csignal>
#include <cstdarg>
#include <cstring>
#include <iomanip>
#include <iostream>
#include <memory>
#include <sstream>
#include <stdexcept>
#include <string>

extern "C" {
#include "privmon_v2.h"
#include "privmon_v2.skel.h"
}

namespace {

volatile std::sig_atomic_t g_stop = 0;

void signal_handler(int) {
    g_stop = 1;
}

int libbpf_log_fn(libbpf_print_level level, const char* fmt, va_list args) {
    if (level == LIBBPF_DEBUG) {
        return 0;
    }
    return std::vfprintf(stderr, fmt, args);
}

const char* event_type_to_cstr(__u32 type) {
    switch (type) {
        case EVT_COMMIT_CREDS:     return "COMMIT_CREDS";
        case EVT_TASK_FIX_SETUID:  return "TASK_FIX_SETUID";
        case EVT_TASK_FIX_SETGID:  return "TASK_FIX_SETGID";
        case EVT_PATH_CHMOD:       return "PATH_CHMOD";
        case EVT_INODE_SETXATTR:   return "INODE_SETXATTR";
        case EVT_FILE_MPROTECT:    return "FILE_MPROTECT";
        case EVT_EXEC_EUID_CHANGE: return "EXEC_EUID_CHANGE";
        default:                   return "UNKNOWN";
    }
}

std::string caps_to_string(__u64 caps) {
    std::ostringstream oss;
    oss << "0x" << std::hex << std::setw(16) << std::setfill('0') << caps;
    return oss.str();
}

bool became_root_euid(const event& e) {
    return e.old_euid != 0 && e.new_euid == 0;
}

bool dangerous_caps_added(const event& e) {
    const __u64 old_caps = e.old_caps.effective;
    const __u64 new_caps = e.new_caps.effective;
    const __u64 added = new_caps & ~old_caps;

    // Common high-risk capability bits in Linux:
    // 1  CAP_DAC_OVERRIDE
    // 3  CAP_FOWNER
    // 7  CAP_SETUID
    // 6  CAP_SETGID
    // 19 CAP_SYS_PTRACE
    // 21 CAP_SYS_ADMIN
    // 27 CAP_SYS_MODULE
    // 39 CAP_BPF
    const __u64 risk_mask =
        (1ULL << 1)  |
        (1ULL << 3)  |
        (1ULL << 6)  |
        (1ULL << 7)  |
        (1ULL << 19) |
        (1ULL << 21) |
        (1ULL << 27) |
        (1ULL << 39);

    return (added & risk_mask) != 0;
}

std::string severity_for(const event& e) {
    if (became_root_euid(e)) {
        return "HIGH";
    }

    if (e.type == EVT_COMMIT_CREDS || e.type == EVT_TASK_FIX_SETUID || e.type == EVT_TASK_FIX_SETGID) {
        if (dangerous_caps_added(e)) {
            return "HIGH";
        }
        if (e.old_euid != e.new_euid || e.old_uid != e.new_uid) {
            return "MEDIUM";
        }
        if (e.old_egid != e.new_egid || e.old_gid != e.new_gid) {
            return "MEDIUM";
        }
    }

    if (e.type == EVT_PATH_CHMOD && (e.aux & 04000 || e.aux & 02000)) {
        return "HIGH";
    }

    if (e.type == EVT_INODE_SETXATTR &&
        std::strncmp(e.xattr_name, "security.capability", sizeof(e.xattr_name)) == 0) {
        return "HIGH";
    }

    if (e.type == EVT_FILE_MPROTECT) {
        return "MEDIUM";
    }

    if (e.type == EVT_EXEC_EUID_CHANGE) {
        return became_root_euid(e) ? "HIGH" : "MEDIUM";
    }

    return "INFO";
}

std::string describe(const event& e) {
    std::ostringstream oss;

    oss << "[" << e.ts_ns << "] "
        << severity_for(e) << ' '
        << event_type_to_cstr(e.type)
        << " pid=" << e.pid
        << " tgid=" << e.tgid
        << " ppid=" << e.ppid
        << " comm=" << e.comm;

    if (e.type == EVT_COMMIT_CREDS || e.type == EVT_TASK_FIX_SETUID || e.type == EVT_TASK_FIX_SETGID) {
        oss << " uid:"  << e.old_uid  << "->" << e.new_uid
            << " euid:" << e.old_euid << "->" << e.new_euid
            << " gid:"  << e.old_gid  << "->" << e.new_gid
            << " egid:" << e.old_egid << "->" << e.new_egid
            << " cap_eff:" << caps_to_string(e.old_caps.effective)
            << "->"        << caps_to_string(e.new_caps.effective)
            << " cap_prm:" << caps_to_string(e.old_caps.permitted)
            << "->"        << caps_to_string(e.new_caps.permitted)
            << " aux=0x"   << std::hex << e.aux << std::dec;
    } else if (e.type == EVT_EXEC_EUID_CHANGE) {
        oss << " euid:" << e.old_euid << "->" << e.new_euid;
    } else {
        oss << " aux=0x" << std::hex << e.aux << std::dec
            << " inode=" << e.inode;
        if (e.xattr_name[0] != '\0') {
            oss << " xattr=" << e.xattr_name;
        }
    }

    if (became_root_euid(e)) {
        oss << "  <-- POSSIBLE PRIV-ESC (effective UID became 0)";
    }

    if (dangerous_caps_added(e)) {
        oss << "  <-- DANGEROUS CAPABILITY ADDED";
    }

    if (e.type == EVT_PATH_CHMOD && (e.aux & 04000)) {
        oss << "  <-- SUID bit set";
    }

    if (e.type == EVT_PATH_CHMOD && (e.aux & 02000)) {
        oss << "  <-- SGID bit set";
    }

    if (e.type == EVT_INODE_SETXATTR &&
        std::strncmp(e.xattr_name, "security.capability", sizeof(e.xattr_name)) == 0) {
        oss << "  <-- file capabilities changed";
    }

    if (e.type == EVT_FILE_MPROTECT) {
        oss << "  <-- writable+executable mapping";
    }

    return oss.str();
}

class Skeleton {
public:
    Skeleton() {
        skel_ = privmon_v2_bpf__open();
        if (!skel_) {
            throw std::runtime_error("privmon_v2_bpf__open() failed");
        }

        int err = privmon_v2_bpf__load(skel_);
        if (err) {
            privmon_v2_bpf__destroy(skel_);
            skel_ = nullptr;
            throw std::runtime_error("privmon_v2_bpf__load() failed: " + std::to_string(err));
        }

        err = privmon_v2_bpf__attach(skel_);
        if (err) {
            privmon_v2_bpf__destroy(skel_);
            skel_ = nullptr;
            throw std::runtime_error("privmon_v2_bpf__attach() failed: " + std::to_string(err));
        }
    }

    ~Skeleton() {
        if (skel_) {
            privmon_v2_bpf__destroy(skel_);
        }
    }

    privmon_v2_bpf* get() const noexcept {
        return skel_;
    }

    Skeleton(const Skeleton&) = delete;
    Skeleton& operator=(const Skeleton&) = delete;

private:
    privmon_v2_bpf* skel_{nullptr};
};

class RingBuffer {
public:
    explicit RingBuffer(int map_fd) {
        rb_ = ring_buffer__new(map_fd, &RingBuffer::on_event, nullptr, nullptr);
        if (!rb_) {
            throw std::runtime_error("ring_buffer__new() failed");
        }
    }

    ~RingBuffer() {
        if (rb_) {
            ring_buffer__free(rb_);
        }
    }

    int poll(int timeout_ms) {
        return ring_buffer__poll(rb_, timeout_ms);
    }

    RingBuffer(const RingBuffer&) = delete;
    RingBuffer& operator=(const RingBuffer&) = delete;

private:
    static int on_event(void*, void* data, size_t) {
        const auto* e = static_cast<const event*>(data);
        std::cout << describe(*e) << '\n';
        std::cout.flush();
        return 0;
    }

    ring_buffer* rb_{nullptr};
};

} // namespace

int main() {
    libbpf_set_print(libbpf_log_fn);
    std::signal(SIGINT, signal_handler);
    std::signal(SIGTERM, signal_handler);

    try {
        Skeleton skel;
        const int events_fd = bpf_map__fd(skel.get()->maps.events);

        if (events_fd < 0) {
            throw std::runtime_error("bpf_map__fd(events) failed");
        }

        RingBuffer rb(events_fd);

        std::cout << "privmon_v2 started. Press Ctrl+C to stop.\n";

        while (!g_stop) {
            const int err = rb.poll(250);
            if (err == -EINTR) {
                break;
            }
            if (err < 0) {
                throw std::runtime_error("ring_buffer__poll() failed: " + std::to_string(err));
            }
        }
    } catch (const std::exception& ex) {
        std::cerr << "fatal: " << ex.what() << '\n';
        return 1;
    }

    return 0;
}