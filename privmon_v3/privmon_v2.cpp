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

//#define O_WRONLY 00000001
//#define O_RDWR 000000011
//#define O_CREAT 00000100
//#define O_TRUNC 00001000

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
        case EVT_TASK_FIX_SETUID:  return "SETUID_CHANGE";
        case EVT_TASK_FIX_SETGID:  return "SETGID_CHANGE";
        case EVT_PATH_CHMOD:       return "CHMOD_SUID/SGID";
        case EVT_INODE_SETXATTR:   return "SETXATTR_CAPS";
        case EVT_FILE_MPROTECT:    return "MPROTECT_WX";
        case EVT_EXEC_EUID_CHANGE: return "EXEC_EUID_CHANGE";
        case EVT_SENSITIVE_OPEN:   return "SENSITIVE_FILE_OPEN";
        case EVT_EXEC_ARGS:        return "ROOT_INTERPRETER";
        default:                   return "UNKNOWN";
    }
}

// Updated caps printing to include inheritable/ambient
std::string caps_full_string(const cap_snapshot& caps) {
    std::ostringstream oss;
    oss << "E:" << std::hex << caps.effective
        << " P:" << caps.permitted
        << " I:" << caps.inheritable
        << " A:" << caps.ambient << std::dec;
    return oss.str();
}

bool dangerous_caps_added(const event& e) {
    const __u64 old_caps = e.old_caps.effective;
    const __u64 new_caps = e.new_caps.effective;
    const __u64 added = new_caps & ~old_caps;

    const __u64 risk_mask =
        (1ULL << 1)  | // DAC_OVERRIDE
        (1ULL << 3)  | // FOWNER
        (1ULL << 6)  | // SETGID
        (1ULL << 7)  | // SETUID
        (1ULL << 19) | // SYS_PTRACE
        (1ULL << 21) | // SYS_ADMIN
        (1ULL << 27) | // SYS_MODULE
        (1ULL << 39);  // BPF

    return (added & risk_mask) != 0;
}

std::string describe(const event& e) {
    std::ostringstream oss;

    oss << "[" << e.ts_ns << "] "
        << event_type_to_cstr(e.type)
        << " pid=" << e.pid
        << " tgid=" << e.tgid
        << " comm=" << e.comm;

    if (e.path[0] != '\0') {
        oss << " path=" << e.path;
    }

    if (e.type == EVT_COMMIT_CREDS || e.type == EVT_TASK_FIX_SETUID || e.type == EVT_TASK_FIX_SETGID) {
        oss << " uid:"  << e.old_uid  << "->" << e.new_uid
            << " euid:" << e.old_euid << "->" << e.new_euid
            << " caps_old:" << caps_full_string(e.old_caps)
            << " caps_new:" << caps_full_string(e.new_caps);

        if (e.old_euid != 0 && e.new_euid == 0) oss << "  <-- ROOT ESCALATION";
        if (dangerous_caps_added(e)) oss << "  <-- DANGEROUS CAPS";
    }
    else if (e.type == EVT_EXEC_EUID_CHANGE) {
        oss << " euid:" << e.old_euid << "->" << e.new_euid;
        if (e.aux == 1) oss << "  <-- SUID BINARY DETECTED (RealUID!=0, EffUID=0)";
    }
    else if (e.type == EVT_SENSITIVE_OPEN) {
        oss << " flags=0x" << std::hex << e.aux << std::dec << "  <-- CONFIG MODIFICATION ATTEMPT";
    }
    else if (e.type == EVT_EXEC_ARGS) {
        oss << " euid=0  <-- INTERPRETER RUN AS ROOT";
    }
    else if (e.type == EVT_INODE_SETXATTR) {
        oss << " xattr=" << e.xattr_name;
        if (std::strncmp(e.xattr_name, "security.capability", sizeof(e.xattr_name)) == 0) {
            oss << "  <-- FILE CAPABILITY CHANGE";
        }
    }
    else if (e.type == EVT_PATH_CHMOD) {
        if (e.aux & 04000) oss << "  <-- SUID BIT SET";
        if (e.aux & 02000) oss << "  <-- SGID BIT SET";
    }
    else if (e.type == EVT_FILE_MPROTECT) {
        oss << "  <-- WX MEMORY MAPPING";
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