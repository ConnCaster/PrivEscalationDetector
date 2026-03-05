// SPDX-License-Identifier: GPL-2.0
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_endian.h>
#include "privmon_v2.h"

/* Open flags - must be defined manually for BPF */
#define O_RDONLY        0
#define O_WRONLY        1
#define O_RDWR          2
#define O_CREAT         64
#define O_TRUNC         512
#define O_APPEND        1024
#define O_EXCL          128


char LICENSE[] SEC("license") = "GPL";

/* Events channel */
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 24);
} events SEC(".maps");

/* EUID before execve() */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 16384);
    __type(key, __u64);
    __type(value, __u32);
} exec_pre_euid SEC(".maps");

/* Helper to combine cap[2] into u64 */
static __always_inline __u64 read_cap_array(const kernel_cap_t *cap)
{
    // В ядрах 5.10+ kernel_cap_t это struct { __u32 cap[2]; }
    // Используем CO-RE для доступа к массиву
    __u32 lo = 0, hi = 0;

    // Попытка прочитать как массив (современные ядра)
    // if (bpf_core_field_exists(cap->cap)) {
    //     lo = BPF_CORE_READ(cap, cap[0]);
    //     hi = BPF_CORE_READ(cap, cap[1]);
    // } else
    // Фоллбэк на val (старые ядра), если вдруг
    if (bpf_core_field_exists(cap->val)) {
        lo = BPF_CORE_READ(cap, val);
    }

    return ((__u64)hi << 32) | lo;
}

static __always_inline __u32 read_uid(const struct cred *c)
{
    return BPF_CORE_READ(c, uid.val);
}

static __always_inline __u32 read_euid(const struct cred *c)
{
    return BPF_CORE_READ(c, euid.val);
}

static __always_inline __u32 read_gid(const struct cred *c)
{
    return BPF_CORE_READ(c, gid.val);
}

static __always_inline __u32 read_egid(const struct cred *c)
{
    return BPF_CORE_READ(c, egid.val);
}

static __always_inline void fill_caps(struct cap_snapshot *snap, const struct cred *c)
{
    snap->effective    = read_cap_array(&c->cap_effective);
    snap->permitted    = read_cap_array(&c->cap_permitted);
    snap->inheritable  = read_cap_array(&c->cap_inheritable);
    snap->ambient      = read_cap_array(&c->cap_ambient);
}

static __always_inline __u32 read_ppid(void)
{
    struct task_struct *task = (struct task_struct *)bpf_get_current_task_btf();
    return BPF_CORE_READ(task, real_parent, tgid);
}

static __always_inline void fill_common(struct event *e, __u32 type)
{
    __u64 pid_tgid = bpf_get_current_pid_tgid();

    e->ts_ns = bpf_ktime_get_ns();
    e->type = type;
    e->pid = (__u32)pid_tgid;
    e->tgid = (__u32)(pid_tgid >> 32);
    e->ppid = read_ppid();

    bpf_get_current_comm(&e->comm, sizeof(e->comm));
}

static __always_inline int submit_cred_event(__u32 type,
                                             const struct cred *old,
                                             const struct cred *new,
                                             __u32 aux)
{
    struct event *e;

    if (!old || !new)
        return 0;

    e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e)
        return 0;

    __builtin_memset(e, 0, sizeof(*e));
    fill_common(e, type);

    e->old_uid  = read_uid(old);
    e->old_euid = read_euid(old);
    e->old_gid  = read_gid(old);
    e->old_egid = read_egid(old);

    e->new_uid  = read_uid(new);
    e->new_euid = read_euid(new);
    e->new_gid  = read_gid(new);
    e->new_egid = read_egid(new);

    fill_caps(&e->old_caps, old);
    fill_caps(&e->new_caps, new);

    e->aux = aux;

    bpf_ringbuf_submit(e, 0);
    return 0;
}

/*
 * CORE CRED CHANGE MONITOR
 * Replaces LSM task_fix_setuid/setgid logic by monitoring the result
 */
SEC("kprobe/commit_creds")
int BPF_KPROBE(kp_commit_creds, struct cred *new)
{
    struct task_struct *task;
    const struct cred *old;
    bool ids_changed;
    bool caps_changed;

    task = (struct task_struct *)bpf_get_current_task_btf();
    old = BPF_CORE_READ(task, real_cred);
    if (!old || !new)
        return 0;

    ids_changed =
        read_uid(old)  != read_uid(new)  ||
        read_euid(old) != read_euid(new) ||
        read_gid(old)  != read_gid(new)  ||
        read_egid(old) != read_egid(new);

    caps_changed =
        read_cap_array(&old->cap_effective) != read_cap_array(&new->cap_effective) ||
        read_cap_array(&old->cap_permitted) != read_cap_array(&new->cap_permitted);

    if (ids_changed || caps_changed) {
        // Определяем тип события примерно по изменению UID/GID
        __u32 type = EVT_COMMIT_CREDS;
        if (read_euid(old) != read_euid(new)) type = EVT_TASK_FIX_SETUID;
        else if (read_egid(old) != read_egid(new)) type = EVT_TASK_FIX_SETGID;

        submit_cred_event(type, old, new, 0);
    }

    return 0;
}

/*
 * FILE PERMISSIONS (CHMOD)
 * Replaces LSM path_chmod
 */
SEC("tracepoint/syscalls/sys_enter_chmod")
int tp_sys_chmod(struct trace_event_raw_sys_enter *ctx)
{
    struct event *e;
    const char *filename;
    umode_t mode;

    // args[0] = filename, args[1] = mode
    filename = (const char *)ctx->args[0];
    mode = (umode_t)ctx->args[1];

    if (!(mode & 04000) && !(mode & 02000))
        return 0;

    e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) return 0;

    __builtin_memset(e, 0, sizeof(*e));
    fill_common(e, EVT_PATH_CHMOD);
    e->aux = (__u32)mode;

    bpf_probe_read_user_str(&e->path, sizeof(e->path), filename);

    bpf_ringbuf_submit(e, 0);
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_fchmodat")
int tp_sys_fchmodat(struct trace_event_raw_sys_enter *ctx)
{
    // Аналогично chmod, args[1] = filename
    struct event *e;
    const char *filename;
    umode_t mode;

    filename = (const char *)ctx->args[1];
    mode = (umode_t)ctx->args[2];

    if (!(mode & 04000) && !(mode & 02000))
        return 0;

    e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) return 0;

    __builtin_memset(e, 0, sizeof(*e));
    fill_common(e, EVT_PATH_CHMOD);
    e->aux = (__u32)mode;

    bpf_probe_read_user_str(&e->path, sizeof(e->path), filename);

    bpf_ringbuf_submit(e, 0);
    return 0;
}

/*
 * FILE CAPABILITIES (SETXATTR)
 * Replaces LSM inode_setxattr
 */
SEC("tracepoint/syscalls/sys_enter_setxattr")
int tp_sys_setxattr(struct trace_event_raw_sys_enter *ctx)
{
    struct event *e;
    const char *path;
    const char *name;

    // args[0] = path, args[1] = name
    path = (const char *)ctx->args[0];
    name = (const char *)ctx->args[1];

    e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) return 0;

    __builtin_memset(e, 0, sizeof(*e));
    fill_common(e, EVT_INODE_SETXATTR);

    bpf_probe_read_user_str(&e->path, sizeof(e->path), path);
    bpf_probe_read_user_str(&e->xattr_name, sizeof(e->xattr_name), name);

    bpf_ringbuf_submit(e, 0);
    return 0;
}

/*
 * MPROTECT
 * Replaces LSM file_mprotect
 */
SEC("tracepoint/syscalls/sys_enter_mprotect")
int tp_sys_mprotect(struct trace_event_raw_sys_enter *ctx)
{
    struct event *e;
    unsigned long prot;

    // args[2] = prot
    prot = ctx->args[2];

    if (!(prot & 0x2) || !(prot & 0x4)) // WRITE & EXEC
        return 0;

    e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) return 0;

    __builtin_memset(e, 0, sizeof(*e));
    fill_common(e, EVT_FILE_MPROTECT);
    e->aux = (__u32)prot;

    bpf_ringbuf_submit(e, 0);
    return 0;
}

/*
 * SENSITIVE FILE MONITORING
 * Detects writes/opens to /etc/sudoers, /etc/ld.so.preload, etc.
 * Replaces LSM inode_permission logic
 */
static __always_inline bool is_sensitive_path(const char *path)
{
    // Проверка префиксов путей
    if (__builtin_memcmp(path, "/etc/sudoers", 12) == 0) return true;
    if (__builtin_memcmp(path, "/etc/ld.so.preload", 18) == 0) return true;
    if (__builtin_memcmp(path, "/etc/pam.d/", 11) == 0) return true;
    if (__builtin_memcmp(path, "/etc/polkit-1/", 14) == 0) return true;
    return false;
}

SEC("tracepoint/syscalls/sys_enter_openat")
int tp_sys_openat(struct trace_event_raw_sys_enter *ctx)
{
    // args[1] = filename, args[2] = flags
    const char *filename;
    int flags;
    struct event *e;

    filename = (const char *)ctx->args[1];
    flags = (int)ctx->args[2];

    // Интересуемся только записью (O_WRONLY, O_RDWR, O_TRUNC, O_CREAT)
    if (!(flags & (O_WRONLY | O_RDWR | O_TRUNC | O_CREAT)))
        return 0;

    // Проверка пути (требует осторожности с bpf_probe_read_user в цикле/условиях)
    // Для простоты читаем в буфер события и фильтруем в userspace или здесь
    // Здесь сделаем быструю проверку

    char path_buf[PATH_MAX_LEN];
    if (bpf_probe_read_user_str(&path_buf, sizeof(path_buf), filename) <= 0)
        return 0;

    if (!is_sensitive_path(path_buf))
        return 0;

    e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) return 0;

    __builtin_memset(e, 0, sizeof(*e));
    fill_common(e, EVT_SENSITIVE_OPEN);
    __builtin_memcpy(e->path, path_buf, sizeof(e->path));
    e->aux = flags;

    bpf_ringbuf_submit(e, 0);
    return 0;
}

/*
 * EXECVE MONITORING (LD_PRELOAD, Interpreters)
 */
SEC("tracepoint/syscalls/sys_enter_execve")
int tp_enter_execve(struct trace_event_raw_sys_enter *ctx)
{
    __u64 pid_tgid;
    __u32 euid;
    struct task_struct *task;
    const struct cred *cred;
    const char *filename;
    const char *const *argv;
    struct event *e;
    char path_buf[PATH_MAX_LEN];

    // 1. Save EUID for later comparison
    pid_tgid = bpf_get_current_pid_tgid();
    task = (struct task_struct *)bpf_get_current_task_btf();
    cred = BPF_CORE_READ(task, real_cred);
    if (!cred) return 0;

    euid = read_euid(cred);
    bpf_map_update_elem(&exec_pre_euid, &pid_tgid, &euid, BPF_ANY);

    // 2. Check for LD_PRELOAD in environment or specific interpreters
    // args[0] = filename, args[1] = argv, args[2] = envp
    // Parsing envp in BPF is heavy, let's check filename for interpreters running as root later

    filename = (const char *)ctx->args[0];
    if (bpf_probe_read_user_str(&path_buf, sizeof(path_buf), filename) <= 0)
        return 0;

    // Если процесс уже root (euid=0) и запускает интерпретатор - это подозрительно
    if (euid == 0) {
        // if (bpf_strncmp(path_buf, sizeof(path_buf), "/usr/bin/python") == 0 ||
        //     bpf_strncmp(path_buf, sizeof(path_buf), "/usr/bin/perl") == 0 ||
        //     bpf_strncmp(path_buf, sizeof(path_buf), "/usr/bin/ruby") == 0) {
        if (__builtin_memcmp(path_buf, "/usr/bin/python", 15) == 0 ||
            __builtin_memcmp(path_buf, "/usr/bin/perl", 13) == 0 ||
            __builtin_memcmp(path_buf, "/usr/bin/ruby", 13) == 0) {

            e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
            if (e) {
                __builtin_memset(e, 0, sizeof(*e));
                fill_common(e, EVT_EXEC_ARGS);
                __builtin_memcpy(e->path, path_buf, sizeof(e->path));
                e->aux = euid; // current euid
                bpf_ringbuf_submit(e, 0);
            }
        }
    }

    return 0;
}

/* Compare EUID after successful exec */
SEC("tracepoint/sched/sched_process_exec")
int tp_sched_process_exec(struct trace_event_raw_sched_process_exec *ctx)
{
    __u64 pid_tgid;
    __u32 *old_euid_ptr;
    __u32 new_euid;
    struct task_struct *task;
    const struct cred *cred;
    struct event *e;

    pid_tgid = bpf_get_current_pid_tgid();
    old_euid_ptr = bpf_map_lookup_elem(&exec_pre_euid, &pid_tgid);

    task = (struct task_struct *)bpf_get_current_task_btf();
    cred = BPF_CORE_READ(task, real_cred);
    if (!cred) {
        if (old_euid_ptr)
            bpf_map_delete_elem(&exec_pre_euid, &pid_tgid);
        return 0;
    }

    new_euid = read_euid(cred);

    if (old_euid_ptr && *old_euid_ptr != new_euid) {
        e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
        if (e) {
            __builtin_memset(e, 0, sizeof(*e));
            fill_common(e, EVT_EXEC_EUID_CHANGE);
            e->old_euid = *old_euid_ptr;
            e->new_euid = new_euid;
            // Detect SUID escalation: Real UID != 0 but EUID == 0
            __u32 ruid = read_uid(cred);
            if (ruid != 0 && new_euid == 0) {
                e->aux = 1; // Flag for SUID escalation
            }
            bpf_ringbuf_submit(e, 0);
        }
    }

    if (old_euid_ptr)
        bpf_map_delete_elem(&exec_pre_euid, &pid_tgid);

    return 0;
}