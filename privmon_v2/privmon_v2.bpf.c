// SPDX-License-Identifier: GPL-2.0
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
#include "privmon_v2.h"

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

/* Small per-thread cache for "old creds before commit_creds" if needed later */
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 16384);
    __type(key, __u64);
    __type(value, struct cap_snapshot);
} scratch_caps SEC(".maps");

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

static __always_inline __u64 read_cap_effective64(const struct cred *c)
{
    return BPF_CORE_READ(c, cap_effective.val);
}

static __always_inline __u64 read_cap_permitted64(const struct cred *c)
{
    return BPF_CORE_READ(c, cap_permitted.val);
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

    e->old_caps.effective = read_cap_effective64(old);
    e->old_caps.permitted = read_cap_permitted64(old);
    e->new_caps.effective = read_cap_effective64(new);
    e->new_caps.permitted = read_cap_permitted64(new);

    e->aux = aux;

    bpf_ringbuf_submit(e, 0);
    return 0;
}

/*
 * Strong central point: credential installation.
 * commit_creds(new) sets new creds for current task.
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
        read_cap_effective64(old) != read_cap_effective64(new) ||
        read_cap_permitted64(old) != read_cap_permitted64(new);

    if (ids_changed || caps_changed)
        submit_cred_event(EVT_COMMIT_CREDS, old, new, 0);

    return 0;
}

/* Direct set*uid path */
SEC("lsm/task_fix_setuid")
int BPF_PROG(lsm_task_fix_setuid, struct cred *new, const struct cred *old,
             int flags, int ret)
{
    bool changed;

    if (ret)
        return -1;
    if (!old || !new)
        return 0;

    changed =
        read_uid(old)  != read_uid(new)  ||
        read_euid(old) != read_euid(new) ||
        read_cap_effective64(old) != read_cap_effective64(new) ||
        read_cap_permitted64(old) != read_cap_permitted64(new);

    if (changed)
        submit_cred_event(EVT_TASK_FIX_SETUID, old, new, (__u32)flags);

    return 0;
}

/* Direct set*gid path */
SEC("lsm/task_fix_setgid")
int BPF_PROG(lsm_task_fix_setgid, struct cred *new, const struct cred *old,
             int flags, int ret)
{
    bool changed;

    if (ret)
        return -1;
    if (!old || !new)
        return 0;

    changed =
        read_gid(old)  != read_gid(new)  ||
        read_egid(old) != read_egid(new) ||
        read_cap_effective64(old) != read_cap_effective64(new) ||
        read_cap_permitted64(old) != read_cap_permitted64(new);

    if (changed)
        submit_cred_event(EVT_TASK_FIX_SETGID, old, new, (__u32)flags);

    return 0;
}

/* SUID/SGID installation */
SEC("lsm/path_chmod")
int BPF_PROG(lsm_path_chmod, const struct path *path, umode_t mode, int ret)
{
    struct event *e;
    struct dentry *dentry;
    struct inode *inode;

    if (ret)
        return -1;

    if (!(mode & 04000) && !(mode & 02000))
        return 0;

    dentry = BPF_CORE_READ(path, dentry);
    inode = dentry ? BPF_CORE_READ(dentry, d_inode) : NULL;

    e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e)
        return 0;

    __builtin_memset(e, 0, sizeof(*e));
    fill_common(e, EVT_PATH_CHMOD);
    e->aux = (__u32)mode;
    if (inode)
        e->inode = BPF_CORE_READ(inode, i_ino);

    bpf_ringbuf_submit(e, 0);
    return 0;
}


/* setcap / xattr changes */
SEC("lsm/inode_setxattr")
int BPF_PROG(lsm_inode_setxattr, struct dentry *dentry, const char *name,
             const void *value, size_t size, int flags, int ret)
{
    struct event *e;
    struct inode *inode;

    if (ret)
        return -1;

    e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e)
        return 0;

    __builtin_memset(e, 0, sizeof(*e));
    fill_common(e, EVT_INODE_SETXATTR);
    e->aux = (__u32)flags;

    inode = dentry ? BPF_CORE_READ(dentry, d_inode) : NULL;
    if (inode)
        e->inode = BPF_CORE_READ(inode, i_ino);

    if (name)
        bpf_probe_read_kernel_str(e->xattr_name, sizeof(e->xattr_name), name);

    bpf_ringbuf_submit(e, 0);
    return 0;
}

/* RWX / writable+executable protection changes */
SEC("lsm/file_mprotect")
int BPF_PROG(lsm_file_mprotect, struct vm_area_struct *vma,
             unsigned long reqprot, unsigned long prot, int ret)
{
    struct event *e;
    bool writable;
    bool executable;

    if (ret)
        return -1;

    writable   = (prot & 0x2) != 0; /* PROT_WRITE */
    executable = (prot & 0x4) != 0; /* PROT_EXEC */

    if (!(writable && executable))
        return 0;

    e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e)
        return 0;

    __builtin_memset(e, 0, sizeof(*e));
    fill_common(e, EVT_FILE_MPROTECT);
    e->aux = (__u32)prot;

    bpf_ringbuf_submit(e, 0);
    return 0;
}


/* Save EUID before exec */

SEC("tracepoint/syscalls/sys_enter_execve")
int tp_enter_execve(struct trace_event_raw_sys_enter *ctx)
{
    __u64 pid_tgid;
    __u32 euid;
    struct task_struct *task;
    const struct cred *cred;

    pid_tgid = bpf_get_current_pid_tgid();
    task = (struct task_struct *)bpf_get_current_task_btf();
    cred = BPF_CORE_READ(task, real_cred);
    if (!cred)
        return 0;

    euid = read_euid(cred);
    bpf_map_update_elem(&exec_pre_euid, &pid_tgid, &euid, BPF_ANY);
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_execveat")
int tp_enter_execveat(struct trace_event_raw_sys_enter *ctx)
{
    __u64 pid_tgid;
    __u32 euid;
    struct task_struct *task;
    const struct cred *cred;

    pid_tgid = bpf_get_current_pid_tgid();
    task = (struct task_struct *)bpf_get_current_task_btf();
    cred = BPF_CORE_READ(task, real_cred);
    if (!cred)
        return 0;

    euid = read_euid(cred);
    bpf_map_update_elem(&exec_pre_euid, &pid_tgid, &euid, BPF_ANY);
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
            bpf_ringbuf_submit(e, 0);
        }
    }

    if (old_euid_ptr)
        bpf_map_delete_elem(&exec_pre_euid, &pid_tgid);

    return 0;
}
