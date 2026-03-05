#ifndef __PRIVMON_V2_H
#define __PRIVMON_V2_H

#define TASK_COMM_LEN 16
#define XATTR_NAME_LEN 64

enum event_type {
    EVT_COMMIT_CREDS      = 1,
    EVT_TASK_FIX_SETUID   = 2,
    EVT_TASK_FIX_SETGID   = 3,
    EVT_PATH_CHMOD        = 4,
    EVT_INODE_SETXATTR    = 5,
    EVT_FILE_MPROTECT     = 6,
    EVT_EXEC_EUID_CHANGE  = 7,
};

struct cap_snapshot {
    uint64_t effective;
    uint64_t permitted;
};

struct event {
    uint64_t ts_ns;

    uint32_t type;
    uint32_t pid;
    uint32_t tgid;
    uint32_t ppid;

    uint32_t old_uid;
    uint32_t old_euid;
    uint32_t old_gid;
    uint32_t old_egid;

    uint32_t new_uid;
    uint32_t new_euid;
    uint32_t new_gid;
    uint32_t new_egid;

    struct cap_snapshot old_caps;
    struct cap_snapshot new_caps;

    uint32_t aux;      /* flags / mode / prot */
    uint64_t inode;

    char comm[TASK_COMM_LEN];
    char xattr_name[XATTR_NAME_LEN];
};

#endif