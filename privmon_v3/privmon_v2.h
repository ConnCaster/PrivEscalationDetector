#ifndef __PRIVMON_V2_H
#define __PRIVMON_V2_H

#define TASK_COMM_LEN 16
#define XATTR_NAME_LEN 64
#define PATH_MAX_LEN 256

enum event_type {
    EVT_COMMIT_CREDS      = 1,
    EVT_TASK_FIX_SETUID   = 2, // Оставим для совместимости, но триггерить будет sys_setuid
    EVT_TASK_FIX_SETGID   = 3, // Оставим для совместимости, но триггерить будет sys_setgid
    EVT_PATH_CHMOD        = 4,
    EVT_INODE_SETXATTR    = 5,
    EVT_FILE_MPROTECT     = 6,
    EVT_EXEC_EUID_CHANGE  = 7,
    EVT_SENSITIVE_OPEN    = 8, // Новое: открытие критических файлов
    EVT_EXEC_ARGS         = 9, // Новое: аргументы execve (для LD_PRELOAD)
};

struct cap_snapshot {
    __u64 effective;
    __u64 permitted;
    __u64 inheritable;
    __u64 ambient;
};

struct event {
    __u64 ts_ns;
    __u32 type;
    __u32 pid;
    __u32 tgid;
    __u32 ppid;

    __u32 old_uid;
    __u32 old_euid;
    __u32 old_gid;
    __u32 old_egid;

    __u32 new_uid;
    __u32 new_euid;
    __u32 new_gid;
    __u32 new_egid;

    struct cap_snapshot old_caps;
    struct cap_snapshot new_caps;

    __u32 aux;      /* flags / mode / prot */
    __u64 inode;

    char comm[TASK_COMM_LEN];
    char xattr_name[XATTR_NAME_LEN];
    char path[PATH_MAX_LEN]; /* Для путей к файлам */
};

#endif