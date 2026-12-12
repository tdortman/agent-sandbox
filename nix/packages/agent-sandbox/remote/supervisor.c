// One SSH channel per invocation. Only the supervisor can read or write control frames.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/landlock.h>
#include <linux/openat2.h>
#include <linux/seccomp.h>
#include <linux/udp.h>
#include <poll.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#if defined(__x86_64__)
    #define ARCH AUDIT_ARCH_X86_64
#elif defined(__aarch64__)
    #define ARCH AUDIT_ARCH_AARCH64
#else
    #error Unsupported remote architecture
#endif

static pid_t child;
static int sftp_memory = -1, sftp_cwd = -1;
static int input = -1, listener = -1;
static int credit;
static char ca_path[PATH_MAX];
static char home[PATH_MAX];
static int pause_clock;
static int64_t paused_ns;
static void proxy_input(char kind, const char* data, size_t length);

static void fail(const char* what) {
    perror(what);
    if (*ca_path) unlink(ca_path);
    if (child > 0) kill(-child, SIGKILL);
    _exit(125);
}

enum { SECOND = 1000000000 };

static int64_t now_ns(clockid_t clock) {
    struct timespec now;
    if (clock_gettime(clock, &now)) fail("read remote clock");
    return now.tv_sec * SECOND + now.tv_nsec;
}

static void transfer(int fd, void* data, size_t size, int writing) {
    char* p = data;
    while (size) {
        ssize_t n = writing ? write(fd, p, size) : read(fd, p, size);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) fail("remote channel closed");
        p += n;
        size -= n;
    }
}

static void frame(char kind, const void* data, size_t size) {
    uint32_t length = htonl(size);
    transfer(1, &kind, 1, 1);
    transfer(1, &length, 4, 1);
    transfer(1, (void*)data, size, 1);
}

// A single outstanding PIPE_BUF credit leaves room for decisions even if stdin stalls.
static int receive(void) {
    char kind, data[16385];
    uint32_t length;
    transfer(0, &kind, 1, 0);
    transfer(0, &length, 4, 0);
    length = ntohl(length);
    if (length > sizeof data) fail("oversize input");
    transfer(0, data, length, 0);
    if (!length && kind && strchr("+-fHSPA", kind)) return kind;
    if (kind == 's' && length == 1 &&
        (data[0] == SIGINT || data[0] == SIGTERM || data[0] == SIGHUP)) {
        kill(-child, data[0]);
    } else if (kind == 'd' && credit && length <= 4096) {
        credit = 0;
        if (!length || write(input, data, length) != (ssize_t)length) {
            close(input);
            input = -1;
        }
    } else if (length && strchr("xazqj", kind))
        proxy_input(kind, data, length);
    else
        fail("bad input frame");
    return 0;
}

// Review hints never reach the command or participate in network policy.
static void network_review(pid_t pid, const char* target) {
    char link[64], image[PATH_MAX], details[PATH_MAX + 256];
    snprintf(link, sizeof link, "/proc/%d/exe", pid);
    ssize_t size = readlink(link, image, sizeof image - 1);
    if (size < 0)
        snprintf(image, sizeof image, "pid %d", pid);
    else
        image[size] = 0;
    const char* base = strrchr(image, '/');
    const char* program = base ? base + 1 : image;
    size_t used = strlen(program) + 1;
    memcpy(details, program, used);
    FILE* hosts = fopen("/etc/hosts", "re");
    if (hosts) {
        char line[1024], raw[INET6_ADDRSTRLEN], name[256], ip[INET6_ADDRSTRLEN];
        while (fgets(line, sizeof line, hosts)) {
            line[strcspn(line, "#")] = 0;
            if (sscanf(line, "%45s %255s", raw, name) != 2) continue;
            struct in6_addr addr;
            int family = strchr(raw, ':') ? AF_INET6 : AF_INET;
            if (inet_pton(family, raw, &addr) != 1 || !inet_ntop(family, &addr, ip, sizeof ip))
                continue;
            size_t len = strlen(ip);
            if (!strncmp(target, ip, len) && target[len] == ' ') {
                memcpy(details + used, name, strlen(name));
                used += strlen(name);
                break;
            }
        }
        fclose(hosts);
    }
    frame('f', details, used);
}

static int review(char kind, const char* target, pid_t caller, const char* endpoint) {
    // Neither a broad home grant nor a rename may replace the next login's
    // supervisor, SSH configuration or shell startup files.
    if (!strncmp(target, home, strlen(home))) {
        const char* relative = !strcmp(home, "/") ? target : target + strlen(home);
        const char* protected[] = {
            "/.agent-sandbox-remote",
            "/.ssh",
            "/.local/bin",
            "/.profile",
            "/.bashrc",
            "/.bash_profile",
            "/.bash_login",
            "/.zshenv",
            "/.zshrc",
            NULL
        };
        for (int i = 0; protected[i]; i++) {
            size_t len = strlen(protected[i]);
            if (!strncmp(relative, protected[i], len) && (!relative[len] || relative[len] == '/'))
                return 0;
        }
    }
    frame(kind, target, strlen(target));
    int answer;
    int stopped = 0;
    int64_t start = 0;
    do {
        answer = receive();
        if (answer == 'f') {
            // Descendants inherit the group and cannot call setsid or setpgid.
            if (stopped || kill(-child, SIGSTOP)) fail("freeze remote group");
            stopped = 1;
            if (pause_clock) start = now_ns(CLOCK_MONOTONIC);
            if (caller)
                network_review(caller, endpoint);
            else
                frame('f', NULL, 0);
            answer = 0;
        }
    } while (!answer);
    if (stopped) {
        if (pause_clock) paused_ns += now_ns(CLOCK_MONOTONIC) - start;
        if (kill(-child, SIGCONT)) fail("resume remote group");
    }
    return answer == '+' ? 1 : answer == '-' ? 0 : answer;
}

static int approved(char kind, const char* target) {
    return review(kind, target, 0, NULL);
}

static int confinement_rules(void) {
    // Both exec and ordinary file reads go through the live file gate.
    struct landlock_ruleset_attr rules = {
        .handled_access_fs = ((LANDLOCK_ACCESS_FS_IOCTL_DEV << 1) - 1) &
                             ~(LANDLOCK_ACCESS_FS_EXECUTE | LANDLOCK_ACCESS_FS_READ_FILE),
        .handled_access_net = LANDLOCK_ACCESS_NET_BIND_TCP | LANDLOCK_ACCESS_NET_CONNECT_TCP,
        .scoped = LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET | LANDLOCK_SCOPE_SIGNAL,
    };
    int fd = syscall(SYS_landlock_create_ruleset, &rules, sizeof rules, 0);
    if (fd < 0) fail("Landlock ABI 6 required");
    return fd;
}

#define CASE(name, action) \
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_##name, 0, 1), BPF_STMT(BPF_RET | BPF_K, action)
#define NOTIFY(name) CASE(name, SECCOMP_RET_USER_NOTIF)
#define BLOCK(name) CASE(name, SECCOMP_RET_ERRNO | EPERM)
static int arm(int sftp) {
    struct sock_filter filter[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, ARCH, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, 0x40000000, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
#ifdef SYS_open
        NOTIFY(open),
        NOTIFY(creat),
        NOTIFY(unlink),
        NOTIFY(mkdir),
        NOTIFY(rmdir),
        NOTIFY(rename),
        NOTIFY(symlink),
        NOTIFY(truncate),
        NOTIFY(chmod),
        BLOCK(chown),
        BLOCK(lchown),
        BLOCK(utime),
        BLOCK(utimes),
#endif
        NOTIFY(openat),
        NOTIFY(openat2),
        NOTIFY(execve),
        NOTIFY(execveat),
#ifdef SYS_uselib
        BLOCK(uselib),
#endif
        NOTIFY(unlinkat),
        NOTIFY(mkdirat),
        NOTIFY(renameat2),
        NOTIFY(symlinkat),
#ifdef SYS_renameat
        NOTIFY(renameat),
#endif
        NOTIFY(socket),
        NOTIFY(connect),
        NOTIFY(sendto),
        NOTIFY(recvfrom),
        NOTIFY(recvmsg),
        NOTIFY(recvmmsg),
        CASE(sendmmsg, SECCOMP_RET_ERRNO | ENOSYS),
        NOTIFY(sendmsg),
        NOTIFY(bind),
        NOTIFY(listen),
        BLOCK(accept),
        BLOCK(accept4),
        BLOCK(io_uring_setup),
        BLOCK(io_uring_register),
        BLOCK(io_uring_enter),
        BLOCK(open_by_handle_at),
        BLOCK(ptrace),
        BLOCK(process_vm_writev),
        BLOCK(process_vm_readv),
        BLOCK(pidfd_getfd),
        BLOCK(unshare),
        BLOCK(setns),
        BLOCK(mount),
        BLOCK(open_tree),
        BLOCK(move_mount),
        BLOCK(fsopen),
        BLOCK(fspick),
        NOTIFY(fchmodat),
        NOTIFY(fchmod),
        BLOCK(fchownat),
        BLOCK(fchown),
        NOTIFY(utimensat),
        NOTIFY(fchmodat2),
        BLOCK(setxattr),
        BLOCK(lsetxattr),
        BLOCK(fsetxattr),
        BLOCK(removexattr),
        BLOCK(lremovexattr),
        BLOCK(fremovexattr),
        BLOCK(add_key),
        BLOCK(request_key),
        BLOCK(keyctl),
        BLOCK(bpf),
        BLOCK(perf_event_open),
        BLOCK(setsid),
        BLOCK(setpgid),
        CASE(prctl, sftp ? SECCOMP_RET_USER_NOTIF : SECCOMP_RET_ALLOW),
        CASE(clock_gettime, pause_clock ? SECCOMP_RET_USER_NOTIF : SECCOMP_RET_ALLOW),
        CASE(clock_nanosleep, pause_clock ? SECCOMP_RET_USER_NOTIF : SECCOMP_RET_ALLOW),
        BLOCK(seccomp),
        BLOCK(userfaultfd),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    struct sock_fprog prog = {.len = sizeof filter / sizeof filter[0], .filter = filter};
    // A group stop must not invalidate the notification awaiting a decision.
    int fd = syscall(
        SYS_seccomp,
        SECCOMP_SET_MODE_FILTER,
        SECCOMP_FILTER_FLAG_NEW_LISTENER | SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV,
        &prog
    );
    if (fd < 0) fail("seccomp notification");
    return fd;
}

static int duplicate(pid_t pid, int fd) {
    int handle = syscall(SYS_pidfd_open, pid, 0);
    if (handle < 0 && errno == EINVAL)
        handle = syscall(SYS_pidfd_open, pid, O_EXCL);  // PIDFD_THREAD
    if (handle < 0) return -1;
    int result = syscall(SYS_pidfd_getfd, handle, fd, 0);
    close(handle);
    return result;
}

static ssize_t capture(pid_t pid, void* dst, uint64_t address, size_t size) {
    if (pid == child && sftp_memory >= 0) return pread(sftp_memory, dst, size, (off_t)address);
    struct iovec here = {dst, size}, there = {(void*)address, size};
    return process_vm_readv(pid, &here, 1, &there, 1, 0);
}

static int valid(struct seccomp_notif* n) {
    return ioctl(listener, SECCOMP_IOCTL_NOTIF_ID_VALID, &n->id) == 0;
}

static int path_arg(struct seccomp_notif* n, int dir, uint64_t ptr, char* path) {
    char name[PATH_MAX];
    ssize_t size = capture(n->pid, name, ptr, sizeof name);
    if (size <= 0 || !memchr(name, 0, size)) return -EFAULT;
    if (!name[0]) return -ENOENT;
    if (name[0] == '/')
        strcpy(path, name);
    else if (dir == AT_FDCWD && n->pid == (unsigned)child && sftp_cwd >= 0) {
        if (snprintf(path, PATH_MAX, "/proc/self/fd/%d/%s", sftp_cwd, name) >= PATH_MAX)
            return -ENAMETOOLONG;
    } else {
        int len = dir == AT_FDCWD
                      ? snprintf(path, PATH_MAX, "/proc/%u/cwd/%s", n->pid, name)
                      : snprintf(path, PATH_MAX, "/proc/%u/fd/%d/%s", n->pid, dir, name);
        if (len >= PATH_MAX) return -ENAMETOOLONG;
    }
    return 0;
}

static int pinned_path(int fd, char* path) {
    char link[64];
    snprintf(link, sizeof link, "/proc/self/fd/%d", fd);
    ssize_t size = readlink(link, path, PATH_MAX);
    if (size <= 0 || size >= PATH_MAX || path[0] != '/') return -EACCES;
    path[size] = 0;
    if (strstr(path, " (deleted)") || !strncmp(path, "/proc/", 6) || !strncmp(path, "/sys/", 5))
        return -EACCES;
    return 0;
}

// A seccomp notification cannot replace the kernel's execve pathname. Stop at
// successful exec, before the loader runs, to check what the kernel mapped.
struct image {
    pid_t tid;
    int pin;
    struct image* next;
};
static struct image* images;

static struct image** image_slot(pid_t tid) {
    struct image** slot = &images;
    while (*slot && (*slot)->tid != tid) slot = &(*slot)->next;
    return slot;
}

static void forget_image(pid_t tid) {
    struct image** slot = image_slot(tid);
    struct image* current = *slot;
    if (!current) return;
    *slot = current->next;
    close(current->pin);
    free(current);
}

static int readable_image(int pin) {
    char path[PATH_MAX];
    struct stat st;
    if (fstat(pin, &st) || !S_ISREG(st.st_mode) || !(st.st_mode & 0111)) return 0;
    if (!st.st_nlink && fcntl(pin, F_GET_SEALS) >= 0) return 1;
    if ((st.st_nlink > 1 && st.st_uid == getuid()) || pinned_path(pin, path)) return 0;
    return approved('l', path);
}

static int prepare_exec(struct seccomp_notif* n) {
    const __u64* a = n->data.args;
    int at = n->data.nr == SYS_execveat;
    int flags = at ? a[4] : 0;
    int dir = at ? (int)a[0] : AT_FDCWD;
    char path[PATH_MAX];
    int error = path_arg(n, dir, a[at], path);
    int pin;
    if (error == -ENOENT && (flags & AT_EMPTY_PATH)) {
        pin = duplicate(n->pid, dir);
    } else {
        if (error) return error;
        pin = open(path, O_PATH | O_CLOEXEC | ((flags & AT_SYMLINK_NOFOLLOW) ? O_NOFOLLOW : 0));
    }
    if (pin < 0) return -errno;
    if (!readable_image(pin) || !valid(n)) {
        close(pin);
        return -EACCES;
    }
    struct image** slot = image_slot(n->pid);
    if (!*slot) {
        if (ptrace(PTRACE_SEIZE, n->pid, NULL, PTRACE_O_TRACEEXEC | PTRACE_O_EXITKILL)) {
            close(pin);
            return -EACCES;
        }
        *slot = calloc(1, sizeof **slot);
        if (!*slot) fail("track remote exec");
        (*slot)->tid = n->pid;
    } else {
        // A failed exec leaves the caller in its old image.
        close((*slot)->pin);
    }
    (*slot)->pin = pin;
    return 0;
}

static int check_mappings(pid_t pid, int pin) {
    char path[PATH_MAX], line[PATH_MAX + 256], previous[PATH_MAX] = {0};
    struct stat requested;
    if (fstat(pin, &requested)) return 0;
    char expected[PATH_MAX] = {0};
    if (requested.st_nlink && pinned_path(pin, expected)) return 0;
    snprintf(path, sizeof path, "/proc/%d/maps", pid);
    FILE* maps = fopen(path, "re");
    if (!maps) return 0;
    int found = 0;
    while (fgets(line, sizeof line, maps)) {
        unsigned maj, min;
        unsigned long long ino;
        int start = 0;
        if (!strchr(line, '\n') ||
            sscanf(line, "%*s %*s %*s %x:%x %llu %n", &maj, &min, &ino, &start) != 3)
            goto deny;
        if (!ino) continue;
        dev_t dev = makedev(maj, min);
        found = 1;
        // maps reports the superblock device, not the subvolume's st_dev.
        char* name = line + start;
        name[strcspn(name, "\n")] = 0;
        if (ino == requested.st_ino && !requested.st_nlink && dev == requested.st_dev) continue;
        if (*name != '/' || strstr(name, "\\012") || strstr(name, " (deleted)")) goto deny;
        if (ino == requested.st_ino && !strcmp(name, expected)) continue;
        if (!strcmp(name, previous)) continue;
        // The kernel also opens ELF loaders and shebang interpreters itself.
        int fd = open(name, O_PATH | O_CLOEXEC);
        if (fd < 0) goto deny;
        struct stat st;
        int ok = !fstat(fd, &st) && st.st_ino == ino && !pinned_path(fd, previous) &&
                 !strcmp(name, previous) && readable_image(fd);
        close(fd);
        if (!ok) goto deny;
    }
    found = found && feof(maps);
    fclose(maps);
    return found;
deny:
    fclose(maps);
    return 0;
}

// A live Linux time namespace cannot change offsets without a kernel module.
// Have libc use clock syscalls instead of the vDSO, before the loader starts.
static void use_clock_syscalls(pid_t pid) {
    unsigned long regs[34];
    struct iovec buffer = {regs, sizeof regs};
    if (ptrace(PTRACE_GETREGSET, pid, NT_PRSTATUS, &buffer)) fail("read exec registers");
#if defined(__x86_64__)
    const unsigned stack = 19;  // rsp in Linux x86_64 pt_regs
#elif defined(__aarch64__)
    const unsigned stack = 31;  // sp in Linux arm64 user_pt_regs
#endif
    if (buffer.iov_len <= stack * sizeof(long)) fail("short exec registers");
    uintptr_t ptr = regs[stack];
    unsigned long argc;
    if (capture(pid, &argc, ptr, sizeof argc) != sizeof argc || argc > INT_MAX)
        fail("read exec arguments");
    ptr += (argc + 2) * sizeof(long);
    // The environment pointer array ends at the null before the auxiliary vector.
    unsigned long env;
    do {
        if (capture(pid, &env, ptr, sizeof env) != sizeof env) fail("read exec environment");
        ptr += sizeof env;
    } while (env);
    for (;;) {
        Elf64_auxv_t aux;
        if (capture(pid, &aux, ptr, sizeof aux) != sizeof aux) fail("read auxiliary vector");
        if (aux.a_type == AT_NULL) return;
        if (aux.a_type == AT_SYSINFO_EHDR) {
            if (ptrace(PTRACE_POKEDATA, pid, ptr, (unsigned long)AT_IGNORE))
                fail("select syscall clock");
            return;
        }
        ptr += sizeof aux;
    }
}

static void trace_stop(pid_t pid, int status) {
    unsigned event = (unsigned)status >> 16;
    if (event == PTRACE_EVENT_EXEC) {
        unsigned long tid;
        if (ptrace(PTRACE_GETEVENTMSG, pid, NULL, &tid)) fail("identify remote exec");
        struct image* image = *image_slot(tid);
        if (!image || !check_mappings(pid, image->pin)) {
            if (kill(pid, SIGKILL) && errno != ESRCH) fail("refuse remote image");
        } else if (pause_clock)
            use_clock_syscalls(pid);
        forget_image(tid);
        if (pid != (pid_t)tid) forget_image(pid);
        if (ptrace(PTRACE_DETACH, pid, NULL, 0) && errno != ESRCH) fail("release remote exec");
    } else if (event == PTRACE_EVENT_STOP && WSTOPSIG(status) != SIGTRAP) {
        if (ptrace(PTRACE_LISTEN, pid, NULL, 0) && errno != ESRCH) fail("remote group stop");
    } else if (ptrace(PTRACE_CONT, pid, NULL, event ? 0 : WSTOPSIG(status)) && errno != ESRCH)
        fail("resume remote exec");
}

struct entry {
    int dir;
    char path[PATH_MAX];
    char name[NAME_MAX + 1];
};

static int capture_entry(struct seccomp_notif* n, int dir, uint64_t ptr, struct entry* e) {
    char path[PATH_MAX];
    int error = path_arg(n, dir, ptr, path);
    if (error) return error;
    char* base = strrchr(path, '/');
    if (!base || !base[1] || !strcmp(base + 1, ".") || !strcmp(base + 1, "..") ||
        strlen(base + 1) > NAME_MAX)
        return -EINVAL;
    strcpy(e->name, base + 1);
    *base = 0;
    e->dir = open(*path ? path : "/", O_DIRECTORY | O_PATH | O_CLOEXEC);
    if (e->dir < 0) return -errno;
    error = pinned_path(e->dir, e->path);
    if (error) return error;
    size_t len = strlen(e->path), name_len = strlen(e->name);
    if (len + name_len + 2 > PATH_MAX) return -ENAMETOOLONG;
    if (len > 1) e->path[len++] = '/';
    memcpy(e->path + len, e->name, name_len + 1);
    return 0;
}

static int inject(struct seccomp_notif* n, int fd, int cloexec) {
    struct seccomp_notif_addfd add = {
        .id = n->id,
        .srcfd = fd,
        .newfd_flags = cloexec ? O_CLOEXEC : 0,
        .flags = SECCOMP_ADDFD_FLAG_SEND
    };
    int result = ioctl(listener, SECCOMP_IOCTL_NOTIF_ADDFD, &add);
    return result < 0 ? -errno : INT_MAX;
}

static int open_file(struct seccomp_notif* n, int dir, uint64_t ptr, int flags, mode_t mode) {
    char path[PATH_MAX];
    int error = path_arg(n, dir, ptr, path);
    if (error) return error;
    if ((flags & O_TMPFILE) == O_TMPFILE || (flags & O_ACCMODE) == 3) return -EINVAL;
    int writing = flags & (O_WRONLY | O_RDWR | O_TRUNC | O_CREAT);
    // CUDA reads its address space. Resolve "self" to the requester, never the broker.
    if (!writing && !strcmp(path, "/proc/self/maps")) {
        if (!approved('r', path) || !valid(n)) return -EACCES;
        snprintf(path, sizeof path, "/proc/%u/maps", n->pid);
        int maps = open(path, flags | O_CLOEXEC);
        if (maps < 0) return -errno;
        int result = inject(n, maps, flags & O_CLOEXEC);
        close(maps);
        return result;
    }
    char access = !writing ? 'r' : ((flags & O_ACCMODE) == O_WRONLY ? 'w' : 'b');
    int pin = open(path, O_PATH | O_CLOEXEC | (flags & (O_DIRECTORY | O_NOFOLLOW)));
    int file = -1;
    if (pin >= 0) {
        struct stat st;
        if (fstat(pin, &st) || pinned_path(pin, path))
            error = -EACCES;
        else if ((flags & (O_CREAT | O_EXCL)) == (O_CREAT | O_EXCL))
            error = -EEXIST;
        else if (S_ISLNK(st.st_mode))
            error = -ELOOP;
        else if (S_ISCHR(st.st_mode) && !strncmp(path, "/dev/", 5)) {
            // SSH runs without a controlling terminal. Shells probe it on startup.
            if (st.st_rdev == makedev(5, 0)) {
                close(pin);
                return -ENXIO;
            }
            if (!approved(access == 'r' ? 'R' : access == 'w' ? 'W' : 'B', path)) error = -EACCES;
            flags |= O_NOCTTY;
        } else if (!S_ISREG(st.st_mode) && !S_ISDIR(st.st_mode))
            error = -EACCES;
        else if (S_ISREG(st.st_mode) && st.st_nlink > 1 && (writing || st.st_uid == getuid()))
            error = -EACCES;
        else if (!(!writing && *ca_path && !strcmp(path, ca_path)) && !approved(access, path))
            error = -EACCES;
        if (!error && !valid(n)) error = -EACCES;
        if (!error) {
            char link[64];
            snprintf(link, sizeof link, "/proc/self/fd/%d", pin);
            file = open(link, (flags & ~(O_CREAT | O_EXCL | O_NOFOLLOW)) | O_CLOEXEC);
            if (file < 0) error = -errno;
        }
        close(pin);
    } else if (errno == ENOENT && (flags & O_CREAT)) {
        struct entry e = {.dir = -1};
        error = capture_entry(n, dir, ptr, &e);
        if (!error && (!approved(access, e.path) || !valid(n))) error = -EACCES;
        if (!error) {
            file = openat(e.dir, e.name, flags | O_EXCL | O_NOFOLLOW | O_CLOEXEC, mode & 0777);
            if (file < 0) error = -errno;
        }
        if (e.dir >= 0) close(e.dir);
    } else
        error = -errno;
    if (file >= 0) {
        error = inject(n, file, flags & O_CLOEXEC);
        close(file);
    }
    return error;
}

static int mutate(
    struct seccomp_notif* n,
    int dir,
    uint64_t ptr,
    char op,
    unsigned flags,
    int dest,
    uint64_t to
) {
    struct entry a = {.dir = -1}, b = {.dir = -1};
    int error = capture_entry(n, dir, ptr, &a);
    // Drivers try to refresh root-owned /dev/char links. Approval cannot grant DAC rights.
    if (!error && op == 'x' && faccessat(a.dir, ".", W_OK | X_OK, AT_EACCESS)) error = -errno;
    if (!error && op == 'm') {
        // Moving a directory could re-label an entire denied subtree.
        struct stat st;
        if (fstatat(a.dir, a.name, &st, AT_SYMLINK_NOFOLLOW))
            error = -errno;
        else if ((!S_ISREG(st.st_mode) && !S_ISLNK(st.st_mode)) || st.st_nlink != 1 || flags > 1)
            error = -EACCES;
        else
            error = capture_entry(n, dest, to, &b);
    }
    if (!error && (!approved(op == 'm' ? 'b' : 'w', a.path) ||
                   (op == 'm' && !approved('w', b.path)) || !valid(n)))
        error = -EACCES;
    if (!error) {
        int result;
        if (op == 'd')
            result = mkdirat(a.dir, a.name, flags & 0777);
        else if (op == 'm')
            result = syscall(SYS_renameat2, a.dir, a.name, b.dir, b.name, flags);
        else
            result = unlinkat(a.dir, a.name, flags);
        if (result < 0) error = -errno;
    }
    if (a.dir >= 0) close(a.dir);
    if (b.dir >= 0) close(b.dir);
    return error;
}

static int make_symlink(struct seccomp_notif* n, uint64_t target, int dir, uint64_t name) {
    char text[PATH_MAX], resolved[PATH_MAX];
    ssize_t size = capture(n->pid, text, target, sizeof text);
    if (size <= 0 || !memchr(text, 0, size)) return -EFAULT;
    struct entry link = {.dir = -1};
    int error = capture_entry(n, dir, name, &link);
    if (!error) {
        // Relative link targets resolve from the new link's parent, not the command's cwd.
        int pin = openat(link.dir, text, O_PATH | O_CLOEXEC);
        if (pin < 0)
            error = -errno;
        else {
            struct stat st;
            if (fstat(pin, &st) || (!S_ISDIR(st.st_mode) && !S_ISREG(st.st_mode)) ||
                pinned_path(pin, resolved) || !approved('r', resolved) ||
                !approved('w', link.path) || !valid(n))
                error = -EACCES;
            else if (symlinkat(text, link.dir, link.name))
                error = -errno;
            close(pin);
        }
    }
    if (link.dir >= 0) close(link.dir);
    return error;
}

static int resolver_address(const struct sockaddr_storage* addr) {
    FILE* config = fopen("/etc/resolv.conf", "re");
    if (!config) return 0;
    char line[512], name[INET6_ADDRSTRLEN], directive[32];
    int found = 0;
    while (fgets(line, sizeof line, config)) {
        if (sscanf(line, "%31s %45s", directive, name) != 2 || strcmp(directive, "nameserver"))
            continue;
        struct in6_addr ip;
        if (inet_pton(addr->ss_family, name, &ip) != 1) continue;
        if (addr->ss_family == AF_INET) {
            const struct sockaddr_in* v4 = (const void*)addr;
            found = !memcmp(&ip, &v4->sin_addr, sizeof v4->sin_addr);
        } else {
            const struct sockaddr_in6* v6 = (const void*)addr;
            found = !memcmp(&ip, &v6->sin6_addr, sizeof ip);
        }
        if (found) break;
    }
    fclose(config);
    return found;
}

static int dns_active;

// Inspect the kernel's datagram, not a name or response supplied by the child.
static void observe_dns(int fd) {
    if (!dns_active) return;
    int type;
    socklen_t len = sizeof type;
    if (!getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &len) && type == SOCK_DGRAM) {
        struct sockaddr_storage from = {0};
        len = sizeof from;
        unsigned char packet[8192];
        ssize_t size = recvfrom(
            fd, packet, sizeof packet, MSG_PEEK | MSG_DONTWAIT | MSG_TRUNC, (void*)&from, &len
        );
        const struct sockaddr_in* v4 = (const void*)&from;
        const struct sockaddr_in6* v6 = (const void*)&from;
        if (size >= 12 && size <= (ssize_t)sizeof packet && (packet[2] & 0x82) == 0x80 &&
            !(packet[3] & 15) &&
            ((from.ss_family == AF_INET && v4->sin_port == htons(53)) ||
             (from.ss_family == AF_INET6 && v6->sin6_port == htons(53))) &&
            resolver_address(&from))
            frame('D', packet, size);
    }
}

// Each pair carries the application and its pinned upstream socket. The broker
// can start that upstream only; it cannot substitute a destination from Host.
// Multiplexed HTTP requests can require independent upstream TCP connections.
enum { PAIRS_END = 64, STREAMS = 128, CHUNK = 16384 };
static struct stream {
    int fd, busy, reading, waiting, review, dialing, udp;
    pid_t caller;
    char endpoint[INET6_ADDRSTRLEN + 8];
    uint64_t cookie;
    struct sockaddr_storage destination;
    socklen_t length;
    size_t sent, size;
    char data[CHUNK];
} streams[STREAMS];

static void proxy_input(char kind, const char* data, size_t length) {
    unsigned id = (unsigned char)data[0];
    if (kind == 'j' && length == 2 && id >= PAIRS_END && id < STREAMS && !streams[id].busy) {
        unsigned origin = (unsigned char)data[1] | 1U;
        if (origin >= PAIRS_END || !streams[origin].busy || streams[origin].udp)
            fail("bad proxy origin");
        streams[id] = (struct stream){
            .busy = 1,
            .fd = -1,
            .destination = streams[origin].destination,
            .length = streams[origin].length
        };
    }
    if (id >= STREAMS || !streams[id].busy) fail("unknown stream");
    struct stream* s = &streams[id];
    if (kind == 'z') {
        for (unsigned i = id; i <= (id < PAIRS_END ? (id | 1U) : id); i++) {
            if (streams[i].fd >= 0) close(streams[i].fd);
            streams[i].busy = 0;
        }
        if (id >= PAIRS_END) frame('z', data, 1);
    } else if (kind == 'q') {
        s->review = 1;
    } else if (kind == 'j' && (id >= PAIRS_END || (id & 1)) && s->fd < 0) {
        s->fd = socket(
            s->destination.ss_family,
            (s->udp ? SOCK_DGRAM : SOCK_STREAM) | SOCK_CLOEXEC | SOCK_NONBLOCK,
            0
        );
        if (s->fd < 0 ||
            (connect(s->fd, (void*)&s->destination, s->length) && errno != EINPROGRESS))
            s->dialing = -1;
        else
            s->dialing = 1;
    } else if (kind == 'a') {
        s->waiting = 0;
    } else if (kind == 'x' && length == 1 && id >= PAIRS_END && !s->size && s->fd >= 0) {
        if (shutdown(s->fd, SHUT_WR) && errno != ENOTCONN) s->dialing = -1;
    } else if (kind == 'x' && !s->size && length > 1 && length <= CHUNK + 1) {
        memcpy(s->data, data + 1, length - 1);
        s->size = length - 1;
        s->sent = 0;
    } else
        fail("bad proxy frame");
}

static void proxy_poll(struct pollfd* fds) {
    for (unsigned char i = 0; i < STREAMS; i++) {
        struct stream* s = &streams[i];
        fds[i].fd = -1;
        if (!s->busy) continue;
        if (s->review) {
            char key[4];
            snprintf(key, sizeof key, "%u", i);
            s->review = 0;
            review('q', key, s->caller, s->endpoint);
        }
        if (s->dialing < 0) {
            frame('e', &i, 1);
            if (s->fd >= 0) close(s->fd);
            s->fd = -1;
            s->dialing = 0;
        }
        short events =
            (s->reading && !s->waiting ? POLLIN : 0) | (s->dialing || s->size ? POLLOUT : 0);
        if (events && s->fd >= 0) fds[i] = (struct pollfd){s->fd, events, 0};
    }
}

static void proxy_ready(struct pollfd* fds) {
    for (unsigned char i = 0; i < STREAMS; i++) {
        struct stream* s = &streams[i];
        if (!fds[i].revents || !s->busy || s->fd != fds[i].fd) continue;
        if (s->dialing) {
            int err;
            socklen_t len = sizeof err;
            if (getsockopt(s->fd, SOL_SOCKET, SO_ERROR, &err, &len) || err) {
                s->dialing = -1;
                continue;
            }
            s->dialing = 0;
            s->reading = 1;
            frame('j', &i, 1);
        }
        if (s->size) {
            ssize_t n = send(s->fd, s->data + s->sent, s->size - s->sent, MSG_DONTWAIT);
            if (n > 0) {
                s->sent += n;
                if (s->sent == s->size) {
                    s->size = 0;
                    frame('a', &i, 1);
                }
            } else if (errno != EAGAIN && errno != EINTR) {
                s->dialing = -1;
                continue;
            }
        }
        if (s->reading && !s->waiting) {
            unsigned char buf[CHUNK + 1] = {i};
            ssize_t n = recv(s->fd, buf + 1, CHUNK, MSG_DONTWAIT | (s->udp ? MSG_TRUNC : 0));
            if (n < 0 && (errno == EAGAIN || errno == EINTR)) continue;
            if (n < 0 || n > CHUNK) {
                s->dialing = -1;
                continue;
            }
            s->waiting = 1;
            if (!n) s->reading = 0;
            frame('x', buf, n + 1);
        }
    }
}

static int redirect_stream(
    int fd,
    const struct sockaddr_storage* addr,
    socklen_t len,
    const char* endpoint,
    char protocol,
    pid_t caller
) {
    unsigned char id = 0;
    while (id < PAIRS_END && streams[id].busy) id += 2;
    if (id == PAIRS_END) return -EMFILE;
    int family = addr->ss_family;
    int udp = protocol == 'Q';
    int server = socket(family, (udp ? SOCK_DGRAM : SOCK_STREAM) | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (server < 0) return -errno;
    union {
        struct sockaddr_in v4;
        struct sockaddr_in6 v6;
    } local = {0}, source = {0}, peer = {0};
    if (family == AF_INET) {
        local.v4.sin_family = AF_INET;
        local.v4.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    } else {
        local.v6.sin6_family = AF_INET6;
        local.v6.sin6_addr = in6addr_loopback;
    }
    int result = -EACCES;
    socklen_t size = len;
    if (bind(server, (void*)&local, len) || (!udp && listen(server, 1)) ||
        getsockname(server, (void*)&local, &size) ||
        (connect(fd, (void*)&local, len) && errno != EINPROGRESS) ||
        getsockname(fd, (void*)&source, &size))
        goto done;
    int client;
    uint64_t cookie = 0;
    if (udp) {
        size = sizeof cookie;
        if (getsockopt(fd, SOL_SOCKET, SO_COOKIE, &cookie, &size) ||
            connect(server, (void*)&source, len))
            goto done;
        client = server;
        server = -1;
    } else {
        client = accept4(server, (void*)&peer, &size, SOCK_CLOEXEC | SOCK_NONBLOCK);
        if (client < 0) goto done;
        if (size != len || memcmp(&source, &peer, len)) {
            close(client);
            goto done;
        }
    }
    streams[id] = (struct stream){
        .fd = client, .busy = 1, .reading = 1, .udp = udp, .cookie = cookie, .caller = caller
    };
    streams[id + 1] =
        (struct stream){.fd = -1, .busy = 1, .destination = *addr, .length = len, .udp = udp};
    strcpy(streams[id].endpoint, endpoint);
    char info[INET6_ADDRSTRLEN + 12];
    info[0] = id;
    info[1] = protocol;
    strcpy(info + 2, endpoint);
    frame('v', info, strlen(endpoint) + 2);
    result = 0;
done:
    if (server >= 0) close(server);
    return result;
}

static int network(struct seccomp_notif* n, int sending) {
    const __u64* a = n->data.args;
    size_t size = sending ? a[5] : a[2];
    uint64_t ptr = sending ? a[4] : a[1];
    struct sockaddr_storage address = {0};
    if (size > sizeof address || capture(n->pid, &address, ptr, size) != (ssize_t)size)
        return -EINVAL;
    char ip[INET6_ADDRSTRLEN], endpoint[INET6_ADDRSTRLEN + 8];
    uint16_t port;
    if (address.ss_family == AF_INET && size == sizeof(struct sockaddr_in)) {
        struct sockaddr_in* v4 = (void*)&address;
        if (!inet_ntop(AF_INET, &v4->sin_addr, ip, sizeof ip)) return -errno;
        port = ntohs(v4->sin_port);
    } else if (address.ss_family == AF_INET6 && size == sizeof(struct sockaddr_in6)) {
        struct sockaddr_in6* v6 = (void*)&address;
        if (IN6_IS_ADDR_V4MAPPED(&v6->sin6_addr) || v6->sin6_scope_id) return -EACCES;
        if (!inet_ntop(AF_INET6, &v6->sin6_addr, ip, sizeof ip)) return -errno;
        port = ntohs(v6->sin6_port);
    } else
        return -EACCES;
    if (!port) return -EACCES;
    snprintf(endpoint, sizeof endpoint, "%s %u", ip, port);
    int fd = duplicate(n->pid, a[0]);
    if (fd < 0) return -errno;
    int type;
    socklen_t len = sizeof type;
    int result = -EACCES;
    if (getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &len)) {
        result = -errno;
    } else {
        int dns = type == SOCK_STREAM && port == 53 && resolver_address(&address);
        int decision = review(
            type == SOCK_DGRAM ? 'u'
            : dns              ? 't'
                               : 'c',
            endpoint,
            n->pid,
            endpoint
        );
        if (!decision || !valid(n)) goto done;
        if (decision == 'A' || decision == 'P' || decision == 'H' || decision == 'S') {
            if (!sending && type == SOCK_STREAM && (decision == 'A' || decision == 'P'))
                result = redirect_stream(fd, &address, size, endpoint, decision, n->pid);
            if (!sending && type == SOCK_DGRAM && decision == 'S')
                result = redirect_stream(fd, &address, size, endpoint, 'Q', 0);
            goto done;
        }
        if (sending) {
            char payload[65536];
            if (type == SOCK_DGRAM && a[2] <= sizeof payload &&
                capture(n->pid, payload, a[1], a[2]) == (ssize_t)a[2]) {
                result =
                    sendto(fd, payload, a[2], MSG_NOSIGNAL | MSG_DONTWAIT, (void*)&address, size);
                if (result < 0) result = -errno;
            }
        } else if (dns)
            result = redirect_stream(fd, &address, size, endpoint, 'D', 0);
        else
            result = connect(fd, (void*)&address, size) < 0 ? -errno : 0;
        if (result >= 0 && type == SOCK_DGRAM && port == 53) dns_active = 1;
    }
done:
    close(fd);
    return result;
}

static struct stream* quic_peer(int fd) {
    uint64_t cookie;
    socklen_t len = sizeof cookie;
    if (getsockopt(fd, SOL_SOCKET, SO_COOKIE, &cookie, &len)) return NULL;
    for (int i = 0; i < PAIRS_END; i += 2)
        if (streams[i].busy && streams[i].udp && streams[i].cookie == cookie)
            return &streams[i + 1];
    return NULL;
}

static int deliver(struct seccomp_notif* n, uint64_t address, void* data, size_t size) {
    struct iovec here = {data, size}, there = {(void*)address, size};
    return valid(n) && process_vm_writev(n->pid, &here, 1, &there, 1, 0) == (ssize_t)size;
}

// QUIC verifies the sender on every datagram. Report the original peer, not
// the SSH relay's ephemeral loopback address. One packet is a valid mmsg batch.
static int receive_quic(struct seccomp_notif* n, int fd, struct stream* peer) {
    const __u64* a = n->data.args;
    int from = n->data.nr == SYS_recvfrom;
    int batch = n->data.nr == SYS_recvmmsg;
    struct msghdr msg = {0};
    struct iovec vec[16];
    if (from) {
        msg.msg_name = (void*)a[4];
        if (msg.msg_name &&
            capture(n->pid, &msg.msg_namelen, a[5], sizeof(socklen_t)) != sizeof(socklen_t))
            return -EFAULT;
        msg.msg_iovlen = 1;
        vec[0] = (struct iovec){(void*)a[1], a[2]};
    } else {
        if ((batch && !a[2]) || capture(n->pid, &msg, a[1], sizeof msg) != sizeof msg)
            return -EFAULT;
        size_t count = msg.msg_iovlen;
        if (!count || count > 16) return -EINVAL;
        size_t bytes = count * sizeof *vec;
        if (capture(n->pid, vec, (uintptr_t)msg.msg_iov, bytes) != (ssize_t)bytes) return -EFAULT;
    }
    if (!msg.msg_name) return INT_MAX;
    int flags = a[from || batch ? 3 : 2];
    char data[CHUNK];
    ssize_t size = recv(fd, data, sizeof data, MSG_DONTWAIT | (flags & MSG_PEEK));
    if (size < 0) return -errno;
    size_t copied = 0;
    for (size_t i = 0; i < (size_t)msg.msg_iovlen && copied < (size_t)size; i++) {
        size_t bytes = (size_t)size - copied;
        if (bytes > vec[i].iov_len) bytes = vec[i].iov_len;
        if (!deliver(n, (uintptr_t)vec[i].iov_base, data + copied, bytes)) return -EFAULT;
        copied += bytes;
    }
    socklen_t len = msg.msg_namelen < peer->length ? msg.msg_namelen : peer->length;
    if (!deliver(n, (uintptr_t)msg.msg_name, &peer->destination, len)) return -EFAULT;
    unsigned result = flags & MSG_TRUNC ? (size_t)size : copied;
    if (from) return deliver(n, a[5], &peer->length, sizeof(socklen_t)) ? (int)result : -EFAULT;
    msg.msg_namelen = peer->length;
    msg.msg_flags = copied < (size_t)size ? MSG_TRUNC : 0;
    msg.msg_controllen = 0;
    if (!deliver(n, a[1], &msg, sizeof msg)) return -EFAULT;
    if (!batch) return result;
    return deliver(n, a[1] + offsetof(struct mmsghdr, msg_len), &result, sizeof result) ? 1
                                                                                        : -EFAULT;
}

// QUIC clients use sendmsg on connected sockets. Copy the vector and send on
// the pinned socket only: never continue a mutable user-supplied destination.
static int send_connected(struct seccomp_notif* n) {
    struct msghdr msg;
    struct iovec vec[16];
    if (capture(n->pid, &msg, n->data.args[1], sizeof msg) != sizeof msg) return -EINVAL;
    size_t count = msg.msg_iovlen;
    if (!count || count > 16) return -EINVAL;
    size_t bytes = count * sizeof *vec;
    if (capture(n->pid, vec, (uintptr_t)msg.msg_iov, bytes) != (ssize_t)bytes) return -EFAULT;
    int fd = duplicate(n->pid, n->data.args[0]);
    if (fd < 0) return -errno;
    int result = -EACCES;
    struct stream* peer = quic_peer(fd);
    if (peer) {
        if (msg.msg_name) {
            struct sockaddr_storage address;
            if (msg.msg_namelen != peer->length ||
                capture(n->pid, &address, (uintptr_t)msg.msg_name, msg.msg_namelen) !=
                    msg.msg_namelen ||
                memcmp(&address, &peer->destination, msg.msg_namelen))
                goto done;
        }
        // curl batches QUIC datagrams using UDP segmentation offload. Preserve
        // the segment boundary without forwarding arbitrary control messages.
        union {
            struct cmsghdr header;
            char bytes[CMSG_SPACE(sizeof(uint16_t))];
        } control = {0};
        struct msghdr out = {0};
        if (msg.msg_controllen) {
            if ((size_t)msg.msg_controllen > sizeof control ||
                (size_t)msg.msg_controllen < CMSG_LEN(sizeof(uint16_t)) ||
                capture(n->pid, &control, (uintptr_t)msg.msg_control, msg.msg_controllen) !=
                    (ssize_t)msg.msg_controllen ||
                control.header.cmsg_level != IPPROTO_UDP ||
                control.header.cmsg_type != UDP_SEGMENT ||
                control.header.cmsg_len != CMSG_LEN(sizeof(uint16_t)))
                goto done;
            out.msg_control = &control;
            out.msg_controllen = sizeof control;
        }
        char data[65536];
        size_t used = 0;
        for (size_t j = 0; j < count; j++) {
            size_t size = vec[j].iov_len;
            if (size > sizeof data - used ||
                capture(n->pid, data + used, (uintptr_t)vec[j].iov_base, size) != (ssize_t)size)
                goto done;
            used += size;
        }
        if (!valid(n)) goto done;
        struct iovec payload = {.iov_base = data, .iov_len = used};
        out.msg_iov = &payload;
        out.msg_iovlen = 1;
        result = sendmsg(fd, &out, MSG_NOSIGNAL | MSG_DONTWAIT);
        if (result < 0) result = -errno;
    }
done:
    close(fd);
    return result;
}

// Mutate the checked inode even if a build renames it during a prompt.
static int change_output(struct seccomp_notif* n) {
    const __u64* a = n->data.args;
    char path[PATH_MAX];
    mode_t mode = a[2];
    struct timespec times[2];
    int stamp = n->data.nr == SYS_utimensat;
    if (stamp && a[2] && capture(n->pid, times, a[2], sizeof times) != sizeof times) return -EFAULT;
    int pin;
    if (n->data.nr == SYS_fchmod || (stamp && !a[1] && !a[3])) {
        pin = duplicate(n->pid, a[0]);
        mode = a[1];
    } else {
        int dir = a[0];
        uint64_t ptr = a[1];
#ifdef SYS_chmod
        if (n->data.nr == SYS_chmod || n->data.nr == SYS_truncate) {
            dir = AT_FDCWD;
            ptr = a[0];
            mode = a[1];
        }
#endif
        int flags = stamp || n->data.nr == SYS_fchmodat2 ? a[3] : 0;
        if (flags & ~AT_SYMLINK_NOFOLLOW) return -EPERM;
        int error = path_arg(n, dir, ptr, path);
        if (error) return error;
        pin = open(path, O_PATH | O_CLOEXEC | (flags ? O_NOFOLLOW : 0));
    }
    if (pin < 0) return -errno;
    struct stat st;
    int result = -EPERM;
    if (!fstat(pin, &st) && st.st_uid == getuid() && !(st.st_mode & 07000) &&
        ((S_ISREG(st.st_mode) && st.st_nlink == 1) || (stamp && S_ISDIR(st.st_mode))) &&
        !pinned_path(pin, path) && approved('w', path) && valid(n)) {
        if (stamp) result = utimensat(pin, "", a[2] ? times : NULL, AT_EMPTY_PATH) ? -errno : 0;
#ifdef SYS_truncate
        else if (n->data.nr == SYS_truncate) {
            char link[64];
            snprintf(link, sizeof link, "/proc/self/fd/%d", pin);
            result = truncate(link, a[1]) ? -errno : 0;
        }
#endif
        // Linkers set execute bits, package managers also remove read/write rights.
        else if (!(mode & 07000) && !(mode & ~st.st_mode & 0666))
            result = syscall(SYS_fchmodat2, pin, "", mode & 0777, AT_EMPTY_PATH) < 0 ? -errno : 0;
    }
    close(pin);
    return result;
}

// CUDA initializes a UVM listener even without peer IPC. Unlink it before
// listen so neither the requested abstract name nor a reachable port is published.
static int uvm_listener(struct seccomp_notif* n) {
    const __u64* a = n->data.args;
    int fd = duplicate(n->pid, a[0]);
    if (fd < 0) return -errno;
    struct sockaddr_un addr = {0};
    socklen_t len = sizeof addr;
    int result = -EACCES, type;
    if (getsockname(fd, (void*)&addr, &len) || addr.sun_family != AF_UNIX) goto out;
    len = sizeof type;
    if (getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &len) || type != SOCK_SEQPACKET) goto out;
    if (n->data.nr == SYS_listen) {
        if (addr.sun_path[0] == '/' && valid(n)) result = listen(fd, a[1]) ? -errno : 0;
        goto out;
    }
    struct sockaddr_un requested = {0};
    static const char prefix[] = "\0cuda-uvmfd-";
    if (a[2] > sizeof requested || capture(n->pid, &requested, a[1], a[2]) != (ssize_t)a[2] ||
        requested.sun_family != AF_UNIX || memcmp(requested.sun_path, prefix, sizeof prefix - 1))
        goto out;
    char dir[] = "/tmp/agent-uvm-XXXXXX";
    if (!valid(n)) goto out;
    if (!mkdtemp(dir)) {
        result = -errno;
        goto out;
    }
    snprintf(addr.sun_path, sizeof addr.sun_path, "%s/socket", dir);
    result = bind(fd, (void*)&addr, sizeof addr) ? -errno : 0;
    if (!result && unlink(addr.sun_path)) fail("unlink private UVM socket");
    if (rmdir(dir)) fail("remove private UVM directory");
out:
    close(fd);
    return result;
}

static int dispatch(struct seccomp_notif* n) {
    const __u64* a = n->data.args;
    switch (n->data.nr) {
#ifdef SYS_open
        case SYS_open:
            return open_file(n, AT_FDCWD, a[0], a[1], a[2]);
        case SYS_creat:
            return open_file(n, AT_FDCWD, a[0], O_WRONLY | O_CREAT | O_TRUNC, a[1]);
        case SYS_mkdir:
            return mutate(n, AT_FDCWD, a[0], 'd', a[1], 0, 0);
        case SYS_unlink:
            return mutate(n, AT_FDCWD, a[0], 'x', 0, 0, 0);
        case SYS_rmdir:
            return mutate(n, AT_FDCWD, a[0], 'x', AT_REMOVEDIR, 0, 0);
        case SYS_rename:
            return mutate(n, AT_FDCWD, a[0], 'm', 0, AT_FDCWD, a[1]);
        case SYS_symlink:
            return make_symlink(n, a[0], AT_FDCWD, a[1]);
        case SYS_truncate:
        case SYS_chmod:
#endif
        case SYS_utimensat:
        case SYS_fchmod:
        case SYS_fchmodat:
        case SYS_fchmodat2:
            return change_output(n);
        case SYS_symlinkat:
            return make_symlink(n, a[0], a[1], a[2]);
        case SYS_openat:
            return open_file(n, a[0], a[1], a[2], a[3]);
        case SYS_openat2: {
            struct open_how how;
            if (a[3] != sizeof how || capture(n->pid, &how, a[2], sizeof how) != sizeof how ||
                how.resolve || how.flags > INT_MAX)
                return -EINVAL;
            return open_file(n, a[0], a[1], how.flags, how.mode);
        }
        case SYS_mkdirat:
            return mutate(n, a[0], a[1], 'd', a[2], 0, 0);
        case SYS_unlinkat:
            return mutate(n, a[0], a[1], 'x', a[2], 0, 0);
#ifdef SYS_renameat
        case SYS_renameat:
            return mutate(n, a[0], a[1], 'm', 0, a[2], a[3]);
#endif
        case SYS_renameat2:
            return mutate(n, a[0], a[1], 'm', a[4], a[2], a[3]);
        case SYS_bind:
        case SYS_listen:
            return uvm_listener(n);
        case SYS_socket: {
            int type = a[1] & ~(SOCK_CLOEXEC | SOCK_NONBLOCK);
            if (a[0] == AF_UNIX) {
                if (type != SOCK_SEQPACKET || a[2]) return -EACCES;
            } else if (
                (a[0] != AF_INET && a[0] != AF_INET6) ||
                !((type == SOCK_STREAM && (!a[2] || a[2] == IPPROTO_TCP)) ||
                  (type == SOCK_DGRAM && (!a[2] || a[2] == IPPROTO_UDP)))
            )
                return -EACCES;
            int sock = socket(a[0], a[1] | SOCK_CLOEXEC, a[2]);
            if (sock < 0) return -errno;
            int result = inject(n, sock, a[1] & SOCK_CLOEXEC);
            close(sock);
            return result;
        }
        case SYS_connect:
            return network(n, 0);
        case SYS_sendto:
            return network(n, 1);
        case SYS_sendmsg:
            return send_connected(n);
        default:
            return -ENOSYS;
    }
}

// Absolute sleeps use the same timeline as clock_gettime. Leave other tasks
// and the SSH relay runnable while a thread waits for its deadline.
static struct sleeper {
    uint64_t id;
    int64_t deadline;
    clockid_t clock;
    struct sleeper* next;
}* sleepers;

static int wake_sleepers(void) {
    int timeout = -1;
    struct sleeper** slot = &sleepers;
    while (*slot) {
        struct sleeper* sleep = *slot;
        int64_t remaining = sleep->deadline - (now_ns(sleep->clock) - paused_ns);
        if (remaining <= 0 || ioctl(listener, SECCOMP_IOCTL_NOTIF_ID_VALID, &sleep->id) < 0) {
            struct seccomp_notif_resp reply = {.id = sleep->id};
            if (remaining <= 0 && listener >= 0 &&
                ioctl(listener, SECCOMP_IOCTL_NOTIF_SEND, &reply) < 0 && errno != ENOENT)
                fail("complete remote sleep");
            *slot = sleep->next;
            free(sleep);
        } else {
            int64_t ms = (remaining - 1) / 1000000 + 1;
            if (timeout < 0 || ms < timeout) timeout = ms > INT_MAX ? INT_MAX : (int)ms;
            slot = &sleep->next;
        }
    }
    return timeout;
}

static int clock_request(struct seccomp_notif* n, struct seccomp_notif_resp* reply) {
    const __u64* a = n->data.args;
    clockid_t clock = a[0];
    int basic = clock == CLOCK_MONOTONIC || clock == CLOCK_BOOTTIME;
    if (n->data.nr == SYS_clock_gettime &&
        (basic || clock == CLOCK_MONOTONIC_RAW || clock == CLOCK_MONOTONIC_COARSE)) {
        int64_t ns = now_ns(clock) - paused_ns;
        struct timespec ts = {.tv_sec = ns / SECOND, .tv_nsec = ns % SECOND};
        if (!deliver(n, a[1], &ts, sizeof ts)) reply->error = -EFAULT;
    } else if (n->data.nr == SYS_clock_nanosleep && basic && a[1] == TIMER_ABSTIME) {
        struct timespec ts;
        if (capture(n->pid, &ts, a[2], sizeof ts) != sizeof ts)
            reply->error = -EFAULT;
        else if (
            ts.tv_nsec < 0 || ts.tv_nsec >= SECOND || ts.tv_sec < 0 ||
            ts.tv_sec > (INT64_MAX - ts.tv_nsec) / SECOND
        )
            reply->error = -EINVAL;
        else {
            struct sleeper* sleep = malloc(sizeof *sleep);
            if (!sleep) fail("queue remote sleep");
            *sleep = (struct sleeper){n->id, ts.tv_sec * SECOND + ts.tv_nsec, clock, sleepers};
            sleepers = sleep;
            return 1;
        }
    } else
        reply->flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE;
    return 0;
}

static void notify(void) {
    struct seccomp_notif n = {0};
    if (ioctl(listener, SECCOMP_IOCTL_NOTIF_RECV, &n) < 0) {
        if (errno == EINTR || errno == ENOENT) return;
        fail("receive notification");
    }
    struct seccomp_notif_resp reply = {.id = n.id};
    // OpenSSH's sftp-server disables tracing. Keep a read-only handle to this
    // image for syscall capture without changing its dumpability or procfs ACLs.
    if (n.data.nr == SYS_prctl && n.data.args[0] == PR_SET_DUMPABLE && n.pid == (unsigned)child &&
        sftp_memory < 0) {
        char path[64];
        snprintf(path, sizeof path, "/proc/%u/mem", n.pid);
        sftp_memory = open(path, O_RDONLY | O_CLOEXEC);
        snprintf(path, sizeof path, "/proc/%u/cwd", n.pid);
        sftp_cwd = open(path, O_PATH | O_DIRECTORY | O_CLOEXEC);
        if (sftp_memory < 0 || sftp_cwd < 0) fail("SFTP argument capture");
    }
    if (n.data.nr == SYS_clock_gettime || n.data.nr == SYS_clock_nanosleep) {
        if (clock_request(&n, &reply)) return;
    } else if (n.data.nr == SYS_recvfrom || n.data.nr == SYS_recvmsg || n.data.nr == SYS_recvmmsg) {
        int fd = duplicate(n.pid, n.data.args[0]);
        struct stream* peer = fd < 0 ? NULL : quic_peer(fd);
        int result = peer ? receive_quic(&n, fd, peer) : INT_MAX;
        if (fd >= 0) {
            if (!peer) observe_dns(fd);
            close(fd);
        }
        if (result == INT_MAX)
            reply.flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE;
        else if (result < 0)
            reply.error = result;
        else
            reply.val = result;
    } else if (n.data.nr == SYS_execve || n.data.nr == SYS_execveat) {
        reply.error = prepare_exec(&n);
        if (!reply.error) reply.flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE;
    } else if (n.data.nr == SYS_prctl || (n.data.nr == SYS_sendto && !n.data.args[4]))
        reply.flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE;
    else {
        int result = dispatch(&n);
        if (result == INT_MAX) return;
        if (result < 0)
            reply.error = result;
        else
            reply.val = result;
    }
    if (ioctl(listener, SECCOMP_IOCTL_NOTIF_SEND, &reply) < 0 && errno != ENOENT)
        fail("answer notification");
}

static void trust_certificate(char* pem, size_t size) {
    if (snprintf(ca_path, sizeof ca_path, "%s/.agent-sandbox-remote/ca-XXXXXX", home) >= PATH_MAX)
        _exit(125);
    int fd = mkstemp(ca_path);
    if (fd < 0) _exit(125);
    transfer(fd, pem, size, 1);
    if (close(fd)) fail("remote certificate");
    const char* vars[] = {
        "SSL_CERT_FILE",
        "REQUESTS_CA_BUNDLE",
        "CURL_CA_BUNDLE",
        "GIT_SSL_CAINFO",
        "NODE_EXTRA_CA_CERTS",
        NULL
    };
    for (int i = 0; vars[i]; ++i)
        if (setenv(vars[i], ca_path, 1)) fail("remote trust environment");
}

int main(int argc, char** argv) {
    if (argc != 2 || strcmp(argv[1], "--v9")) return 125;
    const char* login_home = getenv("HOME");
    if (!login_home || login_home[0] != '/') return 125;
    int dir = open(login_home, O_PATH | O_DIRECTORY | O_CLOEXEC);
    if (dir < 0 || pinned_path(dir, home)) return 125;
    close(dir);
    int rules = confinement_rules();
    frame('R', home, strlen(home));
    char kind, command[131072];
    uint32_t size;
    do {
        transfer(0, &kind, 1, 0);
        transfer(0, &size, 4, 0);
        size = ntohl(size);
        if (size >= sizeof command) return 125;
        transfer(0, command, size, 0);
        if (memchr(command, 0, size)) return 125;
        command[size] = 0;
        if (kind == 'T') trust_certificate(command, size);
        if (kind == 'P' && !size) pause_clock = 1;
    } while (kind == 'T' || (kind == 'P' && !size));
    if (size ? kind != 'C' : kind != 'S') return 125;
    int in[2], out[2], handoff[2];
    if (pipe2(in, O_CLOEXEC) || pipe2(out, O_CLOEXEC) || pipe2(handoff, O_CLOEXEC)) fail("pipe");
    child = fork();
    if (child < 0) fail("fork");
    if (!child) {
        if (setpgid(0, 0) || prctl(PR_SET_PDEATHSIG, SIGKILL) || dup2(in[0], 0) < 0 ||
            dup2(out[1], 1) < 0)
            fail("child setup");
        close(handoff[0]);
        if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) || syscall(SYS_landlock_restrict_self, rules, 0))
            fail("Landlock enforcement");
        close(rules);
        int fd = arm(kind == 'S');
        transfer(handoff[1], &fd, sizeof fd, 1);
        raise(SIGSTOP);
        if (kind == 'S')
            execl("/usr/libexec/openssh/sftp-server", "sftp-server", NULL);
        else
            execl("/bin/sh", "sh", "-c", command, NULL);
        fail("remote exec");
    }
    close(rules);
    close(in[0]);
    close(out[1]);
    close(handoff[1]);
    input = in[1];
    int number, status;
    transfer(handoff[0], &number, sizeof number, 0);
    close(handoff[0]);
    if (waitpid(child, &status, WUNTRACED) != child || !WIFSTOPPED(status)) fail("child stopped");
    listener = duplicate(child, number);
    sigset_t mask;
    sigemptyset(&mask);
    sigaddset(&mask, SIGCHLD);
    if (sigprocmask(SIG_BLOCK, &mask, NULL)) fail("block SIGCHLD");
    int changes = signalfd(-1, &mask, SFD_CLOEXEC);
    if (changes < 0) fail("watch remote exec");
    if (listener < 0 || kill(child, SIGCONT)) fail("listener handoff");
    signal(SIGPIPE, SIG_IGN);
    int ended = 0;
    while (!ended || out[0] >= 0) {
        struct pollfd fds[5 + STREAMS] = {
            {0, POLLIN, 0},
            {out[0], POLLIN, 0},
            {credit ? -1 : input, POLLOUT, 0},
            {listener, POLLIN, 0},
            {changes, POLLIN, 0}
        };
        proxy_poll(fds + 5);
        if (poll(fds, 5 + STREAMS, wake_sleepers()) < 0) {
            if (errno == EINTR) continue;
            fail("poll");
        }
        proxy_ready(fds + 5);
        if (fds[0].revents) receive();
        if (fds[1].revents) {
            char buf[32768];
            ssize_t n = read(out[0], buf, sizeof buf);
            if (n < 0) fail("stdout");
            if (n)
                frame('o', buf, n);
            else {
                close(out[0]);
                out[0] = -1;
            }
        }
        if (fds[2].revents & POLLERR) {
            close(input);
            input = -1;
        } else if (fds[2].revents & POLLOUT) {
            credit = 1;
            frame('i', NULL, 0);
        }
        if (fds[3].revents & POLLIN) notify();
        if (fds[4].revents) {
            struct signalfd_siginfo signal_info;
            transfer(changes, &signal_info, sizeof signal_info, 0);
            int change;
            pid_t pid;
            while ((pid = waitpid(-1, &change, __WALL | WNOHANG)) > 0) {
                if (WIFSTOPPED(change)) {
                    trace_stop(pid, change);
                    continue;
                }
                forget_image(pid);
                if (pid != child) continue;
                status = change;
                kill(-child, SIGKILL);
                ended = 1;
                close(listener);
                listener = -1;
            }
            if (pid < 0 && errno != ECHILD) fail("wait");
        }
    }
    if (*ca_path) unlink(ca_path);
    return WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status);
}
