#!/usr/bin/env python3
"""Write the system-call list of `rsandbox-sys` from the kernel's own headers.

A cell may make the calls on a list, and no other. This script holds the
list, by name, and writes it by number for every machine architecture into
`crates/rsandbox-sys/src/linux/syscalls.rs`, with the machine-code
identifiers that seccomp checks. It writes `docs/system-calls.md` from the
same list, for people. No number is typed by hand but the two of C-SKY,
whose headers Debian does not ship; `--libc` checks them.

    # The headers of every architecture, as `make headers_install` writes
    # them: on Debian, from the package linux-libc-dev. gcc is needed too.
    python3 -I tools/syscalls.py --out crates/rsandbox-sys/src/linux/syscalls.rs \
        --doc docs/system-calls.md

    # compare with the libc crate, architecture by architecture
    python3 -I tools/syscalls.py --check --libc ~/.cargo/registry/src/*/libc-*/src

**Every call has to be sorted.** A call the headers have and this script does
not name stops it: a new kernel brings new calls, and a person decides which
of them a cell may make. Until then a cell answers `ENOSYS` to them, as a
kernel without them does.

With `--check` nothing is written: the numbers are compared with those of the
libc crate for every architecture both know, and a matrix is printed. libc
publishes no MIPS n32 numbers.
"""
import argparse
import pathlib
import re
import shutil
import subprocess
import sys

# Each row: a name, the header it comes from, and the number the header
# counts from. MIPS headers write a number as a sum with a base that differs
# per ABI; every other header holds the final numbers.
TABLES = [
    ("x86_64", "x86/asm/unistd_64.h", 0),
    ("x86", "x86/asm/unistd_32.h", 0),
    ("arm", "arm/asm/unistd-eabi.h", 0),
    ("aarch64", "arm64/asm/unistd_64.h", 0),
    ("riscv64", "riscv/asm/unistd_64.h", 0),
    ("riscv32", "riscv/asm/unistd_32.h", 0),
    ("loongarch64", "loongarch/asm/unistd_64.h", 0),
    ("generic_32", "asm-generic/unistd.h", 0),
    ("powerpc", "powerpc/asm/unistd_32.h", 0),
    ("powerpc64", "powerpc/asm/unistd_64.h", 0),
    ("s390x", "s390/asm/unistd_64.h", 0),
    ("mips_o32", "mips/asm/unistd_o32.h", 4000),
    ("mips_n32", "mips/asm/unistd_n32.h", 6000),
    ("mips_n64", "mips/asm/unistd_n64.h", 5000),
    ("sparc", "sparc/asm/unistd_32.h", 0),
    ("sparc64", "sparc/asm/unistd_64.h", 0),
    ("m68k", "m68k/asm/unistd_32.h", 0),
]

# Which Rust targets each row describes. Each entry is a list of `cfg` leaves.
ROWS = {
    "x86_64": [['target_arch = "x86_64"']],
    "x86": [['target_arch = "x86"']],
    "arm": [['target_arch = "arm"']],
    "aarch64": [['target_arch = "aarch64"']],
    "riscv64": [['target_arch = "riscv64"']],
    "riscv32": [['target_arch = "riscv32"']],
    "loongarch64": [['target_arch = "loongarch64"']],
    # The architectures whose own headers Debian does not ship. Both take the
    # shared table as it is; C-SKY adds the calls of EXTRA.
    "generic_32": [['target_arch = "csky"'], ['target_arch = "hexagon"']],
    "powerpc": [['target_arch = "powerpc"']],
    "powerpc64": [['target_arch = "powerpc64"']],
    "s390x": [['target_arch = "s390x"']],
    "mips_o32": [['target_arch = "mips"']],
    "mips_n32": [['target_arch = "mips64"', 'target_abi = "abin32"']],
    "mips_n64": [['target_arch = "mips64"', 'not(target_abi = "abin32")']],
    "sparc": [['target_arch = "sparc"']],
    "sparc64": [['target_arch = "sparc64"']],
    "m68k": [['target_arch = "m68k"']],
}

# `arch/csky/include/uapi/asm/unistd.h`: the first two of the numbers the
# shared table leaves to each architecture. Hexagon gives them to no call.
EXTRA = {"generic_32": {"set_thread_area": 244, "cacheflush": 245}}

# The seccomp machine-code identifier of each Rust target: cfg leaves and the
# name in <linux/audit.h>.
AUDIT = [
    (['target_arch = "x86_64"'], "AUDIT_ARCH_X86_64", "x86-64"),
    (['target_arch = "x86"'], "AUDIT_ARCH_I386", "x86, 32-bit"),
    (['target_arch = "aarch64"'], "AUDIT_ARCH_AARCH64", "ARM, 64-bit"),
    (['target_arch = "arm"', 'target_endian = "little"'], "AUDIT_ARCH_ARM", "ARM, 32-bit, little-endian"),
    (['target_arch = "arm"', 'target_endian = "big"'], "AUDIT_ARCH_ARMEB", "ARM, 32-bit, big-endian"),
    (['target_arch = "riscv32"'], "AUDIT_ARCH_RISCV32", "RISC-V, 32-bit"),
    (['target_arch = "riscv64"'], "AUDIT_ARCH_RISCV64", "RISC-V, 64-bit"),
    (['target_arch = "powerpc"'], "AUDIT_ARCH_PPC", "PowerPC, 32-bit"),
    (['target_arch = "powerpc64"', 'target_endian = "big"'], "AUDIT_ARCH_PPC64", "PowerPC, 64-bit, big-endian"),
    (['target_arch = "powerpc64"', 'target_endian = "little"'], "AUDIT_ARCH_PPC64LE", "PowerPC, 64-bit, little-endian"),
    (['target_arch = "s390x"'], "AUDIT_ARCH_S390X", "s390x"),
    (['target_arch = "mips"', 'target_endian = "big"'], "AUDIT_ARCH_MIPS", "MIPS, o32, big-endian"),
    (['target_arch = "mips"', 'target_endian = "little"'], "AUDIT_ARCH_MIPSEL", "MIPS, o32, little-endian"),
    (['target_arch = "mips64"', 'target_abi = "abin32"', 'target_endian = "big"'], "AUDIT_ARCH_MIPS64N32", "MIPS, n32, big-endian"),
    (['target_arch = "mips64"', 'target_abi = "abin32"', 'target_endian = "little"'], "AUDIT_ARCH_MIPSEL64N32", "MIPS, n32, little-endian"),
    (['target_arch = "mips64"', 'not(target_abi = "abin32")', 'target_endian = "big"'], "AUDIT_ARCH_MIPS64", "MIPS, n64, big-endian"),
    (['target_arch = "mips64"', 'not(target_abi = "abin32")', 'target_endian = "little"'], "AUDIT_ARCH_MIPSEL64", "MIPS, n64, little-endian"),
    (['target_arch = "loongarch64"'], "AUDIT_ARCH_LOONGARCH64", "LoongArch, 64-bit"),
    (['target_arch = "sparc"'], "AUDIT_ARCH_SPARC", "SPARC, 32-bit"),
    (['target_arch = "sparc64"'], "AUDIT_ARCH_SPARC64", "SPARC, 64-bit"),
    (['target_arch = "m68k"'], "AUDIT_ARCH_M68K", "m68k"),
    (['target_arch = "csky"'], "AUDIT_ARCH_CSKY", "C-SKY"),
    (['target_arch = "hexagon"'], "AUDIT_ARCH_HEXAGON", "Hexagon"),
]

# ---- what a cell may call ----------------------------------------------------

# What every cell may call, whatever its arguments, by what it is for. A name
# one architecture has and another has not is the same call in an older or a
# wider shape: `fstatat64`, `clock_gettime64`.
ALLOWED = [
    ("Files", "reading, writing and copying what is open, and opening it", """
        read write open openat openat2 creat close close_range lseek llseek _llseek pread64 pwrite64 readv writev preadv
        pwritev preadv2 pwritev2 readahead fadvise64 fadvise64_64 arm_fadvise64_64 sync_file_range sync_file_range2
        arm_sync_file_range copy_file_range sendfile sendfile64 splice tee vmsplice fallocate truncate truncate64
        ftruncate ftruncate64 fsync fdatasync sync syncfs flock fcntl fcntl64 dup dup2 dup3 pipe pipe2 memfd_create"""),
    ("Names and directories", "what a file is called and what is known of it; what may be changed is for the mounts and Landlock to say", """
        stat stat64 lstat lstat64 fstat fstat64 fstatat64 newfstatat statx oldstat oldlstat oldfstat statfs statfs64
        fstatfs fstatfs64 access faccessat faccessat2 readlink readlinkat getdents getdents64 readdir getcwd chdir
        fchdir mkdir mkdirat rmdir unlink unlinkat rename renameat renameat2 link linkat symlink symlinkat mknod
        mknodat chmod fchmod fchmodat fchmodat2 chown fchown lchown fchownat chown32 fchown32 lchown32 umask utime
        utimes utimensat utimensat_time64 futimesat getxattr lgetxattr fgetxattr listxattr llistxattr flistxattr
        setxattr lsetxattr fsetxattr removexattr lremovexattr fremovexattr inotify_init inotify_init1
        inotify_add_watch inotify_rm_watch"""),
    ("Memory", "a process's own", """
        mmap mmap2 munmap mprotect mremap madvise brk msync mincore mlock mlock2 munlock mlockall munlockall
        pkey_alloc pkey_free pkey_mprotect membarrier mseal map_shadow_stack cacheflush getpagesize"""),
    ("Processes and threads", "of the cell: it has a process namespace of its own", """
        fork vfork execve execveat execv exit exit_group wait4 waitpid waitid kill tkill tgkill getpid getppid gettid
        getpgid getpgrp setpgid getsid setsid pidfd_open pidfd_send_signal set_tid_address set_robust_list
        get_robust_list rseq futex futex_time64 futex_waitv personality prctl arch_prctl set_thread_area
        get_thread_area seccomp swapcontext riscv_hwprobe riscv_flush_icache kern_features memory_ordering sysmips
        atomic_cmpxchg_32 atomic_barrier uprobe uretprobe"""),
    ("Scheduling and limits", "", """
        sched_yield sched_get_priority_max sched_get_priority_min sched_getaffinity sched_setaffinity sched_getattr
        sched_setattr sched_getparam sched_setparam sched_getscheduler sched_setscheduler sched_rr_get_interval
        sched_rr_get_interval_time64 getpriority setpriority nice ioprio_get ioprio_set getcpu getrusage times
        getrlimit ugetrlimit setrlimit prlimit64 sysinfo uname olduname oldolduname getdomainname"""),
    ("Users and groups", "a cell has one user, and holds no capability", """
        getuid geteuid getgid getegid getresuid getresgid getgroups setuid setgid setreuid setregid setresuid
        setresgid setgroups setfsuid setfsgid capget capset getuid32 geteuid32 getgid32 getegid32 getresuid32
        getresgid32 getgroups32 setuid32 setgid32 setreuid32 setregid32 setresuid32 setresgid32 setgroups32
        setfsuid32 setfsgid32"""),
    ("Signals", "", """
        rt_sigaction rt_sigprocmask rt_sigreturn rt_sigpending rt_sigsuspend rt_sigtimedwait rt_sigtimedwait_time64
        rt_sigqueueinfo rt_tgsigqueueinfo sigaltstack signalfd signalfd4 pause restart_syscall signal sigaction
        sigpending sigprocmask sigreturn sigsuspend"""),
    ("Time", "reading it and waiting", """
        clock_gettime clock_gettime64 clock_getres clock_getres_time64 clock_nanosleep clock_nanosleep_time64
        nanosleep gettimeofday time alarm getitimer setitimer timer_create timer_delete timer_getoverrun
        timer_gettime timer_gettime64 timer_settime timer_settime64 timerfd_create timerfd_gettime
        timerfd_gettime64 timerfd_settime timerfd_settime64"""),
    ("Waiting for several things", "", """
        select _newselect pselect6 pselect6_time64 poll ppoll ppoll_time64 epoll_create epoll_create1 epoll_ctl
        epoll_wait epoll_pwait epoll_pwait2 eventfd eventfd2"""),
    ("Sockets", "what a socket reaches is for the network namespace, Landlock and the rules for the calls looked at below", """
        bind connect accept accept4 getsockname getpeername socketpair recv recvfrom recvmsg recvmmsg
        recvmmsg_time64 shutdown setsockopt getsockopt"""),
    ("Messages and shared memory", "of the cell's own: it has an IPC namespace", """
        shmget shmat shmdt shmctl semget semop semctl semtimedop semtimedop_time64 msgget msgsnd msgrcv msgctl ipc
        mq_open mq_unlink mq_timedsend mq_timedsend_time64 mq_timedreceive mq_timedreceive_time64 mq_notify
        mq_getsetattr"""),
    ("Random numbers", "", "getrandom"),
    ("Locks of its own", "a program in a cell may put itself under more rules, never fewer",
        "landlock_create_ruleset landlock_add_rule landlock_restrict_self"),
]

# The calls the filter names one by one: kernel name, Rust name, what the call
# does, and what a cell gets.
#
#   "refuse"    EPERM: a program is told that it may not
#   "missing"   ENOSYS: the C library has another way
#   "inspect"   the filter looks at the arguments
#   "use"       allowed; named because rSandBox calls it by number
#   a group     opened by `--calls` and by a profile; see GROUPS
CALLS = [
    ("mount", "Mount", "Add a filesystem to this mount namespace", "refuse"),
    ("umount", "Umount", "Remove a filesystem from this mount namespace", "refuse"),
    ("umount2", "Umount2", "Remove a filesystem from this mount namespace", "refuse"),
    ("pivot_root", "PivotRoot", "Change the root of this mount namespace", "refuse"),
    ("chroot", "Chroot", "Change the root directory of this process", "refuse"),
    ("open_tree", "OpenTree", "New mount interface: get a handle on a mount", "refuse"),
    ("move_mount", "MoveMount", "New mount interface: attach a mount", "refuse"),
    ("mount_setattr", "MountSetattr", "New mount interface: change what a mount allows", "refuse"),
    ("fsopen", "Fsopen", "New mount interface: start creating a filesystem", "refuse"),
    ("fsconfig", "Fsconfig", "New mount interface: set parameters of a filesystem", "refuse"),
    ("fsmount", "Fsmount", "New mount interface: get a handle on a new filesystem", "refuse"),
    ("fspick", "Fspick", "New mount interface: get a handle on an existing filesystem", "refuse"),
    ("open_tree_attr", "OpenTreeAttr", "New mount interface: get a handle on a mount, with attributes", "refuse"),
    ("unshare", "Unshare", "Enter new namespaces", "refuse"),
    ("setns", "Setns", "Join the namespaces of another process", "refuse"),
    ("init_module", "InitModule", "Load code into the kernel", "refuse"),
    ("finit_module", "FinitModule", "Load code into the kernel from a file", "refuse"),
    ("delete_module", "DeleteModule", "Remove code from the kernel", "refuse"),
    ("kexec_load", "KexecLoad", "Load another kernel to boot into", "refuse"),
    ("kexec_file_load", "KexecFileLoad", "Load another kernel to boot into, from a file", "refuse"),
    ("reboot", "Reboot", "Restart or halt the machine", "refuse"),
    ("swapon", "Swapon", "Add swap space", "refuse"),
    ("swapoff", "Swapoff", "Remove swap space", "refuse"),
    ("acct", "Acct", "Turn on process accounting", "refuse"),
    ("quotactl", "Quotactl", "Manage disk quotas", "refuse"),
    ("quotactl_fd", "QuotactlFd", "Manage disk quotas through a descriptor", "refuse"),
    ("nfsservctl", "Nfsservctl", "Command the kernel's NFS server", "refuse"),
    ("sethostname", "Sethostname", "Name the machine", "refuse"),
    ("setdomainname", "Setdomainname", "Name the domain of the machine", "refuse"),
    ("vhangup", "Vhangup", "Hang up the terminal", "refuse"),
    ("settimeofday", "Settimeofday", "Set the clock of the machine", "refuse"),
    ("stime", "Stime", "Set the clock of the machine, as programs once did", "refuse"),
    ("clock_settime", "ClockSettime", "Set a clock of the machine", "refuse"),
    ("clock_settime64", "ClockSettime64", "Set a clock of the machine", "refuse"),
    ("adjtimex", "Adjtimex", "Tune the clock of the machine", "refuse"),
    ("clock_adjtime", "ClockAdjtime", "Tune a clock of the machine", "refuse"),
    ("clock_adjtime64", "ClockAdjtime64", "Tune a clock of the machine", "refuse"),
    ("bpf", "Bpf", "Load a BPF program into the kernel", "refuse"),
    ("perf_event_open", "PerfEventOpen", "Open performance counters", "refuse"),
    ("userfaultfd", "Userfaultfd", "Handle page faults from user space", "refuse"),
    ("keyctl", "Keyctl", "Manage the kernel keyring", "refuse"),
    ("add_key", "AddKey", "Add a key to the kernel keyring", "refuse"),
    ("request_key", "RequestKey", "Ask the kernel to look up a key", "refuse"),
    ("io_uring_setup", "IoUringSetup", "Create an io_uring ring; its operations bypass system-call filters", "refuse"),
    ("io_uring_enter", "IoUringEnter", "Run operations of an io_uring ring", "refuse"),
    ("io_uring_register", "IoUringRegister", "Change an io_uring ring", "refuse"),
    ("syslog", "Syslog", "Read or clear the kernel's message buffer", "refuse"),
    ("open_by_handle_at", "OpenByHandleAt", "Open a file by its number, past every directory above it", "refuse"),
    ("fanotify_init", "FanotifyInit", "Watch whole filesystems", "refuse"),
    ("fanotify_mark", "FanotifyMark", "Say what to watch of a filesystem", "refuse"),
    ("clone3", "Clone3", "Create a process or thread; its flags lie behind a pointer, where no filter can look", "missing"),
    ("vm86", "Vm86", "Enter virtual 8086 mode", "refuse"),
    ("vm86old", "Vm86old", "Enter virtual 8086 mode, as programs once did", "refuse"),
    ("modify_ldt", "ModifyLdt", "Change the segment table", "refuse"),
    ("ioperm", "Ioperm", "Open access to I/O ports", "refuse"),
    ("iopl", "Iopl", "Open access to all I/O ports", "refuse"),
    ("ptrace", "Ptrace", "Trace another process, and change it", "debug"),
    ("process_vm_readv", "ProcessVmReadv", "Read the memory of another process", "debug"),
    ("process_vm_writev", "ProcessVmWritev", "Write the memory of another process", "debug"),
    ("pidfd_getfd", "PidfdGetfd", "Take a copy of a descriptor of another process", "debug"),
    ("kcmp", "Kcmp", "Compare what two processes hold", "debug"),
    ("io_setup", "IoSetup", "Make a context for asynchronous reads and writes", "aio"),
    ("io_destroy", "IoDestroy", "Remove such a context", "aio"),
    ("io_submit", "IoSubmit", "Start asynchronous reads and writes", "aio"),
    ("io_cancel", "IoCancel", "Stop one", "aio"),
    ("io_getevents", "IoGetevents", "Wait for them", "aio"),
    ("io_pgetevents", "IoPgetevents", "Wait for them, with signals", "aio"),
    ("io_pgetevents_time64", "IoPgeteventsTime64", "Wait for them, with signals", "aio"),
    ("get_mempolicy", "GetMempolicy", "Ask on which node of the machine memory is placed", "numa"),
    ("set_mempolicy", "SetMempolicy", "Say on which node of the machine memory is placed", "numa"),
    ("set_mempolicy_home_node", "SetMempolicyHomeNode", "Say which node comes first", "numa"),
    ("mbind", "Mbind", "Place a range of memory on a node", "numa"),
    ("migrate_pages", "MigratePages", "Move the memory of a process to other nodes", "numa"),
    ("move_pages", "MovePages", "Move single pages to other nodes", "numa"),
    ("clone", "Clone", "Create a process or thread; refused when it asks for namespaces", "inspect"),
    ("ioctl", "Ioctl", "Control a device; refused for the two requests that put input into a terminal", "inspect"),
    ("socket", "Socket", "Make a socket; looked at by its family and type where the network is the host's", "inspect"),
    ("listen", "Listen", "Wait for connections on a socket; refused where the network is the host's and nothing may listen", "inspect"),
    ("socketcall", "Socketcall", "The old multiplexer of the socket calls on some 32-bit machines; missing where the network is the host's", "inspect"),
    ("send", "Send", "Send data to a socket; refused where the network is the host's and the flags ask for Fast Open", "inspect"),
    ("sendto", "Sendto", "Send data to a socket; refused where the network is the host's and the flags ask for Fast Open", "inspect"),
    ("sendmsg", "Sendmsg", "Send a message on a socket; refused where the network is the host's and the flags ask for Fast Open", "inspect"),
    ("sendmmsg", "Sendmmsg", "Send many messages on a socket; refused where the network is the host's and the flags ask for Fast Open", "inspect"),
    ("landlock_create_ruleset", "LandlockCreateRuleset", "Create a set of Landlock rules", "use"),
    ("landlock_add_rule", "LandlockAddRule", "Add a rule to a Landlock ruleset", "use"),
    ("landlock_restrict_self", "LandlockRestrictSelf", "Apply a Landlock ruleset to the calling process", "use"),
]

# The groups a cell can be given by name: the Rust name, what gets it, what it
# is for, and the answer without it. ENOSYS where a program has another way on
# a kernel built without the calls; EPERM where it should say that it may not.
GROUPS = {
    "debug": ("Debug", "gdb, strace, py-spy, and the leak check of a program built with AddressSanitizer", "EPERM"),
    "aio": ("Aio", "databases and servers that read and write through libaio", "ENOSYS"),
    "numa": ("Numa", "programs that place their memory on the nodes of a large machine", "ENOSYS"),
}

# What no cell may call, and a program is told the kernel does not have.
MISSING = [
    ("What the mounts, the namespaces and the security modules of the system look like", """
        listmount statmount listns lsm_get_self_attr lsm_set_self_attr lsm_list_modules name_to_handle_at sysfs
        ustat"""),
    ("New calls a program must do without on most kernels today", """
        setxattrat getxattrat listxattrat removexattrat file_getattr file_setattr cachestat futex_wake futex_wait
        futex_requeue memfd_secret process_madvise process_mrelease"""),
    ("Calls of old programs, which the C library no longer makes", """
        uselib _sysctl remap_file_pages sgetmask ssetmask bdflush lookup_dcookie create_module get_kernel_syms
        query_module epoll_ctl_old epoll_wait_old timerfd sched_get_affinity sched_set_affinity perfctr
        utrap_install cachectl"""),
    ("Calls for the hardware of one machine", """
        rtas spu_create spu_run subpage_prot switch_endian sys_debug_setcontext pciconfig_iobase pciconfig_read
        pciconfig_write s390_guarded_storage s390_pci_mmio_read s390_pci_mmio_write s390_runtime_instr
        s390_sthyi"""),
    ("Numbers kept for calls the kernel does not have", """
        afs_syscall break ftime getpmsg gtty idle lock mpx multiplexer prof profil putpmsg security stty syscall
        tuxcall ulimit vserver reserved82 reserved177 reserved193 reserved221 unused18 unused28 unused59 unused84
        unused109 unused150"""),
]

SPDX = "// SPDX-License-Identifier: AGPL-3.0-or-later\n// SPDX-FileCopyrightText: 2026 The rSandBox Project and contributors\n"


def read_header(path, base):
    """One header of system-call numbers: name -> number."""
    numbers = {}
    for line in path.read_text().splitlines():
        # `#define __NR_read 0`, `(__NR_Linux + 0)`, and in the shared table
        # `__NR3264_lseek 62`, a call that is as wide as the machine.
        found = re.match(r"#define\s+__NR(?:3264)?_(\w+)\s+(?:\(\s*__NR_\w+\s*\+\s*)?(\d+)\)?\s*$", line)
        if not found or found.group(1) in ("Linux", "SYSCALL_BASE", "syscalls", "arch_specific_syscall"):
            continue
        name = {"fstatat": "newfstatat"}.get(found.group(1), found.group(1))
        number = base + int(found.group(2))
        if numbers.get(name, number) != number:
            sys.exit(f"{path}: {name} has two numbers")
        numbers[name] = number
    if len(numbers) < 250:
        sys.exit(f"{path}: {len(numbers)} calls, which is too few to be the table")
    return numbers


def read_private(path):
    """The calls private to ARM, above its table: name -> number."""
    text = path.read_text()
    base = int(re.search(r"#define\s+__ARM_NR_BASE\s+\(__NR_SYSCALL_BASE\s*\+\s*(0x[0-9a-fA-F]+)\)", text).group(1), 16)
    return {f"ARM {name}": base + int(number)
            for name, number in re.findall(r"#define\s+__ARM_NR_(\w+)\s+\(__ARM_NR_BASE\s*\+\s*(\d+)\)", text)}


def read_audit():
    """The value of every macro of <linux/audit.h>, expanded."""
    defines = {}
    said = subprocess.run(["gcc", "-E", "-dM", "-include", "linux/audit.h", "-"], input="", text=True,
                          stdout=subprocess.PIPE, check=True).stdout
    for line in said.splitlines():
        found = re.match(r"#define\s+(\w+)\s+(.+?)\s*$", line)
        if found:
            defines[found.group(1)] = found.group(2)

    def value(name):
        text = defines[name]
        for _ in range(16):
            expanded = re.sub(
                r"\b(EM_\w+|__AUDIT_ARCH_\w+)\b",
                lambda found: f"({defines[found.group(1)]})",
                text,
            )
            if expanded == text:
                break
            text = expanded
        if not re.fullmatch(r"[0-9a-fA-FxX()| ]+", text):
            sys.exit(f"{name} does not reduce to a number: {text}")
        return eval(text, {"__builtins__": {}}, {})  # only digits, parentheses and |

    return value


def names(text):
    return text.split()


def load(uapi, include):
    """Every row, {call: number}; the release the headers are of; and the audit lookup."""
    tables = {}
    for row, file, base in TABLES:
        path = (include if file.startswith("asm-generic/") else uapi) / file
        if not path.is_file():
            sys.exit(f"missing {path}")
        tables[row] = read_header(path, base)
        for name, number in EXTRA.get(row, {}).items():
            if number in tables[row].values():
                sys.exit(f"{row}: {number} is taken")
            tables[row][name] = number
    tables["arm"].update(read_private(uapi / "arm/asm/unistd.h"))
    version = (include / "linux/version.h").read_text()
    major, minor = (re.search(rf"LINUX_VERSION_{part} (\d+)", version).group(1) for part in ("MAJOR", "PATCHLEVEL"))
    return tables, f"{major}.{minor}", read_audit()


def sort_out(tables):
    """Every call the headers have must be sorted once, and every sorted call must be in the headers."""
    where = {}
    for what, text in ([("allowed", text) for _, _, text in ALLOWED] + [("missing", text) for _, text in MISSING]):
        for name in names(text):
            where.setdefault(name, []).append(what)
    for name, _, _, kind in CALLS:
        if kind != "use":
            where.setdefault(name, []).append(kind)
    twice = sorted(name for name, kinds in where.items() if len(kinds) > 1)
    known = {name for table in tables.values() for name in table if not name.startswith("ARM ")}
    unsorted = sorted(known - set(where))
    unknown = sorted(set(where) - known)
    for names_, what in ((twice, "sorted twice"), (unsorted, "not sorted: say whether a cell may make them"),
                         (unknown, "sorted, and no kernel header has them")):
        if names_:
            sys.exit(f"{what}: {' '.join(names_)}")


def runs(numbers):
    """Numbers as runs from the first to the last."""
    found = []
    for number in sorted(numbers):
        if found and found[-1][1] == number - 1:
            found[-1][1] = number
        else:
            found.append([number, number])
    return [tuple(run) for run in found]


def allowed_numbers(table):
    """The numbers of one row that every cell may call."""
    wanted = {name for _, _, text in ALLOWED for name in names(text)}
    return {number for name, number in table.items() if name in wanted or name.startswith("ARM ")}


def matrix(tables):
    """call -> {row: number}."""
    return {name: {row: table[name] for row, table in tables.items() if name in table} for name, *_ in CALLS}


def cfg(leaves):
    """A Rust `cfg` condition for one target: every leaf must hold."""
    return leaves[0] if len(leaves) == 1 else "all(" + ", ".join(leaves) + ")"


def cfg_any(targets):
    """A Rust `cfg` condition that holds for each of several targets."""
    conditions = [cfg(leaves) for leaves in targets]
    return conditions[0] if len(conditions) == 1 else "any(" + ", ".join(conditions) + ")"


def write_rust(tables, release, audit, out):
    numbers = matrix(tables)
    by_refusal = {}
    for name, rust, _, refusal in CALLS:
        by_refusal.setdefault(refusal, []).append(rust)

    lines = [
        SPDX,
        "",
        "//! The system calls a cell may make, by number, one row per machine architecture.",
        "//!",
        "//! GENERATED FILE. `tools/syscalls.py` holds the list by name, and writes this",
        f"//! file from the kernel's own headers, of Linux {release}; do not edit it. The",
        "//! kernel gives a number out only once, so older kernels match wherever they",
        "//! have the call at all.",
        "",
        "use super::seccomp::Group;",
        "",
    ]
    lines += [
        "/// A system call rSandBox refers to by name.",
        "#[derive(Debug, Clone, Copy, PartialEq, Eq)]",
        "#[allow(clippy::enum_variant_names)]",
        "pub enum Call {",
    ]
    for name, rust, what, _ in CALLS:
        lines.append(f"    /// `{name}(2)`: {what[0].lower() + what[1:]}.")
        lines.append(f"    {rust},")
    lines += [
        "}",
        "",
        "impl Call {",
        "    /// Every call this table knows.",
        "    pub const ALL: [Call; %d] = [" % len(CALLS),
    ]
    for _, rust, _, _ in CALLS:
        lines.append(f"        Call::{rust},")
    lines += [
        "    ];",
        "",
        "    /// The error a cell gets instead of this call, or `None` when a cell",
        "    /// may make it, or may make it with some arguments and not with others.",
        "    pub fn refusal(self) -> Option<libc::c_int> {",
        "        match self {",
    ]
    answers = {"refuse": "EPERM", "missing": "ENOSYS"} | {name: error for name, (_, _, error) in GROUPS.items()}
    for error in ("EPERM", "ENOSYS"):
        kinds = [rust for _, rust, _, kind in CALLS if answers.get(kind) == error]
        lines.append("            " + " | ".join(f"Self::{rust}" for rust in kinds))
        lines.append("            => Some(libc::%s)," % error)
    lines.append("            " + " | ".join(f"Self::{rust}" for rust in by_refusal["use"] + by_refusal["inspect"]))
    lines += [
        "            => None,",
        "        }",
        "    }",
        "",
        "    /// The group that opens this call, where one does.",
        "    pub fn group(self) -> Option<Group> {",
        "        match self {",
    ]
    for name, (rust, _, _) in GROUPS.items():
        lines.append("            " + " | ".join(f"Self::{call}" for call in by_refusal[name]))
        lines.append(f"            => Some(Group::{rust}),")
    lines += [
        "            _ => None,",
        "        }",
        "    }",
        "",
        "    /// The number of this call on the architecture this program was built",
        "    /// for, or -1 where the kernel has no such call there.",
        "    pub fn number(self) -> libc::c_long {",
        "        TABLE",
        "            .iter()",
        "            .find_map(|(call, number)| (*call == self).then_some(*number))",
        "            .unwrap_or(-1)",
        "    }",
        "}",
        "",
    ]
    for row, file, _ in TABLES:
        present = [(rust, numbers[name][row]) for name, rust, _, _ in CALLS if row in numbers[name]]
        lines += [
            f"/// The numbers of Linux on {row.replace('_', '-')} (`{file}`).",
            f"#[cfg({cfg_any(ROWS[row])})]",
            "const TABLE: &[(Call, libc::c_long)] = &[",
        ]
        lines += [f"    (Call::{rust}, {number})," for rust, number in present]
        lines += ["];", ""]

    for row, _, _ in TABLES:
        where = row.replace("_", "-")
        lines += [
            f"/// The numbers every cell may call on {where}, whatever the arguments, as",
            "/// runs from the first to the last, in order.",
            f"#[cfg({cfg_any(ROWS[row])})]",
            "pub const ALLOWED: &[(u32, u32)] = &[",
        ]
        lines += [f"    ({first}, {last})," for first, last in runs(allowed_numbers(tables[row]))]
        highest = max(number for name, number in tables[row].items() if not name.startswith("ARM "))
        lines += [
            "];",
            "",
            f"/// The highest number Linux {release} gives to a call on {where}.",
            f"#[cfg({cfg_any(ROWS[row])})]",
            f"pub const HIGHEST: u32 = {highest};",
            "",
        ]
    lines.append("/// The identifier seccomp gives to the machine code of this program.")
    for leaves, macro, description in AUDIT:
        digits = f"{audit(macro):08x}"
        lines += [
            f"/// {description}: `{macro}`.",
            f"#[cfg({cfg(leaves)})]",
            f"const AUDIT_ARCH: Option<u32> = Some(0x{digits[:4]}_{digits[4:]});",
        ]
    everywhere = ", ".join(cfg(leaves) for leaves, _, _ in AUDIT)
    lines += [
        "/// An architecture without cells.",
        f"#[cfg(not(any({everywhere})))]",
        "const AUDIT_ARCH: Option<u32> = None;",
        "",
        "/// The identifier seccomp gives to the machine code of this program, or",
        "/// `None` on an architecture rSandBox has no table for.",
        "pub fn audit_arch() -> Option<u32> {",
        "    AUDIT_ARCH",
        "}",
        "",
        "/// Whether calls of the x32 ABI carry the machine-code tag of this program.",
        "/// They do on x86-64, where the kernel may have the x32 ABI built in.",
        "#[cfg(target_arch = \"x86_64\")]",
        "pub const X32_SHARES_THE_MACHINE_CODE: bool = true;",
        "/// Whether calls of the x32 ABI carry the machine-code tag of this program.",
        "#[cfg(not(target_arch = \"x86_64\"))]",
        "pub const X32_SHARES_THE_MACHINE_CODE: bool = false;",
        "",
        "/// Which argument of `clone(2)` holds the flags. On s390x the kernel takes",
        "/// the stack pointer first.",
        "#[cfg(target_arch = \"s390x\")]",
        "pub const CLONE_FLAGS_ARGUMENT: u32 = 1;",
        "/// Which argument of `clone(2)` holds the flags.",
        "#[cfg(not(target_arch = \"s390x\"))]",
        "pub const CLONE_FLAGS_ARGUMENT: u32 = 0;",
        "",
    ]
    out.write_text("\n".join(lines), encoding="utf-8", newline="\n")
    # Rust format, so that regenerating never fails `cargo fmt --check`.
    if shutil.which("rustfmt"):
        subprocess.run(["rustfmt", "--edition", "2024", str(out)], check=True)
    else:
        print("rustfmt not found: the file is written unformatted")


def write_doc(tables, release, out):
    """The same list for people."""
    def code(listed):
        return ", ".join(f"`{name}`" for name in listed)

    def row(*cells):
        return "| " + " | ".join(cells) + " |"

    allowed = {name for _, _, text in ALLOWED for name in names(text)}
    here = tables["x86_64"]
    lines = [
        "<!-- GENERATED FILE. tools/syscalls.py writes it from the list the filter is made of; do not edit it. -->",
        "",
        "# The system calls of a cell",
        "",
        "A cell may make the calls on this list, and no other. The seccomp filter of",
        "every cell is made from it, for every machine architecture, and a call that is",
        "not on it does not reach the kernel: not one the list refuses, not one it has",
        "never heard of, and not one a later kernel adds.",
        "",
        f"The names are those of Linux {release}. On x86-64 it has {len(here)} of them, and a cell may",
        f"make {len(allowed & set(here))} whatever their arguments. A name one architecture has and",
        "another has not is the same call in an older or a wider shape.",
        "",
        "## Allowed",
        "",
        row("For", "Calls"), row("---", "---"),
    ]
    lines += [row(what + (f": {why}" if why else ""), code(names(text))) for what, why, text in ALLOWED]
    lines += [
        "",
        "On 32-bit ARM the calls private to the machine as well: " + code(sorted(
            name.removeprefix("ARM ") for name in tables["arm"] if name.startswith("ARM "))) + ".",
        "",
        "`uprobe` and `uretprobe` are made by the kernel's own trampolines when a tool of",
        "the host traces a program in a cell, and by nothing else; refusing them would",
        "break the program and hide nothing.",
        "",
        "## Allowed by their arguments",
        "",
        row("Call", "What it does, and when it is refused"), row("---", "---"),
    ]
    lines += [row(f"`{name}`", what) for name, _, what, kind in CALLS if kind == "inspect"]
    lines += [
        "",
        "## Allowed where asked for",
        "",
        "Three groups are closed unless `--calls GROUP` or the `calls` of a profile opens",
        "them. What was opened is in the record, as `calls`.",
        "",
        row("Group", "For", "Calls", "Without it"), row("---", "---", "---", "---"),
    ]
    lines += [row(f"`{group}`", what, code(name for name, _, _, kind in CALLS if kind == group), f"`{error}`")
              for group, (_, what, error) in GROUPS.items()]
    lines += [
        "",
        "## Refused",
        "",
        "`EPERM`: the program is told that it may not. Most of these the kernel refuses a",
        "process without capabilities anyway, and the filter keeps it from being asked.",
        "",
        row("Call", "What it does"), row("---", "---"),
    ]
    lines += [row(f"`{name}`", what) for name, _, what, kind in CALLS if kind == "refuse"]
    lines += [
        "",
        "## Missing",
        "",
        "`ENOSYS`: the program is told that the kernel has no such call, and does what it",
        "does on a kernel without it. So is every number that no name here has.",
        "",
        row("What", "Calls"), row("---", "---"),
    ]
    lines += [row(f"`{name}`: {what[0].lower() + what[1:]}", f"`{name}`") for name, _, what, kind in CALLS if kind == "missing"]
    lines += [row(what, code(names(text))) for what, text in MISSING]
    lines += [
        "",
        "Calls made in another machine code, such as 32-bit calls on a 64-bit machine, end",
        "the process.",
        "",
        "## When a program needs a call that is not here",
        "",
        "It says `Operation not permitted` or `Function not implemented`. To see which call",
        "it was, run it under strace in a cell that may trace:",
        "",
        "```bash",
        "rsandbox run --profile workspace --calls debug --rw \"$PWD\" --cwd \"$PWD\" -- strace -f -Z COMMAND",
        "```",
        "",
        "`-Z` shows the calls that failed. If a program you use needs one that is missing",
        "here, open an issue with the call and the program: the list is in",
        "`tools/syscalls.py`, a line per kind.",
        "",
    ]
    out.write_text("\n".join(lines), encoding="utf-8", newline="\n")


LIBC_ROWS = [
    # The libc crate keeps the numbers of several architectures in one file,
    # so each file names the kernel rows it may describe.
    ({"x86_64"}, r"x86_64/(?:not_x32|mod)\.rs$"),
    ({"x86"}, r"/x86/mod\.rs$|/x86\.rs$"),
    ({"arm"}, r"/arm/mod\.rs$|/arm\.rs$"),
    ({"aarch64"}, r"/aarch64(?:/mod\.rs|\.rs)$"),
    ({"riscv64"}, r"/riscv64(?:/mod\.rs|\.rs)$"),
    ({"riscv32"}, r"/riscv32(?:/mod\.rs|\.rs)$"),
    ({"loongarch64"}, r"/loongarch64(?:/mod\.rs|\.rs)$"),
    ({"generic_32"}, r"/(?:csky|hexagon)(?:/mod\.rs|\.rs)$"),
    ({"powerpc64", "powerpc"}, r"powerpc64(?:/mod\.rs|\.rs)$"),
    ({"powerpc"}, r"powerpc(?:/mod\.rs|\.rs)$"),
    ({"s390x"}, r"s390x(?:/mod\.rs|\.rs)$"),
    ({"mips_n64", "mips_n32"}, r"mips64(?:el)?(?:/mod\.rs|\.rs)$"),
    ({"mips_o32"}, r"mips32/mod\.rs$|mips(?:el)?(?:/mod\.rs|\.rs)$"),
    ({"sparc64"}, r"sparc64(?:/mod\.rs|\.rs)$"),
    ({"sparc"}, r"/sparc/mod\.rs$"),
    ({"m68k"}, r"m68k/mod\.rs$"),
]


def other_shapes(name):
    """The names of a call in its other shapes.

    On m68k the libc crate gives several calls the number of a wider or an
    older shape: `chown` that of `chown32`, `futex` that of `futex_time64`,
    `stat` that of `oldstat`. The kernel's `umount` is the old one there, and
    the C library's is the kernel's `umount2`. A cell gets the same answer to
    every shape of a call.
    """
    return [f"{name}32", f"{name}64", f"{name}_time64", f"old{name}", f"u{name}", f"_new{name}"] + (
        ["umount2"] if name == "umount" else [])


def check(tables, libc):
    """Compare with the libc crate; return the number of real mismatches."""
    numbers = {}
    for row, table in tables.items():
        for name, number in table.items():
            numbers.setdefault(name, {})[row] = number
    wanted = set(numbers)

    def kernel_numbers(name, row):
        found = [numbers[name][row]] if row in numbers[name] else []
        return found + [numbers[other][row] for other in other_shapes(name) if row in numbers.get(other, {})]

    compared = {row: 0 for row in numbers["mount"]}
    only_libc = set()
    mismatches = 0
    # libc writes some numbers as a sum, for example `5000 + 160` for MIPS n64.
    pattern = re.compile(r"pub const SYS_(\w+): c_long = (\d+)(?: \+ (\d+))?;")
    for path in sorted((libc / "unix" / "linux_like").rglob("*.rs")):
        text = path.as_posix()
        rows = next((rows for rows, needle in LIBC_ROWS if re.search(needle, text)), None)
        if rows is None:
            continue
        for name, first, second in pattern.findall(path.read_text()):
            if name not in wanted:
                continue
            number = int(first) + int(second or 0)
            # A file that serves several rows holds the numbers of each in
            # its own block, so one matching row clears the number.
            matches = [row for row in sorted(rows) if number in kernel_numbers(name, row)]
            for row in matches:
                compared[row] += 1
            if not any(row in numbers[name] for row in rows):
                only_libc.add((name, tuple(sorted(rows)), number))
            elif not matches:
                shown = ", ".join(f"{row} {numbers[name][row]}" for row in sorted(rows) if row in numbers[name])
                print(f"  MISMATCH {name}: kernel {shown}; libc {number}")
                mismatches += 1
    for name, rows, number in sorted(only_libc):
        print(f"  libc lists {name} = {number} for {', '.join(rows)}; the kernel has no such call there")
    print("numbers compared with libc, per architecture: "
          + ", ".join(f"{row} {count}" for row, count in compared.items()))
    return mismatches


def print_matrix(tables):
    numbers = matrix(tables)
    rows = [row for row, *_ in TABLES]
    print("call".ljust(22) + "".join(row[:9].rjust(10) for row in rows))
    for name, *_ in CALLS:
        print(name.ljust(22) + "".join(
            (str(numbers[name][row]) if row in numbers[name] else "-").rjust(10) for row in rows
        ))


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--uapi", type=pathlib.Path, default="/usr/lib/linux/uapi", help="the directory with a directory of headers per architecture")
    parser.add_argument("--include", type=pathlib.Path, default="/usr/include", help="the directory with asm-generic and linux/version.h")
    parser.add_argument("--out", type=pathlib.Path, help="the Rust file to write")
    parser.add_argument("--doc", type=pathlib.Path, help="the page for people to write")
    parser.add_argument("--check", action="store_true", help="compare with libc and print a matrix; write nothing")
    parser.add_argument("--libc", type=pathlib.Path, help="the `src` directory of the libc crate")
    args = parser.parse_args()
    tables, release, audit = load(args.uapi, args.include)
    sort_out(tables)
    if args.check:
        print_matrix(tables)
        if args.libc:
            if mismatches := check(tables, args.libc):
                sys.exit(f"{mismatches} mismatches with libc")
            print("every number libc has matches the kernel's headers")
        return
    if not (args.out or args.doc):
        sys.exit("give --out, --doc or --check")
    if args.out:
        write_rust(tables, release, audit, args.out)
        print(f"wrote {args.out}")
    if args.doc:
        write_doc(tables, release, args.doc)
        print(f"wrote {args.doc}")


if __name__ == "__main__":
    main()
