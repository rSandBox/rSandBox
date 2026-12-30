<!-- GENERATED FILE. tools/syscalls.py writes it from the list the filter is made of; do not edit it. -->

# The system calls of a cell

A cell may make the calls on this list, and no other. The seccomp filter of
every cell is made from it, for every machine architecture, and a call that is
not on it does not reach the kernel: not one the list refuses, not one it has
never heard of, and not one a later kernel adds.

The names are those of Linux 6.19. On x86-64 it has 384 of them, and a cell may
make 273 whatever their arguments. A name one architecture has and
another has not is the same call in an older or a wider shape.

## Allowed

| For | Calls |
| --- | --- |
| Files: reading, writing and copying what is open, and opening it | `read`, `write`, `open`, `openat`, `openat2`, `creat`, `close`, `close_range`, `lseek`, `llseek`, `_llseek`, `pread64`, `pwrite64`, `readv`, `writev`, `preadv`, `pwritev`, `preadv2`, `pwritev2`, `readahead`, `fadvise64`, `fadvise64_64`, `arm_fadvise64_64`, `sync_file_range`, `sync_file_range2`, `arm_sync_file_range`, `copy_file_range`, `sendfile`, `sendfile64`, `splice`, `tee`, `vmsplice`, `fallocate`, `truncate`, `truncate64`, `ftruncate`, `ftruncate64`, `fsync`, `fdatasync`, `sync`, `syncfs`, `flock`, `fcntl`, `fcntl64`, `dup`, `dup2`, `dup3`, `pipe`, `pipe2`, `memfd_create` |
| Names and directories: what a file is called and what is known of it; what may be changed is for the mounts and Landlock to say | `stat`, `stat64`, `lstat`, `lstat64`, `fstat`, `fstat64`, `fstatat64`, `newfstatat`, `statx`, `oldstat`, `oldlstat`, `oldfstat`, `statfs`, `statfs64`, `fstatfs`, `fstatfs64`, `access`, `faccessat`, `faccessat2`, `readlink`, `readlinkat`, `getdents`, `getdents64`, `readdir`, `getcwd`, `chdir`, `fchdir`, `mkdir`, `mkdirat`, `rmdir`, `unlink`, `unlinkat`, `rename`, `renameat`, `renameat2`, `link`, `linkat`, `symlink`, `symlinkat`, `mknod`, `mknodat`, `chmod`, `fchmod`, `fchmodat`, `fchmodat2`, `chown`, `fchown`, `lchown`, `fchownat`, `chown32`, `fchown32`, `lchown32`, `umask`, `utime`, `utimes`, `utimensat`, `utimensat_time64`, `futimesat`, `getxattr`, `lgetxattr`, `fgetxattr`, `listxattr`, `llistxattr`, `flistxattr`, `setxattr`, `lsetxattr`, `fsetxattr`, `removexattr`, `lremovexattr`, `fremovexattr`, `inotify_init`, `inotify_init1`, `inotify_add_watch`, `inotify_rm_watch` |
| Memory: a process's own | `mmap`, `mmap2`, `munmap`, `mprotect`, `mremap`, `madvise`, `brk`, `msync`, `mincore`, `mlock`, `mlock2`, `munlock`, `mlockall`, `munlockall`, `pkey_alloc`, `pkey_free`, `pkey_mprotect`, `membarrier`, `mseal`, `map_shadow_stack`, `cacheflush`, `getpagesize` |
| Processes and threads: of the cell: it has a process namespace of its own | `fork`, `vfork`, `execve`, `execveat`, `execv`, `exit`, `exit_group`, `wait4`, `waitpid`, `waitid`, `kill`, `tkill`, `tgkill`, `getpid`, `getppid`, `gettid`, `getpgid`, `getpgrp`, `setpgid`, `getsid`, `setsid`, `pidfd_open`, `pidfd_send_signal`, `set_tid_address`, `set_robust_list`, `get_robust_list`, `rseq`, `futex`, `futex_time64`, `futex_waitv`, `personality`, `prctl`, `arch_prctl`, `set_thread_area`, `get_thread_area`, `seccomp`, `swapcontext`, `riscv_hwprobe`, `riscv_flush_icache`, `kern_features`, `memory_ordering`, `sysmips`, `atomic_cmpxchg_32`, `atomic_barrier`, `uprobe`, `uretprobe` |
| Scheduling and limits | `sched_yield`, `sched_get_priority_max`, `sched_get_priority_min`, `sched_getaffinity`, `sched_setaffinity`, `sched_getattr`, `sched_setattr`, `sched_getparam`, `sched_setparam`, `sched_getscheduler`, `sched_setscheduler`, `sched_rr_get_interval`, `sched_rr_get_interval_time64`, `getpriority`, `setpriority`, `nice`, `ioprio_get`, `ioprio_set`, `getcpu`, `getrusage`, `times`, `getrlimit`, `ugetrlimit`, `setrlimit`, `prlimit64`, `sysinfo`, `uname`, `olduname`, `oldolduname`, `getdomainname` |
| Users and groups: a cell has one user, and holds no capability | `getuid`, `geteuid`, `getgid`, `getegid`, `getresuid`, `getresgid`, `getgroups`, `setuid`, `setgid`, `setreuid`, `setregid`, `setresuid`, `setresgid`, `setgroups`, `setfsuid`, `setfsgid`, `capget`, `capset`, `getuid32`, `geteuid32`, `getgid32`, `getegid32`, `getresuid32`, `getresgid32`, `getgroups32`, `setuid32`, `setgid32`, `setreuid32`, `setregid32`, `setresuid32`, `setresgid32`, `setgroups32`, `setfsuid32`, `setfsgid32` |
| Signals | `rt_sigaction`, `rt_sigprocmask`, `rt_sigreturn`, `rt_sigpending`, `rt_sigsuspend`, `rt_sigtimedwait`, `rt_sigtimedwait_time64`, `rt_sigqueueinfo`, `rt_tgsigqueueinfo`, `sigaltstack`, `signalfd`, `signalfd4`, `pause`, `restart_syscall`, `signal`, `sigaction`, `sigpending`, `sigprocmask`, `sigreturn`, `sigsuspend` |
| Time: reading it and waiting | `clock_gettime`, `clock_gettime64`, `clock_getres`, `clock_getres_time64`, `clock_nanosleep`, `clock_nanosleep_time64`, `nanosleep`, `gettimeofday`, `time`, `alarm`, `getitimer`, `setitimer`, `timer_create`, `timer_delete`, `timer_getoverrun`, `timer_gettime`, `timer_gettime64`, `timer_settime`, `timer_settime64`, `timerfd_create`, `timerfd_gettime`, `timerfd_gettime64`, `timerfd_settime`, `timerfd_settime64` |
| Waiting for several things | `select`, `_newselect`, `pselect6`, `pselect6_time64`, `poll`, `ppoll`, `ppoll_time64`, `epoll_create`, `epoll_create1`, `epoll_ctl`, `epoll_wait`, `epoll_pwait`, `epoll_pwait2`, `eventfd`, `eventfd2` |
| Sockets: what a socket reaches is for the network namespace, Landlock and the rules for the calls looked at below | `bind`, `connect`, `accept`, `accept4`, `getsockname`, `getpeername`, `socketpair`, `recv`, `recvfrom`, `recvmsg`, `recvmmsg`, `recvmmsg_time64`, `shutdown`, `setsockopt`, `getsockopt` |
| Messages and shared memory: of the cell's own: it has an IPC namespace | `shmget`, `shmat`, `shmdt`, `shmctl`, `semget`, `semop`, `semctl`, `semtimedop`, `semtimedop_time64`, `msgget`, `msgsnd`, `msgrcv`, `msgctl`, `ipc`, `mq_open`, `mq_unlink`, `mq_timedsend`, `mq_timedsend_time64`, `mq_timedreceive`, `mq_timedreceive_time64`, `mq_notify`, `mq_getsetattr` |
| Random numbers | `getrandom` |
| Locks of its own: a program in a cell may put itself under more rules, never fewer | `landlock_create_ruleset`, `landlock_add_rule`, `landlock_restrict_self` |

On 32-bit ARM the calls private to the machine as well: `breakpoint`, `cacheflush`, `get_tls`, `set_tls`, `usr26`, `usr32`.

`uprobe` and `uretprobe` are made by the kernel's own trampolines when a tool of
the host traces a program in a cell, and by nothing else; refusing them would
break the program and hide nothing.

## Allowed by their arguments

| Call | What it does, and when it is refused |
| --- | --- |
| `clone` | Create a process or thread; refused when it asks for namespaces |
| `ioctl` | Control a device; refused for the two requests that put input into a terminal |
| `socket` | Make a socket; looked at by its family and type where the network is the host's |
| `listen` | Wait for connections on a socket; refused where the network is the host's and nothing may listen |
| `socketcall` | The old multiplexer of the socket calls on some 32-bit machines; missing where the network is the host's |
| `send` | Send data to a socket; refused where the network is the host's and the flags ask for Fast Open |
| `sendto` | Send data to a socket; refused where the network is the host's and the flags ask for Fast Open |
| `sendmsg` | Send a message on a socket; refused where the network is the host's and the flags ask for Fast Open |
| `sendmmsg` | Send many messages on a socket; refused where the network is the host's and the flags ask for Fast Open |

## Allowed where asked for

Three groups are closed unless `--calls GROUP` or the `calls` of a profile opens
them. What was opened is in the record, as `calls`.

| Group | For | Calls | Without it |
| --- | --- | --- | --- |
| `debug` | gdb, strace, py-spy, and the leak check of a program built with AddressSanitizer | `ptrace`, `process_vm_readv`, `process_vm_writev`, `pidfd_getfd`, `kcmp` | `EPERM` |
| `aio` | databases and servers that read and write through libaio | `io_setup`, `io_destroy`, `io_submit`, `io_cancel`, `io_getevents`, `io_pgetevents`, `io_pgetevents_time64` | `ENOSYS` |
| `numa` | programs that place their memory on the nodes of a large machine | `get_mempolicy`, `set_mempolicy`, `set_mempolicy_home_node`, `mbind`, `migrate_pages`, `move_pages` | `ENOSYS` |

## Refused

`EPERM`: the program is told that it may not. Most of these the kernel refuses a
process without capabilities anyway, and the filter keeps it from being asked.

| Call | What it does |
| --- | --- |
| `mount` | Add a filesystem to this mount namespace |
| `umount` | Remove a filesystem from this mount namespace |
| `umount2` | Remove a filesystem from this mount namespace |
| `pivot_root` | Change the root of this mount namespace |
| `chroot` | Change the root directory of this process |
| `open_tree` | New mount interface: get a handle on a mount |
| `move_mount` | New mount interface: attach a mount |
| `mount_setattr` | New mount interface: change what a mount allows |
| `fsopen` | New mount interface: start creating a filesystem |
| `fsconfig` | New mount interface: set parameters of a filesystem |
| `fsmount` | New mount interface: get a handle on a new filesystem |
| `fspick` | New mount interface: get a handle on an existing filesystem |
| `open_tree_attr` | New mount interface: get a handle on a mount, with attributes |
| `unshare` | Enter new namespaces |
| `setns` | Join the namespaces of another process |
| `init_module` | Load code into the kernel |
| `finit_module` | Load code into the kernel from a file |
| `delete_module` | Remove code from the kernel |
| `kexec_load` | Load another kernel to boot into |
| `kexec_file_load` | Load another kernel to boot into, from a file |
| `reboot` | Restart or halt the machine |
| `swapon` | Add swap space |
| `swapoff` | Remove swap space |
| `acct` | Turn on process accounting |
| `quotactl` | Manage disk quotas |
| `quotactl_fd` | Manage disk quotas through a descriptor |
| `nfsservctl` | Command the kernel's NFS server |
| `sethostname` | Name the machine |
| `setdomainname` | Name the domain of the machine |
| `vhangup` | Hang up the terminal |
| `settimeofday` | Set the clock of the machine |
| `stime` | Set the clock of the machine, as programs once did |
| `clock_settime` | Set a clock of the machine |
| `clock_settime64` | Set a clock of the machine |
| `adjtimex` | Tune the clock of the machine |
| `clock_adjtime` | Tune a clock of the machine |
| `clock_adjtime64` | Tune a clock of the machine |
| `bpf` | Load a BPF program into the kernel |
| `perf_event_open` | Open performance counters |
| `userfaultfd` | Handle page faults from user space |
| `keyctl` | Manage the kernel keyring |
| `add_key` | Add a key to the kernel keyring |
| `request_key` | Ask the kernel to look up a key |
| `io_uring_setup` | Create an io_uring ring; its operations bypass system-call filters |
| `io_uring_enter` | Run operations of an io_uring ring |
| `io_uring_register` | Change an io_uring ring |
| `syslog` | Read or clear the kernel's message buffer |
| `open_by_handle_at` | Open a file by its number, past every directory above it |
| `fanotify_init` | Watch whole filesystems |
| `fanotify_mark` | Say what to watch of a filesystem |
| `vm86` | Enter virtual 8086 mode |
| `vm86old` | Enter virtual 8086 mode, as programs once did |
| `modify_ldt` | Change the segment table |
| `ioperm` | Open access to I/O ports |
| `iopl` | Open access to all I/O ports |

## Missing

`ENOSYS`: the program is told that the kernel has no such call, and does what it
does on a kernel without it. So is every number that no name here has.

| What | Calls |
| --- | --- |
| `clone3`: create a process or thread; its flags lie behind a pointer, where no filter can look | `clone3` |
| What the mounts, the namespaces and the security modules of the system look like | `listmount`, `statmount`, `listns`, `lsm_get_self_attr`, `lsm_set_self_attr`, `lsm_list_modules`, `name_to_handle_at`, `sysfs`, `ustat` |
| New calls a program must do without on most kernels today | `setxattrat`, `getxattrat`, `listxattrat`, `removexattrat`, `file_getattr`, `file_setattr`, `cachestat`, `futex_wake`, `futex_wait`, `futex_requeue`, `memfd_secret`, `process_madvise`, `process_mrelease` |
| Calls of old programs, which the C library no longer makes | `uselib`, `_sysctl`, `remap_file_pages`, `sgetmask`, `ssetmask`, `bdflush`, `lookup_dcookie`, `create_module`, `get_kernel_syms`, `query_module`, `epoll_ctl_old`, `epoll_wait_old`, `timerfd`, `sched_get_affinity`, `sched_set_affinity`, `perfctr`, `utrap_install`, `cachectl` |
| Calls for the hardware of one machine | `rtas`, `spu_create`, `spu_run`, `subpage_prot`, `switch_endian`, `sys_debug_setcontext`, `pciconfig_iobase`, `pciconfig_read`, `pciconfig_write`, `s390_guarded_storage`, `s390_pci_mmio_read`, `s390_pci_mmio_write`, `s390_runtime_instr`, `s390_sthyi` |
| Numbers kept for calls the kernel does not have | `afs_syscall`, `break`, `ftime`, `getpmsg`, `gtty`, `idle`, `lock`, `mpx`, `multiplexer`, `prof`, `profil`, `putpmsg`, `security`, `stty`, `syscall`, `tuxcall`, `ulimit`, `vserver`, `reserved82`, `reserved177`, `reserved193`, `reserved221`, `unused18`, `unused28`, `unused59`, `unused84`, `unused109`, `unused150` |

Calls made in another machine code, such as 32-bit calls on a 64-bit machine, end
the process.

## When a program needs a call that is not here

It says `Operation not permitted` or `Function not implemented`. To see which call
it was, run it under strace in a cell that may trace:

```bash
rsandbox run --profile workspace --calls debug --rw "$PWD" --cwd "$PWD" -- strace -f -Z COMMAND
```

`-Z` shows the calls that failed. If a program you use needs one that is missing
here, open an issue with the call and the program: the list is in
`tools/syscalls.py`, a line per kind.
