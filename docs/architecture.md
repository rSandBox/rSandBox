# rSandBox architecture

How a cell is built, what holds it, and what it does not defend against.
rSandBox is for Linux; there is no code for any other system.

Status: 17 December 2026. Everything in sections 3 to 8 and 12 is implemented
and tested. Section 9 gives the measurements with their method; section 10
states the threat model; section 11 lists the kernel facts the design relies
on, each one measured here (kernel 6.18 in WSL2, or 7.0 on GitHub's runners)
or read in the kernel's source.

## 1. The idea

A **cell** is a process tree that the Linux kernel confines. It starts from an
empty root and holds only what was granted on its command line. The process
that starts a cell builds it itself, from what the running kernel has, without
privileges, and then waits for the command. No daemon holds power over cells;
no code of rSandBox runs between the command and the kernel.

The grants are enforced three times over, by three mechanisms that share no
code:

1. **The mounts.** A read-only grant is a bind mount made read-only by the
   kernel, with every mount the host has under it.
2. **Landlock.** A ruleset that allows exactly the granted rights, whatever the
   mounts say.
3. **A seccomp filter.** It refuses the calls that could change the view, such
   as mounting and making namespaces.

A bug in any one leaves the other two. The suite takes each lock off in turn,
in debug builds only, to show that the others hold on their own.

The network is the one thing that is not held that way, because the mounts see
nothing of sockets. A network grant is held by Landlock and the filter
**together**, each closing what the other cannot (section 6). A cell shares
the host's network only where both are on.

## 2. Goals and non-goals

Goals: a cell starts in a few milliseconds; nothing is needed but an ordinary
user's rights; what a cell can touch is stated completely on one command line;
every mistake is named in a sentence; nothing is left behind when a cell ends.

Non-goals: Windows and macOS (there are no features for either); a graphical
interface; images; a daemon; an interface, an address or a route of a cell's
own; a rule by address or by name (section 6 says what a network grant is);
defending against an exploit of the kernel itself.

## 3. The process tree

```
launcher ── stage ── init (PID 1 of the cell) ── command (PID 2)
```

* **The launcher** is the `rsandbox` process the caller started. It reads the
  options, resolves the host paths, forks the stage, passes stop requests on,
  keeps the time limit, waits, and reports the end with its exit code, and
  with one line about the cell where `--result` asked for one.
* **The stage** enters the namespaces, builds the root, attaches the grants,
  forks `init`, and waits for it. It is charged to the cell's user namespace
  for as long as the cell lives, and it never runs again after the fork.
* **`init`** is the first process of the cell's PID namespace. It mounts
  `/proc`, lets go of the host's root, hides itself, closes both locks on
  itself and on everything it will start, forks the command, and then does two
  things only: pass stop requests on, and take notice of every process that
  ends, so that nothing the command leaves behind stays as a zombie.
* **The command** is PID 2. It runs as the launcher's user, in a session of its
  own, with no controlling terminal.

## 4. Building a cell, step by step

### In the launcher

1. **Read the options.** A mistake is reported with the usage and exit code 2.
2. **Resolve the host paths.** Each grant's source is canonicalised. The whole
   host filesystem cannot be granted; a place cannot be granted twice, be both
   a grant and a tmpfs, or be a tmpfs twice; nothing can be mounted over the
   cell's own `/proc`, over the root, or, while the cell has device files, over
   `/dev` and what the cell fills it with.
3. **Order the mounts.** Grants and tmpfs directories are sorted parents first,
   so that a path is mounted after the mount it sits on, whatever order they
   were given in.
4. **Keep the host's links into `/usr`.** On a system where `/bin` is a link to
   `usr/bin`, the cell keeps that link, unless something is to be mounted at or
   under its name.
5. **Choose an anchor.** The cell's root is a tmpfs mounted over a host
   directory: the first of `/opt`, `/srv`, `/mnt`, `/media`, `/run/lock` that
   neither holds a grant nor lies in one; else a new directory, removed
   afterwards. Nothing on the host changes: the mount lives in the cell's own
   namespace and disappears with it.

### In the stage

6. **Enter every namespace there is, in one call**: user, mount, PID, network,
   IPC, UTS, cgroup and time, so that the new user namespace owns the rest. A
   kernel that does not know the last two gets fewer; the first six are the
   cell. **The network namespace is not entered where the network is granted**:
   the cell then shares the host's, and two locks hold it to its ports
   (section 6).
7. **Map the launcher's user and group to themselves**, and nobody else.
8. **Tie the cell to the launcher.** The stage asks to die when the launcher
   dies, and checks through a pipe that the launcher did not die a moment
   earlier.
9. **Make every mount private**, so that nothing the stage mounts propagates.
10. **Open the grants, name by name, following no link**, and hold on to them.
    This has to come after the mount namespace was entered: a descriptor opened
    before belongs to the old namespace, and the kernel refuses to make a mount
    from it. The cell gets what the launcher resolved, whatever is put in a
    path's place from now on. The stage learns here what each grant is: a
    directory, a device file, a socket, or another file.
11. **Bring up the cell's loopback**, where the cell has a network of its own.
12. **Mount the empty root** over the anchor: a tmpfs of 16 MB, `nosuid`,
    `nodev`, and make two directories in it, `proc` and `.host`.
13. **Change root.** `pivot_root` puts the empty root in place and parks the
    host's root at `/.host`.
14. **Attach the grants, in mount order**, from the descriptors the stage holds:
    a bind mount for each, recursive for a directory, so that mounts the host
    has under it come along and are locked with it. A read-only grant is made
    read-only with `mount_setattr`, all of its mounts at once (Linux 5.12; on
    older kernels the one mount, and a read-only grant with mounts under it is
    refused).
15. **Close the sockets of a directory granted read-only** (section 6).
16. **Mount the tmpfs directories**: 64 MB each, `nosuid`, `nodev`, mode 1777.
17. **Give the cell its `/dev`**, unless `--nodev`: the five device files bound
    from the host, a `devpts` of the cell's own, the links programs expect
    around them, and a `/dev/shm` of its own.
18. **Let go of every descriptor the stage held.** Once the grants are attached
    they are of no use to anyone, and no process of the cell may hold one:
    through `/proc`, a process's descriptors are files of its own. The host's
    root stays where it is parked until `init` has mounted `/proc` (step 19).

### In `init`

19. **Mount `/proc`** of the cell's PID namespace, `nosuid`, `nodev`, `noexec`,
    while the host's `/proc` is still in view and asked for as that one was
    mounted: read-only if it is, with its way of updating access times. The
    kernel insists on both (section 11, fact 10). Then let go of the host's
    root and remove the place it waited at. If the kernel still refuses, the
    message names what is mounted under the host's `/proc`.
20. **Start a session of its own.** No controlling terminal, ever.
21. **Hide itself.** `init` is marked as not dumpable, so that nothing in the
    cell may look at it through `/proc`: not its descriptors, not its program,
    not its memory.
22. **Close the locks**: no new privileges on exec, then Landlock, then the
    seccomp filter.

### In the command

23. **Change to the directory given**, close everything but the standard
    streams, set the process limit, and be an ordinary process again: dumpable,
    so that a crash dumps core and what it starts may look at it; every signal
    let through, as a shell hands a program; a broken pipe ends the write, not
    the program.
24. **Look the program up in the cell's PATH**, and exec it with the environment
    given and nothing more.

### After the command

25. **A line about the cell** is written, where `--result` asked for one: one
    line of JSON, in one write, to a descriptor the caller opened
    (`--result 3`) or appended to a file (`--result FILE`). It says how the
    cell ended (`exit`, `signal`, `stopped`, `killed`, `time-limit` or
    `failed`), the code or the signal, the time limit and how long the
    building, the command and the whole cell took, and the grants as they
    were enforced: every path with its place and its right, the tmpfs
    directories, the process limit, the device files, the network, the
    Landlock version and the locks that were closed. A cell that could not be
    built has a line too, with the sentence that says why. The place the line
    goes to is opened before anything is built, so that a line that cannot
    be written is known before anything runs; nothing of it goes to the
    command's streams.

### What a test can do to any step

In a debug build only, every step above asks first whether a test has
something to say. `RSANDBOX_TEST_FAIL=<step>` stops the cell there;
`RSANDBOX_TEST_HOLD=<step>` waits there until the file named in
`RSANDBOX_TEST_HOLD_FILE` appears. The question comes before the step's work,
never after: a cell stopped at "changing root" has not changed root.
`rsandbox __points` lists the steps, and says which can be held: those up to
the Landlock lock, the last where the cell still has the host in reach.

The hold has to work from inside the changed root, where no path of the host
can be named. The stage opens the directory of the file once, before anything
changes, and asks through that descriptor, which the `init` inherits with its
number. A release build has none of this: there the options are not read,
and the code is not there.

## 5. The three enforcements

### The mounts

A read-only grant is read-only because the kernel says so: `mount_setattr` with
`rdonly`, `nosuid` and `nodev`, set recursively on a directory. Every mount the
host has under a grant comes along and is locked with it. `nodev` is what makes
device files inside a directory inert.

### Landlock

One ruleset, written from the grants:

| Place | Allowed |
|---|---|
| `/` | crossed and listed: the skeleton holds nothing but the grants |
| `/proc` | read |
| a file granted `--ro` | executed and read |
| a file granted `--rw` | and written |
| a directory granted `--ro` | entered, listed, its files read and executed |
| a directory granted `--rw` | and changed: files, sockets and named pipes made, files written, removed, renamed |
| a device file granted `--rw` | and commanded with `ioctl` |
| a socket granted by itself | reached |
| the ports of `--net PORTS` | connected to |
| the ports of `--listen PORTS` | bound |
| a tmpfs | changed |
| the cell's own devices, `/dev/pts`, `/dev/shm` | read, written, commanded |

Device files can never be made anywhere: the two rights are handled by the
ruleset and no rule grants them. Every right the ruleset names is restricted
everywhere it is not granted, and a right it does not name is restricted
nowhere: so the rights to make a socket file and a named pipe are named too.
With the mount lock alone taken off, Landlock is still what refuses to make
them in a read-only grant. Nothing can reach the host's abstract Unix sockets
or signal a process outside the cell (ABI 6).

The network, where it is shared, is held by the same two rules about rights
(section 6): the rights to bind a TCP port and to connect to one are named
(ABI 4), with one rule to a port; the scope of the user's abstract Unix
sockets is named too (ABI 6). Landlock has no rule for a socket that listens
without being bound, none for UDP ports on any kernel this was measured on,
and it looks at the port of a connection in one call only, `connect`.

Rights that a kernel's Landlock does not have are left out of its ruleset; the
kernel then enforces the rest. A kernel without Landlock leaves this lock open
and says so when the cell starts.

### The filter

The seccomp program is generated from the Linux 6.18 kernel headers, for every
machine the kernel has a table for. It checks the machine code first, then the
call number:

* **Refused, with `EPERM`:** the mount family (`mount`, `umount`, `umount2`,
  `pivot_root`, `open_tree`, `move_mount`, `mount_setattr`, the new mount API,
  `chroot`), namespaces (`unshare`, `setns`), modules and `kexec`, `reboot`,
  swap, accounting and quotas, NFS, `bpf`, `perf`, `userfaultfd`, the keyring,
  `io_uring`, `syslog`, and the x86 port-I/O and `ldt` calls.
* **`clone3`** answers `ENOSYS`, so that programs fall back to `clone`, which
  the filter inspects: a `clone` with a namespace flag is refused.
* **Every number the kernel gives to no call** answers `ENOSYS`, and so does
  everything above the highest call, except the private range ARM keeps. A
  kernel that is newer than the table may have a call rSandBox does not know;
  the cell cannot make it.
* **The x32 table** on x86-64: a call through it is killed.
* **Where the network is the host's** (section 6): `socket` is looked at by
  family, type and protocol, and every family but four answers `EACCES`;
  `listen` answers `EPERM` without `--listen`; `sendto`, `sendmsg` and
  `sendmmsg` answer `EPERM` with the flag of Fast Open; the old multiplexer
  `socketcall` answers `ENOSYS`, as its arguments lie behind a pointer.

## 6. Devices, sockets and the network

"Read-only" is a promise about files. Two kinds of path in a granted tree are
not files to be written, and each needed a rule of its own. The network is
not a path at all, and needed rules of its own too.

### Device files

* A directory grant is mounted `nodev`: the device files in it are inert,
  whether the grant is read-only or not, because the grant did not name them.
* A device file granted by itself is the grant: its mount is not `nodev`, and
  it works. `--rw /dev/ttyUSB0` gives the cell the port, with the launcher's
  own rights over it.
* A device file cannot be made read-only by a mount: the kernel checks a
  read-only mount only when a regular file is opened for writing, not when a
  device is. Landlock does hold it. So a device granted `--ro` is held by one
  lock, and is refused on a kernel without Landlock.
* Landlock rules follow the device, not its name. The cell already has
  `null`, `zero`, `full`, `random` and `urandom` for writing; one of those
  granted `--ro` under another name would be writable all the same. So that is
  refused too, and so is one device granted with two kinds of right.

### Sockets

What listens on a Unix socket acts with the rights of the user that owns it. A
session bus starts programs; a container daemon is root on the host; an SSH
agent signs with the user's keys. Connecting to a socket is not a file
operation: neither lock saw it. Measured here, with both locks on, a command in
a cell reached a socket inside a directory granted read-only.

So a directory granted read-only has its sockets closed:

* **On every kernel**, an empty file of the cell's own is mounted over each
  socket on a short list of those that lead far, at its path from the grant's
  root. Nothing is mounted over a closing mount, because the kernel would not
  let the helper file go (section 11).
* **On kernels with Landlock ABI 9 or later**, the kernel closes every pathname
  socket in the grant: the right to resolve one (`LANDLOCK_ACCESS_FS_RESOLVE_UNIX`)
  is granted with writing and nowhere else.
* **A socket the cell must reach is granted by itself**: `--ro
  /run/user/1000/bus`. A socket can be bind-mounted like a file.

What is left open, stated: on kernels before ABI 9, a socket in a read-only
grant that is not on the list can still be reached. Do not grant a directory
with sockets in it unless that is meant.

### Named pipes

A named pipe inside a read-only grant takes no write while Landlock is on. The
mount lock alone does not stop it, for the same kernel reason as with devices.

### The network, by grant

Without a network grant a cell has a network namespace of its own, with
nothing in it but a loopback. `--net PORTS`, `--listen PORTS` or `--udp`
changes that: the cell then keeps the host's network namespace, with no
interface, address or route of its own. What it may do there is held by
Landlock and the filter **together**: neither can do without the other, so a
cell is built with a network grant only where both are on.

| Grant | Held by | How |
|---|---|---|
| `--net PORTS` | Landlock, ABI 4 | one rule to a port; a connection to another port is refused |
| `--net` on its own | nothing to hold | every port: the right to connect is not named, and no rule is made for each of 65,535 ports |
| `--listen PORTS` | Landlock, ABI 4 | no TCP port can be bound without a rule |
| no `--listen` | the filter | `listen` is refused: Landlock has no rule for it |
| no `--udp` | the filter | no socket for datagrams can be made |
| the user's abstract Unix sockets | Landlock, ABI 6 | out of the cell's reach |
| every other family, netlink included | the filter | `socket` answers `EACCES` |
| a connection without the call `connect` | the filter | a send with the flag of Fast Open answers `EPERM` |
| a port the system keeps | the kernel | `EACCES` at the bind; refused with a sentence before |

Three of these rules are there because each was measured to be a way past the
others:

* **A socket that was never bound can listen.** Landlock looks at a port when
  it is bound and when a connection is made, never when a socket listens. A
  stream socket that was never bound, listened on: on kernels 6.18 and 7.0 it
  listens on every address, on a port of the kernel's choosing. So `listen`
  is refused without `--listen`. With `--listen` this remains: a socket that
  was never bound can still listen, on a port the kernel picks. No filter can
  see whether a socket was bound.
* **A send with the flag of Fast Open starts a connection without `connect`.**
  On kernel 6.18, a cell granted one port reached another this way, while
  `connect` to it was refused. So `sendto`, `sendmsg` and `sendmmsg` are
  refused with the flag, on every kernel. On the kernel 7.0 measured, which
  carries a later fix, the kernel refuses the connection itself. The flag
  counts only in the flags of the call. In the header of a message, on both
  kernels, the kernel does not act on it, which is what makes it closable: a
  filter cannot read the header.
* **Netlink reaches past the cell.** On kernels 6.18 and 7.0, a datagram of
  the protocol kept for programs (`NETLINK_USERSOCK`) reached the netlink
  socket of a process of the host, from a cell. On 6.18 the process connector
  handed the cell the events of every process of the host: 244 in three
  seconds, while programs started on the host. On 7.0 none came. So no netlink
  socket can be made where the network is the host's. What that costs, also
  measured: names resolve and pages fetch without it; `ip addr` and
  `hostname -I` fail.

What a network grant does not give, stated:

* **It is a port, not an address.** `--net 5432` reaches that port on the
  host's loopback as well as anywhere the host can route to. `--listen 8080`
  opens the port on the host's addresses, where the host's firewall applies.
  The cell's traffic is the host's.
* **UDP is all or nothing.** Landlock has no rule for UDP ports on any kernel
  this was measured on, and its development version adds one. With `--udp`
  every port is open, in both directions: the cell can send anywhere and
  receive on any port it binds.
* **No names over TCP alone.** A cell with `--net` and no `--udp` resolves no
  name: glibc does not fall back to TCP when its socket for datagrams is
  refused (measured). With `--udp` it resolves and fetches: `curl` answered
  200 in 0.21 s from a cell, against 0.66 s on the host at the same moment.
* **Ports the system keeps are not given.** Below
  `net.ipv4.ip_unprivileged_port_start`, 1024 on most systems, only a process
  with a privilege over the network may bind, and a cell has none: measured on
  kernel 7.0, the kernel refused port 80. `--listen` below it is refused with
  a sentence before the cell is built.
* **The tables of the network are readable.** The cell's `/proc` shows the
  sockets of the network it shares: `/proc/net/tcp`, `/proc/net/unix` and the
  rest, with the addresses and ports of the host's connections and the paths
  of its Unix sockets. There is no way to hide `net` alone: measured on 6.18,
  procfs has no `hide` option, and the one procfs that takes `net` away
  (`subset=pid`) leaves six entries in all of `/proc`, `/proc/cpuinfo` and
  `/proc/meminfo` gone with it. A network whose tables the cell cannot read
  needs a namespace of the cell's own and a gate that connects for it, which
  is the next step of the roadmap.
* **The sixth version of the internet protocol** is held by port the same way
  as the fourth (measured on 6.18 and 7.0).

Sharing the network costs 0.1 to 0.2 ms at start-up (section 9).

## 7. Ending a cell

* **The command ends.** `init` takes notice of every process that ends, reaps
  what the command left behind, and ends when the command has. Ending the first
  process of a PID namespace makes the kernel end whatever is left in it.
* **The launcher is asked to stop**, by `TERM`, `INT`, `HUP` or `QUIT`. The
  request is passed on unchanged to the command and to everything it started.
  If the command has not ended ten seconds later, or a second request comes, it
  is sent `SIGKILL`. The launcher then dies by the signal the command died of,
  so that whatever started the cell sees what it would have seen had it started
  the command itself.
* **The launcher is killed.** The stage dies with it, `init` dies with the
  stage, and the kernel ends the cell.
* **The time limit runs out** (`--time SECONDS`). It is one alarm of the
  launcher's, and it does what a request to stop does: the command is asked
  to stop, and sent `SIGKILL` when it has not ended ten seconds later. The
  launcher then exits `124`, as `timeout` does, and its line about the cell
  says `time-limit`. The command can tell no difference between a limit and a
  request from its caller, and a limit is not kept while a request is being
  answered, so that neither is ever taken for the other.
* **An alarm from anywhere else** ends nothing: only the alarm that a stop
  request armed counts.

Exit codes: the command's own; `125` when the cell could not be built; `127`
when the command could not start, saying whether the program is missing or
there but without the loader or libraries it needs; `128 + n` when the command
was killed by signal `n`; `124` when the time limit ended the cell; `2` for a
mistake in the options.

A reader that goes away ends the writing quietly: `rsandbox doctor | head`
exits as any program of the shell does, by `SIGPIPE`, and prints no panic.

## 8. Limits

`--pids N` limits the command and all it starts to `N` processes, a thread
counting as one. It is `RLIMIT_NPROC`, which Linux 5.14 started to count per
user namespace; on older kernels the limit would count every process of the
user on the whole system, so `--pids` is refused there. The cell's `init` and
the stage are charged to the same namespace, so the number is raised by two.

`--time SECONDS` limits how long the cell may live (section 7).

**How many cells a machine holds.** A cell costs four tasks (the launcher,
the stage, `init` and the command) and one namespace of each kind. `rsandbox
doctor` reads every limit the kernel publishes for them, the eight
`user.max_*_namespaces`, `kernel.threads-max`, `kernel.pid_max`, the smallest
`pids.max` of the cgroups this process is in, and `RLIMIT_NPROC`; it prints
each with what one cell takes of it and how many cells it lets exist, the
tightest first, and names the one that binds. `--json` has the same as
`capacity`. The ceiling is what the limits let exist, not what is wise: no
ceiling is computed from memory, because what a cell costs depends on its
command. Where rSandBox runs in a user namespace another program made, the
limits of the namespaces around it apply as well and cannot be read from
inside; the report says so (`nested`). [scale.md](scale.md) has the numbers of
one machine and what a fleet of agents needs of them.

A cell that cannot be built because a limit is reached says which one, in a
sentence: the namespace quota when `unshare` answers `ENOSPC`, the task limit
when `fork` answers `EAGAIN`, with `rsandbox doctor` named as the place that
says which limit binds.

There are no limits on processor time or memory yet. The kernel's cgroup v2
can give a user a delegated subtree (`Delegate=` on `user@.service`, or
`systemd-run --scope`); `rsandbox doctor` reports whether this user has one.
That is on the roadmap.

## 9. What was measured

Method: release build, WSL2, kernel 6.18.33, one x86-64 machine. Start-up is
the median of 300 runs of a static program that exits at once. System calls
are timed inside a static program, 2 million `getpid`, 200 thousand
`open`+`close`, 1 million `pread`, the median of five runs. Real commands were
run 60 times each way, alternating the two ways so that drift hits both.

| | directly | in a cell |
|---|---|---|
| a static program that exits at once | 0.28 ms | 2.82 ms |
| the same with `/usr` and `/etc` | | 3.08 ms |
| the same and a writable directory, a tmpfs, `--pids 256` | | 3.15 ms |
| `getpid` | 94 ns | 105 ns |
| `open` + `close` | 806 ns | 1,201 ns |
| `pread` | 191 ns | 208 ns |
| `gcc -O2 -c` a small file | 34.1 ms | 37.6 ms |
| `sh`: 2000 loops, `seq` in a child | 1.55 ms | 4.28 ms |
| Python: start, import `json`, `http`, `ssl` | 26.9 ms | 30.1 ms |
| `git init`, add, commit | 10.2 ms | 13.2 ms |

For scale, on the same machine: `unshare -U -r` 0.90 ms; bubblewrap with every
namespace 3.44 ms, with user, PID and mount namespaces 3.06 ms.

What the locks cost, from runs with one taken off: the call filter is the
10 ns on every call; Landlock is the 0.4 µs on every `open` (without Landlock
the `open`+`close` costs 853 ns in a cell, against 806 outside). Building the
cell is the rest: about 2.5 ms, of which namespaces and locks are the bulk.

What sharing the network costs, measured the same way with another command
(`rsandbox __check exit 0`, granted `/usr`, `/lib`, `/etc`, `/bin` and the
binary), median of 300 runs: 1.81 ms in a network of the cell's own; 1.99 ms
with `--net`; 1.94 ms with `--net 443`; 1.85 ms with `--net 443 --listen
8080`. So 0.1 to 0.2 ms; which part of the cell it comes from was not
measured.

These are numbers from one machine, in a virtual machine, to be redone on bare
metal.

**Many cells at once**, release build, the same machine, on 2026-12-17: one
process asked for cells back to back and every one ended well. 64 cells were
all up 0.13 to 0.21 s after the first launcher started; 256 in 0.51 to
0.77 s; 1,024 in 2.9 to 3.4 s, the median of them having waited 0.7 s to be
built. That is 300 to 500 cells a second from four processors, with 8 to 13
ms of processor time a cell and about 0.8 MiB of memory a cell that runs
`sleep`. Inside bubblewrap, with every namespace taken, a cell was built in
the same 2 ms. [scale.md](scale.md) has the method, the arithmetic of a fleet
of agents, and what was not measured.

## 10. Threat model

**Held against:**

* **A command that does anything a program can do** from inside the cell: it
  finds nothing outside its grants to open; it cannot change a read-only grant;
  it cannot mount, unmount, change root, make a namespace, load kernel code,
  or reach a network it was not granted, nor a port it was not granted where
  the network is shared, nor make a socket of any other kind; it cannot see
  another process; it cannot look at `init`; it cannot acquire privileges by
  exec.
* **A program placed or swapped on the host while the cell is built.** The
  grants are held by descriptors opened name by name with no link followed,
  after the mount namespace was entered.
* **A launcher that is started carelessly**: with signals held back, or with
  other descriptors open. The launcher frees its own signals, and the command
  gets nothing but the standard streams.
* **A command that ignores a stop request**, or one that leaves processes
  behind.

**Not held against:**

* **The kernel.** It is shared with the host; an exploit of it is outside what
  rSandBox can do.
* **What the caller hands over on purpose.** A writable grant is writable. A
  socket granted by itself is reached. A device granted by itself works. A
  port granted with `--net` is reached on every address the host can route
  to, on its loopback included; a port granted with `--listen` is open on
  the host's addresses; `--udp` is every port.
* **What the kernel lets past a network grant.** With `--listen`, a socket
  that was never bound can listen on a port the kernel picks. The tables of a
  shared network are readable from the cell's `/proc/net`.
* **The standard streams.** They are passed as they are.
* **The launcher's own resources.** A cell has no limit on processor time or
  memory yet.
* **The binary.** rSandBox does not verify itself; as any program, it is worth
  what its copy is worth.

## 11. Kernel facts the design relies on

Each was measured in a cell on kernel 6.18 or 7.0, or read in the kernel's
source.

1. **A read-only mount is not applied to a special file.** `do_dentry_open`
   asks whether the mount is writable only for a regular file. A device file
   in a read-only grant, and a named pipe in one, could be opened for writing
   with the mount lock alone. Landlock refused both.
2. **Landlock rules are keyed by the inode** (`security/landlock/fs.c`,
   `hook_file_open`). The cell's own read-write rule for `/dev/urandom` made a
   copy of it, granted read-only under another name, writable.
3. **A pathname Unix socket can be reached from anywhere its path is visible**,
   until Landlock ABI 9 (`LANDLOCK_ACCESS_FS_RESOLVE_UNIX`, kernel 7.1), which
   checks `connect` and addressed `sendmsg` against sockets made outside the
   Landlock domain.
4. **A file with a mount on its dentry cannot be removed**
   (`vfs_unlink`: `is_local_mountpoint`, `EBUSY`). A mount stacked over a
   bind-mounted file records the file's dentry as its mount point. This is why
   nothing is mounted over a closing mount before the helper file is removed.
5. **A descriptor opened before `unshare(CLONE_NEWNS)` cannot be bind-mounted
   afterwards**: the kernel answers `EINVAL`, since it belongs to the old mount
   namespace.
6. **A socket can be bind-mounted like a file.** That is how a socket is
   granted by itself.
7. **`RLIMIT_NPROC` is counted per user namespace since Linux 5.14** (commit
   `9b624988221b`).
8. **A process marked not dumpable is refused `/proc/<pid>/{fd,exe,root,cwd,environ,mem,maps}`
   to every other process with the same user**, whatever Yama's level; and the
   mark is inherited across `fork` and `exec`, so the command sets it back.
9. **In an unprivileged mount namespace, a bind mount without `MS_REC` of a
   mount that has submounts is refused**, and the flags `rdonly`, `nosuid`,
   `nodev`, `noexec` are locked when a mount propagates into one.
10. **A procfs is mounted by a process without privileges only where a whole
    procfs is in view**, with nothing mounted over any of it, and only when it
    is asked for as that one was mounted: read-only if it is, and with the same
    way of updating access times (`fs/namespace.c`, `mount_too_revealing`).
    Measured on kernel 7.0: with the host's root let go of first, `mount` of a
    procfs is refused `EPERM`; with the host's `/proc` in view it works; asked
    for another atime mode than the host's, it is refused. Inside a container
    that masks paths under `/proc`, as Docker does by default, it is refused
    even then, and it works when that container was started with
    `--security-opt systempaths=unconfined`. One kernel did not hold the first
    part: the 6.18 that WSL2 ships let the mount through with no procfs in
    view, which is how the order came to be wrong on every other kernel.
11. **Landlock looks at the port of a TCP socket in `bind` and in `connect`
    only**, one port to a rule (`security/landlock/net.c`; ABI 4). It has no
    rule for UDP ports on any kernel measured, none for `listen`, and a right
    the ruleset does not name is restricted nowhere: so `--net` on its own
    names no port, and leaves the right to connect unnamed.
12. **A stream socket that was never bound can listen.** Measured on kernels
    6.18 and 7.0: `listen` on such a socket succeeds with no rule at all, and
    the socket listens on every address, on a port of the kernel's choosing.
13. **Landlock's scope for abstract Unix sockets closes them both ways**
    (`LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET`, ABI 6). Measured on 6.18: a cell
    that shares the network could not connect to an abstract socket of the
    user on the host, and could bind and reach one of its own.
14. **A send with the flag of Fast Open starts a connection without the call
    `connect`.** Read in the source of 6.18 and of 7.0: `tcp_sendmsg_fastopen`
    calls the code that connects itself, and Landlock's rule is reached only
    from the call `connect` (`__sys_connect_file`). Measured on kernel 6.18: a
    cell granted one port reached another this way, while `connect` to it was
    refused. Measured on the runner's kernel, 7.0.0-1018-aws: refused with
    `EACCES`, as `connect` is. The kernel's development version (7.4) closes
    the way with a hook on sends (`socket_sendmsg`, which looks for the flag
    on a TCP socket). The flag acts only in the flags of the call: in the
    header of a message, on both kernels, nothing happens.
15. **Netlink reaches the sockets of other processes.** Read in the source:
    a send to a port or a group needs the table of the protocol to allow
    unprivileged sends, and only the protocol kept for programs does
    (`netlink_sendmsg`, `netlink_add_usersock_entry`). Measured on 6.18 and
    7.0: a datagram of `NETLINK_USERSOCK`, sent from a cell that shares the
    network, arrived at the netlink socket of a process of the host. The same
    send on the route protocol was refused `EPERM`. On 6.18 the process
    connector (`NETLINK_CONNECTOR`) then handed the cell an event for every
    process that started on the host; on 7.0 it handed it none.
16. **A port below `net.ipv4.ip_unprivileged_port_start` needs a privilege
    over the network** (`inet_bind`: `CAP_NET_BIND_SERVICE` in the user
    namespace that owns the network's namespace). A cell has none there, as
    no process of its user has. Measured on kernel 7.0, with the setting at
    1024: the bind of port 80 was refused `EACCES`.
17. **A procfs cannot hide `net` alone.** Measured on 6.18: `hide` is no
    option of procfs, and `subset=pid`, which takes `/proc/net` away, leaves
    six entries in the whole of `/proc`.
18. **glibc's resolver needs its socket for datagrams, its file, and no
    netlink socket.** Measured in a cell: with TCP alone no name resolves,
    and with `--udp` names resolve and pages fetch, with and without a
    netlink socket. The file it reads is a grant like any other: under WSL,
    `/etc/resolv.conf` is a link to `/mnt/wsl/resolv.conf`, and a cell
    granted `/etc` alone has the link and not what it points to, so no name
    resolves (`curl`: "Could not resolve host"). With `--ro /etc/resolv.conf`
    added it does: a grant's source is canonicalised, so the file is mounted
    where the link points, and the link resolves.
19. **Every namespace quota defaults to half the task limit.** Read in the
    source of 6.18 (`kernel/fork.c`, `fork_init`): `init_user_ns.ucount_max`
    is set to `max_threads / 2` for every kind of namespace. Measured on the
    same kernel with 7.9 GB: every `user.max_*_namespaces` is 31,727 and
    `kernel.threads-max` is 63,455. A cell takes four tasks and one of each
    namespace, so the tasks run out first.
20. **A nested user namespace does not escape a quota.** Read in the source
    (`kernel/ucount.c`, `inc_ucount`): a namespace is counted against every
    user namespace above it, and `create_user_ns` answers `ENOSPC` when one
    of them is at its ceiling; a new user namespace starts with the ceilings
    of the one it was made in. `fork` answers `EAGAIN` when a task limit is
    reached. These two answers are what a cell's refusal names (section 8).
21. **A cgroup's `pids.max` counts every task below it**, so the ceiling on
    tasks is the smallest `pids.max` from the root of the hierarchy down to
    the process. Measured in WSL2: the scope of PID 1 allows 9,518 tasks,
    15 per cent of `threads-max`, and that is what binds there: about 2,379
    cells, where the kernel's own limits would allow 15,863.

## 12. Requirements

* **Linux.** Written against 5.13 and later, where Landlock exists. The
  `mount_setattr` call needs 5.12; older kernels lock the one mount.
* **Unprivileged user namespaces.** The cell is built with no privileges, so
  the user must be allowed to create a user namespace. `rsandbox doctor` probes
  it and names the two common refusals: `kernel.unprivileged_userns_clone`
  set to 0, and, on Ubuntu 24.04 and later, `kernel.apparmor_restrict_unprivileged_userns`,
  which lets only programs with an AppArmor profile create one. For the second,
  the system's administrator either ships a profile for `rsandbox` of the form
  ````
  abi <abi/4.0>,
  /usr/bin/rsandbox flags=(unconfined) {
    allow userns create,
  }
  ````
  in `/etc/apparmor.d/`, or lifts the restriction with
  `sysctl -w kernel.apparmor_restrict_unprivileged_userns=0`. Shipping that
  profile with the package is on the roadmap.
* **A whole `/proc`.** The kernel lets a process without privileges mount a
  `/proc` of its own only where a whole one is in view (section 11, fact 10).
  A container that masks paths under `/proc`, as Docker does by default, gives
  its programs none: start it with `--security-opt systempaths=unconfined`.
  `rsandbox doctor` mounts one the way a cell does, and names the sub-mounts
  when the kernel refuses.
* **Landlock ABI version 6 for the network grants** (Linux 6.12). The rules
  for ports arrived with version 4, but sharing the host's network without
  the scope for abstract Unix sockets would hand the cell every such socket
  of the user. `rsandbox doctor` says which version a kernel has; without
  this one, `--net`, `--listen` and `--udp` are refused with a sentence and
  a cell keeps a network of its own.
* **No privileges are used**, and none are asked for. Started by root, the
  launcher maps root to root: the cell's processes are root on the files they
  are given.

## 13. How it is tested

111 tests, run in debug and in release builds, on kernel 6.18 and through
continuous integration on kernel 7.0:

* **69 cell tests** start the real `rsandbox` and look at the cell from within,
  through `rsandbox __check NAME`, a program of checks that report what
  they find: what the root holds, what can be read and written, what can be
  made, what is refused, the network of the cell's own and the host's by
  grant, the processes, the user, the signals, the devices, the sockets, what
  is left behind, and how a cell ends.
* **Each lock is taken off in turn**, in debug builds only (a release build
  cannot), to show that the other two hold on their own. A network grant is
  the exception that proves the rule: with either Landlock or the filter off,
  the network is not shared at all, and a test shows it.
* **Every step of a cell is broken in turn**, and **the launcher is killed at
  every step in turn** (section 4, "What a test can do to any step"): 24
  steps to stop at, 17 to hold at and then kill the launcher during. In each
  the command never runs, nothing stays on the host, and no directory is
  left behind.
* **A time limit ends a cell** with `124`, after the grace period where the
  command ignores the request; **a line about the cell** is checked field by
  field, for a cell that ran, one that could not be built, and one whose line
  could not be written at all, which is known before anything runs.
* **Nothing leaks**: after 40 cells and after 1,344, the directory of the
  anchor is as it was, no mount is in the caller's table, and no process of
  a cell is left.
* **Many cells at once**: 64, 256 and 1,024 sleeping cells are started
  together, each must end well, and the building time is reported
  ([scale.md](scale.md)).
* **The tests of a kernel's abilities are read as JSON**, not looked for as
  text. Until 2026-12-17 they matched a compact spelling of the report
  against one printed with spaces, so they always said the ability was
  missing, and every test behind such a gate returned without testing: on
  every kernel, in every run. The gates parse the report now, and a host that
  cannot run cells is a failure in continuous integration, not a skip.
* **42 unit tests** cover the option reader, the mount order, the ceilings of
  `doctor`, the line about a cell, the doctor's report, the filter's generated
  program (interpreted instruction by instruction, sockets and Fast Open
  included), the signal sets and the raw calls.
* **The option reader and the ceilings are fuzzed** ([rust.md](rust.md),
  section 7): on every pull request, and every night with the address
  sanitizer.
* `rustfmt` and `clippy -D warnings` in both profiles; `forbid(unsafe_code)`
  everywhere but the crate of raw calls, where every block carries its reason,
  and the count of them is held.
* Compile-checked for every Linux target the Rust toolchain publishes
  (section 14); the musl targets among them, where the C library differs.

## 14. Architectures

The table of system calls is generated by `tools/syscalls.py` from the kernel's
own headers at a given tag (6.18 today): thirteen tables, twenty-three machine
codes for the audit header the filter checks. The cells are built and tested on
x86-64. rSandBox is compile-checked for every Linux target the official Rust
toolchain publishes (35, Android and OpenHarmony left out). The kernel has tables for machines Rust publishes no
target for; those tables are generated but could not be compiled here.
