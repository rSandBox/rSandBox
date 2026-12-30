# rSandBox architecture

How a cell is built, what holds it, and what it does not defend against.
rSandBox is for Linux; there is no code for any other system.

Status: 19 December 2026. Everything in sections 3 to 8, 12 and 15 to 18
is implemented and tested. Section 9 gives the measurements with their
method; section 10 states the threat model; section 11 lists the kernel
facts the design relies on, each one measured here (kernel 6.18 in WSL2, or
7.0 on GitHub's runners) or read in the kernel's source.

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
3. **A seccomp filter.** It lets the calls on a list through and no other.
   The calls that could change the view, such as mounting and making
   namespaces, are not on it.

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
own; a gate that reads inside TLS; defending against an exploit of the
kernel itself.

## 3. The process tree

```
launcher ── stage ── init (PID 1 of the cell) ── command (PID 2)
```

* **The launcher** is the `rsandbox` process the caller started. It reads the
  options and hides its own command line, makes the cell's id, resolves the
  host paths, forks the stage, passes stop requests on, keeps the time limit,
  sees to the gate where the cell has one (section 6), waits, and reports
  the end with its exit code, with one line about the cell
  where `--result` asked for one, and with a line in the record where
  `--record` asked for one. Everything it reports is written from outside the
  cell, which can neither read it nor change it.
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

1. **Read the options, and hide the command line.** A mistake is reported
   with the usage and exit code 2. Then the launcher writes over the strings
   of its own arguments (section 15), so that neither the process table nor
   a journal keeps what was given to the cell. It cannot be done before they
   are read. The launcher also makes a pipe for the news of the cell — and,
   where the cell reaches through a gate, the pair the gate's listeners will
   come over — which the stage and `init` inherit: `init` writes on it the moment it starts
   the command, and whichever process of the cell fails after the fork
   writes its sentence there before it ends, so that the launcher's line
   about the cell says `failed`, with it (step 28).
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

Where a line or a record is asked for, the launcher opens their places
before step 2: the file of `--result`, the key of the record and its file
(section 15), so that a line that cannot be written is known before anything
runs. Where the cell is held to an engagement, or the profile has rules, it
reads between steps 2 and 6 what the cell could do, and refuses the cell, with
exit code `3`, where it is outside the engagement or a rule says so
(section 16).

### In the stage

6. **Enter every namespace there is, in one call**: user, mount, PID, network,
   IPC, UTS, cgroup and time, so that the new user namespace owns the rest. A
   kernel that does not know the last two gets fewer; the first six are the
   cell. **The network namespace is not entered where the network is granted**:
   the cell then shares the host's, and two locks hold it to its ports
   (section 6).

A cell that reaches through a gate (`--reach`) keeps a network of its own
and has one way out: the gate, in the launcher, which holds it to its rules,
connects for it and carries the bytes (section 6).
7. **Map the launcher's user and group to themselves**, and nobody else.
8. **Name the cell.** The cell's id, 64 hexadecimal digits from 256 bits of
   the kernel's randomness, is set as the hostname of the cell's UTS
   namespace, while nothing else is in it. It is the id of the cell in every
   line about it, and `RSANDBOX_CELL` inside it.
9. **Tie the cell to the launcher.** The stage asks to die when the launcher
   dies, and checks through a pipe that the launcher did not die a moment
   earlier.
10. **Make every mount private**, so that nothing the stage mounts propagates.
11. **Open the grants, name by name, following no link**, and hold on to them.
    This has to come after the mount namespace was entered: a descriptor opened
    before belongs to the old namespace, and the kernel refuses to make a mount
    from it. The cell gets what the launcher resolved, whatever is put in a
    path's place from now on. The stage learns here what each grant is: a
    directory, a device file, a socket, or another file.
12. **Bring up the cell's loopback**, where the cell has a network of its own.
13. **Open the gate**, where the cell reaches through one (section 6): bind
    its two listeners on the loopback just brought up, and hand them to the
    launcher over the pair it made in step 1.
14. **Mount the empty root** over the anchor: a tmpfs of 16 MB, `nosuid`,
    `nodev`, and make two directories in it, `proc` and `.host`.
15. **Change root.** `pivot_root` puts the empty root in place and parks the
    host's root at `/.host`.
16. **Attach the grants, in mount order**, from the descriptors the stage holds:
    a bind mount for each, recursive for a directory, so that mounts the host
    has under it come along and are locked with it. A read-only grant is made
    read-only with `mount_setattr`, all of its mounts at once (Linux 5.12; on
    older kernels the one mount, and a read-only grant with mounts under it is
    refused).
17. **Close the sockets of a directory granted read-only** (section 6).
18. **Mount the tmpfs directories**: 64 MB each, or what `--tmpfs-size`
    says, `nosuid`, `nodev`, mode 1777. A size of 0, which the kernel takes
    as no limit, is refused. What a tmpfs holds is memory, charged to the
    cell's cgroup where it has one, so `--memory` bounds all of them
    together.
19. **Give the cell its `/dev`**, unless `--nodev`: the five device files bound
    from the host, a `devpts` of the cell's own, the links programs expect
    around them, and a `/dev/shm` of its own.
20. **Let go of every descriptor the stage held.** Once the grants are attached
    they are of no use to anyone, and no process of the cell may hold one:
    through `/proc`, a process's descriptors are files of its own. The host's
    root stays where it is parked until `init` has mounted `/proc` (step 21).

### In `init`

21. **Mount `/proc`** of the cell's PID namespace, `nosuid`, `nodev`, `noexec`,
    while the host's `/proc` is still in view and asked for as that one was
    mounted: read-only if it is, with its way of updating access times. The
    kernel insists on both (section 11, fact 10). Then let go of the host's
    root and remove the place it waited at. If the kernel still refuses, the
    message names what is mounted under the host's `/proc`.
22. **Start a session of its own.** No controlling terminal, ever.
23. **Hide itself.** `init` is marked as not dumpable, so that nothing in the
    cell may look at it through `/proc`: not its descriptors, not its program,
    not its memory.
24. **Close the locks**: no new privileges on exec, then Landlock, then the
    seccomp filter.

### In the command

25. **Change to the directory given**, empty the set of capabilities that an
    `exec` may take from, close everything but the standard streams, set the
    process limit, and let go of the handlers it has from `init`: every signal
    let through, as a shell hands a program; a broken pipe ends the write, not
    the program. Requests to stop are held back from the stage's first step
    on, so that none cuts short a call of the building, which would then have
    failed. One that came by now ends the process here, and the command never
    starts. An `exec` would have forgotten it.
26. **Look the program up in the cell's PATH**, and exec it with the environment
    given and nothing more. The exec makes it an ordinary process again, so
    that a crash dumps core and what it starts may look at it. It takes the
    capabilities a process has in
    the cell's user namespace from any user but root. To root the kernel gives
    them anew, from the set that step 25 has emptied: so the command has none,
    in a container where everything is root's too.

### After the command

27. **The record takes its line**, where `--record` asked for one (section
    15): the launcher holds the record alone, reads the digest of its last
    line, and writes the cell's line in one write, with that digest in it.
    Where `--send-journal` was given, a copy of the line goes to journald. A
    launcher that is killed before this writes nothing.

28. **A line about the cell** is written, where `--result` asked for one: one
    line of JSON, in one write, to a descriptor the caller opened
    (`--result 3`) or appended to a file (`--result FILE`). It says how the
    cell ended (`exit`, `signal`, `stopped`, `killed`, `time-limit`, `memory-limit` or
    `failed`), the code or the signal, the time limit and how long the
    building, the command and the whole cell took, the cell's id, the
    profile, whether a person approved the cell and what it could have
    changed where a profile has rules, and the grants as they were enforced:
    every path with its place and its right, the tmpfs directories, the
    process limit, the device files, the network, the Landlock version and
    the locks that were closed. It says what held the command (`isolation`:
    `cell`) and on what machine (`host`): the kernel's release, the
    architecture, the hypervisor the machine runs under where the processor
    or the firmware's tables say so (on WSL, `wsl`), the container where one
    says so, and the SHA-256 of the system-call filter as the kernel took
    it, so that a reader of a record can judge how strongly each cell was
    held without trusting a claim. Where there is a record, the line carries
    the digest of the cell's line in it, and whether the whole line or a
    shortened one went to journald. A cell that could not be built has a
    line too, with the sentence that says why. So has one that failed after
    the launcher forked — a step of the stage, of `init`, or the exec of the
    command — with the sentence that came back on the pipe of the cell, and
    with no code and no time for a command: nothing ran. The place the line
    goes to is opened before anything is built, so that a line that cannot be
    written is known before anything runs, and whatever goes wrong after
    that is written into the line; nothing of it goes to the command's
    streams.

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

Where Landlock is the second lock and where it is not, each tested by taking
the other lock off. It refuses every change to a read-only grant: a write,
cutting a file by its path (from ABI 3: below it the mount alone holds
that), opening it again for writing through `/proc/self/fd`, making a file,
a directory or a link, moving, renaming and removing. It does not hold two
things, which the read-only mount alone holds:

* **What a file says of itself**: its mode, owner, times and extended
  attributes. Landlock has no right for them.
* **A read-only grant inside a writable one**, as `--rw . --ro ./.git`.
  Landlock gives a path the rights of every rule above it too, and a ruleset
  cannot make a directory stricter than the one it is in.

### The filter

**It denies by default.** A cell may make the calls on a list, and a call
that is not on it does not reach the kernel: not one that is refused by name,
not one this version has never heard of, and not one that a later kernel
adds. [system-calls.md](system-calls.md) has the whole list and what each
other call answers. It is generated with the filter, from the Linux 6.19
kernel headers, for every machine the kernel has a table for. The program
checks the machine code first, then the call number:

* **Allowed:** what programs do with files, memory, processes, time and
  sockets: 273 of the 384 calls of x86-64, whatever their arguments, and
  seven more by theirs. The list holds no call because a kernel has it. Each was
  sorted by a person, and the script that writes the table stops at a call
  that has not been.
* **Refused, with `EPERM`:** the mount family (`mount`, `umount`, `umount2`,
  `pivot_root`, `open_tree`, `move_mount`, `mount_setattr`, the new mount API,
  `chroot`), namespaces (`unshare`, `setns`), modules and `kexec`, `reboot`,
  swap, accounting and quotas, NFS, `bpf`, `perf`, `userfaultfd`, the keyring,
  `io_uring`, `syslog`, setting the clock or the host's name, opening a file
  by its handle, `fanotify`, and the x86 port-I/O and `ldt` calls.
* **Open where asked for:** three groups that few programs need are closed
  unless `--calls GROUP`, or the `calls` of a profile, opens them. `debug` is
  what a debugger does to another process of its own cell (`ptrace` and four
  more); `aio` is the older asynchronous I/O (libaio); `numa` places memory on
  the nodes of a large machine. The built-in profile `build` opens `debug`, for
  the leak check of AddressSanitizer traces the program it checks. What was
  opened is in the answer of `plan` and in the record, as `calls`; and the
  digest of the filter in the record is another.
* **`clone3`** answers `ENOSYS`, so that programs fall back to `clone`, which
  the filter inspects: a `clone` with a namespace flag is refused.
* **Everything else** answers `ENOSYS`, as a kernel without the call does, so
  that a program takes the way it has for older kernels.
* **The x32 table** on x86-64: a call through it is killed.
* **The 32-bit table** on x86-64, reached by `int 0x80`, where the numbers
  name other calls: the machine code it is made under is not the one the
  program is checked for, so the process is killed before its number is
  looked at. A test makes `getpid` that way in a cell and the cell dies by
  `SIGSYS`; with only the filter off it answers.
* **`io_uring`** is refused at its three calls, because its operations run
  without system calls and no filter would see them: no ring can be made.

Every refusal is tested twice. A test of the program alone runs it on the
words the kernel would hand it, for each call. And a test in a cell makes
each refused call for real, 62 of them on x86-64, with arguments that make
nothing whoever answers: null pointers, a descriptor no process holds,
flags no call takes. Each gets the filter's answer. Then, with only the
filter off, the cell makes them again and the kernel answers each itself,
and not as the filter does (`EFAULT`, `EBADF`, `EINVAL`, `EOPNOTSUPP`,
`ENOSYS`): the refusals were the filter's. The calls the kernel refuses for
want of a capability before it reads anything (`pivot_root`, `fsopen`,
`fsmount`, `fspick`, `move_mount`, the module and `kexec` calls, `reboot`,
swap, `acct`, `vm86`, setting the clock or the host's name) are refused twice in a cell, by the filter and then by
the kernel, and are not made where no filter is. `crates/rsandbox-sys`
holds the list (`REFUSED`), and a test of the filter's program fails if a
call it refuses is missing from it.

What is on no list is tested the same way. In a cell, every number from 0 to
well above the last one the kernel gives out is called for real unless it is
allowed, 255 of them on x86-64, and each gets the filter's answer; with only the filter off, the
kernel answers and the check fails. Each group is called closed, where every
call of it is refused, and open, where the answers are those of a cell with
no filter. That the list is long enough is what the recipes of
[tools.md](tools.md) show: compilers, package managers, Chromium and a desktop
run under it.

And two rules look at what a call is given:

* **`ioctl` with `TIOCSTI` or `TIOCLINUX`** answers `EPERM`, on any
  descriptor. The first puts a byte into a terminal's input as if typed; one
  form of the second pastes the console's selection there. A program holding
  the terminal its cell was started from could type a command into the shell
  that started it, to run outside the cell once it ends. The kernel already
  refuses `TIOCSTI` on a terminal that is not the caller's controlling one,
  and the cell has a session of its own (step 22); the filter holds whatever
  the kernel's version or its `dev.tty.legacy_tiocsti`. The request is read
  from the lower 32 bits of its argument alone, as the kernel reads it: a
  filter that compared all 64 could be passed by setting the upper half.
* **Where the network is the host's** (section 6): `socket` is looked at by
  family, type and protocol, and every family but four answers `EACCES`;
  `listen` answers `EPERM` without `--listen`; `sendto`, `sendmsg` and
  `sendmmsg`, and `send` on the machines that have it as a call of its own,
  answer `EPERM` with the flag of Fast Open; the old multiplexer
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
  see whether a socket was bound. A browser that has the network needs
  `--listen` (section 18), and so has this.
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
  is `--reach`, below.
* **The sixth version of the internet protocol** is held by port the same way
  as the fourth (measured on 6.18 and 7.0).

Sharing the network costs 0.1 to 0.2 ms at start-up (section 9).

### The network by name, through a gate

A port is a blunt grant, and a cell that shares the network reads its tables.
`--reach RULE` gives the cell a network of its own again, and one way out: a
**gate** in the launcher. The cell cannot send a packet anywhere by itself:
its namespace has a loopback and nothing else. The gate listens on that
loopback, and the cell's programs find it as any program finds a proxy:
`HTTP_PROXY`, `HTTPS_PROXY` and `ALL_PROXY`, in both cases, are
`http://127.0.0.1:PORT`, with the port drawn from the cell's id. `--reach`
cannot be given with `--net`, `--listen` or `--udp`, and `--env` cannot name
one of those variables or `NO_PROXY`: the gate is the cell's proxy, and
nothing else is said of one.

**How it is built** (step 13). The launcher makes a socket pair before it
forks the stage. The stage, which is inside the cell's network namespace for
as long as the cell is built, brings up the loopback, binds the gate's two
listeners there, on `127.0.0.1` and on `::1`, and hands each to the launcher
over the pair, in a message of its own. A socket belongs to the namespace it
was made in, whoever holds its descriptor (section 11, fact 26): the
launcher takes the cell's connections on them from its own. The stage then
lets go of them, before `init` is forked: no process of the cell holds one,
for through `/proc` a process's descriptors are files of its own. The
launcher reads its end of the pair without waiting, so that its wait never
stands still. The gate runs in that wait, over the same `poll` as the
signals: no thread and no daemon.

**It needs both locks.** The cell keeps the call filter of a cell with no
network, and Landlock's scope over the user's abstract Unix sockets. That
scope needs ABI 6 (Linux 6.12), and a cell is built with a gate only where
Landlock and the filter are both on: a service of the host's that listens
on an abstract socket could otherwise be made to reach the network for the
cell, as it could for a cell with no network on a kernel before ABI 6. A
kernel without it refuses `--reach` in a sentence, and so does a build with
one lock taken off.

**What it speaks.** Three ways of asking, as the programs of a cell would
ask any proxy:

| What the program asks | What the gate does |
|---|---|
| `GET http://host:port/path HTTP/1.1`, a request in absolute form | carries it: the first line goes on with the address taken out, as a request to that one server, and the rest as it came; a connection the program keeps is read request by request |
| `CONNECT host:port HTTP/1.1` | answers `200`, and from then on carries bytes both ways; of a tunnel opened by name it reads the first message, which, where it is a TLS hello, must name that server (rule 7). TLS stays between the program and the server |
| the fifth version of the protocol named after socks (RFC 1928) | asks for no identification; `CONNECT` only, by an address of either version or by name |
| anything else | refused as the protocol takes it |

Over that protocol the gate answers by its numbers, as RFC 1928 numbers
them:
`0` made, `1` not served, `2` not allowed, `3` no network leads there, `4`
no host answered, `5` nothing answered, `6` out of time, `7` no such
command (BIND, and the association for datagrams), `8` no such kind of
address. Over the web it answers `403` where a rule did not allow it, `400`
where what came was not something it serves, and `502` where what was
allowed did not come to anything. The method of a request has to be written
as a method is, a token as HTTP defines one; nothing else of it goes on.
No datagrams: a cell that reaches through a gate sends none, by any call.

**A connection the program keeps is read request by request.** Many programs
pool their connections and send several requests on one. The gate reads each
whole, as it read the first, and judges it by the rules again:

* one for the place the connection goes to is carried, with its address
  taken out;
* one for another place that a rule names moves the connection: once all
  that was sent to the place it was opened for was given to it, the gate
  lets go of that place, keeps its line ended `moved`, and makes a
  connection to the other as for a first request. What the program said
  after the head of the request waits with it and goes on after it; while
  it waits, the program's side is not read, so no more of it is held;
* one no rule names is refused, and the connection is ended: the line of
  the place it went to is kept, and the request refused has a line of its
  own, with no byte in it;
* one that came, or still waited, after the other side ended the
  connection is not made: the line of the place it went to says it closed,
  and the request has a line of its own, refused.

The body of a request is read past by its `Content-Length` or by its
chunks, as a server reads it (RFC 9112, section 6.3), and nothing in it is
taken for a request. A head the gate cannot read one way is refused: a
line that does not end as the protocol writes one, with a carriage return
and a line feed, or that holds a byte below a space but a tab, which two
readers could read as two heads where one was written; the length of the
body said twice and differently, or said both by `Content-Length` and by
`Transfer-Encoding`; a field folded over more than one line; a space before
the colon of a field; a request of HTTP/1.1 with no `Host`. `Host` has to
say where the address of the request says it goes. A request that asks to
upgrade the connection (RFC 9110, section 7.8) turns it into a tunnel, as
`CONNECT` does, but only where the server answers `101`: the gate reads the
first line of that answer as the protocol writes it, and until it comes
nothing more is read of the program; what the program said before then goes
on as it came. On any other answer the connection is read as requests
again, `Host` and all. A request on such a connection has ten
seconds to be whole from its first byte, as the first has. The gate does
not read answers: a request for another place sent before the answer to
the one before it came moves the connection, and that answer is lost with
the place it was to come from. Nothing sound comes of requests made to two
places without waiting for the answer; programs ask one at a time.

**The rules, in the order they are held.**

1. **A name is looked at before it is looked up.** No rule covers it, and
   nothing is asked of any resolver: the host's resolver never hears of a
   name the cell was not granted, and the cell cannot say anything through
   a lookup beyond names a rule does cover.
2. **An address asked for by itself needs a rule for its range.** A rule of
   a name grants no address: a cell that may reach a name does not thereby
   reach every address it may stand for.
3. **What a granted name resolves to is reached only where it is public, or
   its range is granted too.** A public name has no business answering with
   the host's loopback, its private network, a link-local address of
   metadata, or anything else the IANA registries of special purposes say
   is not on the public internet (read on 19 December 2026). An address of
   the sixth version that carries one of the fourth is judged by the one it
   carries.

   Rule 2 holds the same way. An address that carries one of the fourth,
   mapped (`::ffff:127.0.0.1`) or under the well-known prefix of NAT64
   (`64:ff9b::7f00:1`), is named by a rule for the address it carries, or
   by a rule written for the space that carries it (`[::ffff:10.0.0.0/104]`,
   `[64:ff9b::/96]`). A wider range of the sixth version, as `[::/0]`, does
   not name it. Up to 0.2.0 it did, so `--reach '[::/0]'` reached the host's
   loopback and a cloud's metadata as `[::ffff:169.254.169.254]:80`.
4. **The gate connects to the address it looked at**, never to the name
   again: there is no second lookup between the look and the connection,
   and so no name to change its answer in between.
5. **The host's loopback is a destination like any other**: `--reach
   127.0.0.1:8080` reaches a server of the host's, through the gate. Only
   where a rule reaches the loopback are programs not told in `NO_PROXY` to
   leave it alone. It is known there by every spelling a rule could give
   it: as itself, in either version of the internet protocol, as the address
   of the sixth version mapped to the one of the fourth (`::ffff:127.0.0.1`),
   and as the one written under the well-known prefix from which an address
   is translated (`64:ff9b::7f00:1`).
6. **`Host` is the place asked for**, over plain HTTP: a request whose
   address names one place and whose `Host` names another is refused. Under
   TLS the request is not read; rule 7 holds what the gate can see there.
7. **A TLS hello names the place asked for**, in a tunnel opened by name
   (`CONNECT name:port`, or the protocol named after socks by name). What the
   program says first is held until it is known whether it starts TLS. If
   it does, the name of the server in its hello (SNI, RFC 6066) must be the
   name the tunnel was opened to; otherwise the tunnel is closed before a
   byte of it went on, and the line says `refused`, why, and the name the
   hello gave (`tls`). A hello that names no server is refused the same way,
   and so is one that is not written as the protocol writes it, or that the
   program ends before it is whole. What does not start with TLS is carried
   as it is, and so is a tunnel the program says nothing in. With Encrypted
   Client Hello the name checked is the outer one, of the server that
   decrypts. The hello is read by `src/tls.rs` (records of RFC 8446, section
   5.1, put together; the hello of section 4.1.2), which holds at most
   64 KiB and is fuzzed. A tunnel opened to an address is not held to a
   name: its rule grants the address.

A full stop at the end is allowed of a name, and of an address of the
fourth version: each is itself without it, in a rule as in a request. A
rule said as the record says it reads back as the same rule, and the
fuzzer holds the gate to that.

**Every connection is a line** (section 15): where, how much, how long, how
it ended and why it was refused; never what went across.

**A gate that cannot keep a line closes itself**, and the cell is ended, as
a request to stop ends it: a cell whose connections cannot be recorded is
not left reaching for nothing. The exit is `125`, and the sentence says so.

**What a cell with a gate still can, stated:**

* **Ask a shared server for another name, inside TLS.** The hello has to
  name the server the tunnel was opened to (rule 7), but what is inside the
  encryption is not read: a request there may ask a server that serves
  several names for another one in its `Host` (domain fronting), where the
  server allows it. A tunnel opened to an address, which its rule grants,
  may name any server. Over plain HTTP the gate reads, and `Host` has to be
  the place asked for.
* **Send requests without waiting for the answer.** The gate does not read
  answers: asked for two places on one connection, it moves the connection
  with each request, and the answer to the one before is lost.
* **Say a little through names it was granted.** A label under a granted
  domain goes into a lookup: `anything.granted.example`. That is a channel
  of some tens of bytes a lookup, to whoever answers for the granted domain
  and to the host's resolver, and to nowhere else.
* **Hold connections open.** 256 at once, two descriptors of the launcher
  each; the 257th waits in the listener's queue until one is gone. A
  request has ten seconds to be whole, a connection ten seconds to be made
  (two for each address a name resolved to, eight at most), and a program
  that has all it is getting and will not close its side has its connection
  dropped after ten more.
* **Be refused a lot.** Every refusal is a line, and one on the launcher's
  error stream, at most 64 of those: a cell cannot make the launcher say
  without end.

**Names are resolved by the launcher**, in a program of its own,
`rsandbox __resolve`, outside any cell and with the system's resolver: at
most eight at once for one cell, and each remembered for 30 seconds (two
for a name that was not found), 256 names at most.

What a gate costs is in section 9.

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
* **One request may come more than once, and is one.** A terminal sends its
  `Ctrl-C` to every process of the group in front, the launcher and the stage
  alike; `timeout` signals the program it started and then that program's
  group; a script may pass on what its child was sent too. So the launcher
  alone counts requests, and what comes within a quarter of a second of the
  first is the first again. The stage and `init` pass on one request, and
  whatever the launcher makes final reaches them as `SIGKILL`.
* **A request that comes when the cell has ended stops nothing.** The launcher
  is still to write the line in the record, and a request does not end it
  before that. It may be waiting for its turn, where many cells keep one
  record; if whoever holds the record does not let go of it for ten seconds
  after a signal came, the launcher gives up and says so, with the exit `125`.
* **The launcher is killed.** The stage dies with it, `init` dies with the
  stage, and the kernel ends the cell. Nothing is written: neither the line
  of `--result` nor the record (section 15).
* **The time limit runs out** (`--time SECONDS`). It is one alarm of the
  launcher's, and it does what a request to stop does: the command is asked
  to stop, and sent `SIGKILL` when it has not ended ten seconds later. The
  launcher then exits `124`, as `timeout` does, and its line about the cell
  says `time-limit`. The command can tell no difference between a limit and a
  request from its caller, and a limit is not kept while a request is being
  answered, so that neither is ever taken for the other.
* **An alarm from anywhere else** ends nothing: only the alarm that a stop
  request armed counts.
* **Where the cell reaches through a gate**, the launcher tells the gate
  first that the cell is being ended, before the stop is passed on. A
  program that is killed lets go of its sockets as one that closes them
  does, and that is the only way the gate can tell the two apart: from then
  on what the program's side lets go of is `cut` in the record, and not
  `closed`, unless the other side had ended and the program had all of it:
  nothing was left to cut. Where a cell ends by itself its programs have left
  their connections, and one is `closed` too, though the other side may be far
  away and has not ended its own yet; it is `cut` only where something the
  program said was still on its way. A gate that cannot keep a line closes itself, and that ends the
  cell the same way: the exit is `125`.

Exit codes: the command's own; `125` when the cell could not be built; `127`
when the command could not start, saying whether the program is missing or
there but without the loader or libraries it needs; `128 + n` when the command
was killed by signal `n`; `124` when the time limit ended the cell; `3` when
the profile's rules need a person to approve the cell and none has, or deny
it: nothing ran, and the sentence says which and why (section 16); `2` for a
mistake in the options. In the cases of `125` and `127` the line about the
cell says `failed`, with the sentence, whether the cell failed before the
fork or after it: it never says that a command ran.

A reader that goes away ends the writing quietly: `rsandbox doctor | head`
exits as any program of the shell does, by `SIGPIPE`, and prints no panic.

## 8. Limits

`--pids N` limits the command and all it starts to `N` processes, a thread
counting as one. It is `RLIMIT_NPROC`, which Linux 5.14 started to count per
user namespace; on older kernels the limit would count every process of the
user on the whole system, so `--pids` is refused there. It is refused to the
host's root too, as in a container that runs as root: the kernel lets that user
past the limit whatever capabilities it has left (`copy_process` in the source
of 6.18). Whether this is who started the launcher is read in
`/proc/self/uid_map`: its id is 0 outside this namespace. The cell's `init` and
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

**Memory and processor time.** `--memory SIZE` and `--cpus N` are kept by
cgroup v2, in a cgroup of the cell's own. A process without privileges may
write the files of a cgroup, and move processes into one, only below a
cgroup that was delegated to its user, so the launcher finds one first, once
per process:

1. The cgroup it is in, if this user owns that cgroup, the launcher is the
   only process in it, and its parent lets it hold the memory, cpu and pids
   controllers. It then moves itself into a `launcher` cgroup below it, since
   a cgroup with processes of its own cannot hand controllers down.
2. Otherwise, a transient scope from this user's systemd, as rootless Podman
   and `systemd-run --user --scope -p Delegate=yes` get one: a
   `StartTransientUnit` call over D-Bus (the session bus, or the manager's
   own socket `$XDG_RUNTIME_DIR/systemd/private`), naming the launcher's
   process, with `Delegate=true`. The client is in `src/bus.rs`: it writes
   one kind of call, reads either byte order, refuses a message over 1 MiB or
   nested deeper than 64, and is fuzzed. What the reply says is not trusted:
   the launcher waits until `/proc/self/cgroup` puts it in the scope it asked
   for.

A server of `rsandbox mcp` finds one before it serves, and moves itself into
the `launcher` cgroup below it. The launchers it starts are in that cgroup from
their first moment. One that finds itself in a `launcher` cgroup whose parent
is this user's, holds no process and has its controllers enabled makes the
cgroup of its cell there, and asks systemd for nothing. A launcher that is
killed cannot remove its cell's cgroup, so the server does.

The controllers are then enabled below that cgroup, and each cell gets
`cell-<first 16 of its id>` with `memory.max`, `memory.swap.max` set to 0
(no swap beyond the limit), `memory.oom.group` set to 1 (an out-of-memory
kill ends every process of the cell, never one of them) and `cpu.max` as a
quota of a 100 ms period. The stage moves itself into that cgroup before it
makes any namespace, so the cell's cgroup namespace is rooted there: inside,
`/proc/self/cgroup` reads `0::/`, and nothing of the host's tree is in view.
When the cell has ended the launcher reads `memory.events`, `memory.peak` and
`cpu.stat`: an out-of-memory kill makes the result line say `memory-limit`,
and `memory_peak` and `cpu_time_us` say what the cell used. The cgroup is
then removed, once the last process is out of it: an out-of-memory kill may end
the stage first, so the launcher waits for the others, three seconds at the
most.

Where no cgroup can be had, a cell that asks for a limit is refused with the
reason, and `rsandbox doctor` says which way applies here (probe `cell
limits`). A cell that asks for no limit never touches a cgroup, and costs
nothing more.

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

What a memory or processor limit costs, measured on 2026-12-20 the same way
(`/bin/true` with `/usr`, 150 runs of each kind, alternating): 5.2 ms with no
limit, 12.1 ms with `--memory 256M`, 11.4 ms with `--memory` and `--cpus`
(the 90th percentile 7.0, 45.5 and 16.7 ms). The 6 to 7 ms is the launcher
asking systemd for its scope and waiting until it is in it; the cell's own
cgroup costs little beside it. A launcher asks once, so it is paid per
`rsandbox run`. A server of `rsandbox mcp` asks once for all its calls
(section 8); until 2026-12-22 each call asked. The machine was busier than for
the table above (5.2 ms against 3.1 ms for the plain cell).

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

**What a record, a plan and a profile cost**, release build, the same
machine, on 2026-12-17: the whole launcher, the median of 400 runs with the
cases interleaved, so that drift in the machine hits them all. A cell
granted `/usr`, `/etc`, the binary itself and the directories of the C
library took 3.7 to 4.1 ms; `--result FILE` added nothing measurable;
`--record` 0.02 ms; `--record --send-journal` 5.2 ms, of which 5 ms is the
stay for journald (section 15). A profile from a file added 0.10 ms, and
0.27 ms with rules: reading the posture costs about 0.2 ms with `/usr` and
`/etc` granted. The built-in `build` added 0.45 to 0.5 ms and `shell` 0.6 to
0.85 ms, each over a cell granted `/usr` and `/etc` by hand.

**What a call through the server costs**, release build, the same machine,
on 2026-12-18: cells of `true` granted `/usr` and `/etc`, 200 at a time and
five rounds, the launcher started by hand and through `rsandbox mcp` in
turns that alternate, so that drift in the machine hits both. By hand 3.95
to 4.89 ms a cell, through the server 4.55 to 5.33 ms a call, over four
runs: the server adds 0.3 to 0.9 ms a call, about half a millisecond, which
is the launcher's line read back, the end of two streams kept, and the
answer written (section 17).

**What a cell that is ready saves**, release build, the same machine, on
2026-12-22: calls of `true` as the client sees them, from the request written
to the answer read, with `/usr` and `/etc` granted. Six servers ran side by
side and were asked in turn, 150 calls each, so that the machine's other work
fell on all alike; there was much of it (a load of 10 to 14 on four
processors), so the figures are to be read against each other. In
milliseconds, the 10th percentile, the median and the 90th:

| | before 2026-12-22 | `--ready 0` | `--ready 1` |
|---|---|---|---|
| no limit | 18.0, 30.1, 53.0 | 18.9, 29.2, 50.0 | 10.9, 16.1, 29.6 |
| `--memory 256M --cpus 1` | 44.1, 56.5, 76.9 | 31.8, 40.5, 61.7 | 9.4, 24.0, 38.5 |

All 150 calls of each server with a cell ready found it so. The middle column
of the second row is the shared scope alone. What is left of a call is mostly
the kernel's: starting `true` took 2.0 and 3.6 ms with no cell around it (10th
percentile and median), and the namespaces are taken down after it. A cell
that waits is three processes asleep, which together hold about 1 to 1.5 MiB
that nothing else shares, and used no processor time in five seconds.

**What a gate costs**, release build, the same machine, on 19 December
2026, rounds interleaved, the machine otherwise idle, and taken three
times, so that ranges are given: a cell of `true` takes 4.4 to 4.9 ms to build, with a gate and without one: the gate adds at most 0.35 ms, within what two rounds differ; one fetch of 64 MiB runs at 1.5 to 1.7 GiB/s through the gate, where a cell sharing the network does 2.8 to 3.1 and the host itself 3.6 to 4.1; and
300 small requests one after another take 0.45 ms each through the gate and 0.23 to 0.25 ms in a cell sharing the network: the gate adds a fifth of a millisecond. A third run, with the machine slower throughout, had the
same proportions at every step: the gate adding under a twenty-fifth of
the building of a cell, bulk through it at about half, and a small request
taking between once and a half and twice as long.

## 10. Threat model

[threat-model.md](threat-model.md) says this for users, with when to run a
cell inside a VM.

**Held against:**
* **A cell that reaches through a gate reaching what no rule names**: by
  address, by name, by what a name resolves to, by any of the three ways of
  asking, by a lookup of a name it was not granted, or without asking the
  gate at all; or on a connection the program keeps, by a request read as
  no request, with a `Host` that is not the place it asks for, with a line
  ended as the protocol does not end one (which two readers could read as
  two heads), or by a request that asks to upgrade the connection and is
  answered otherwise than `101`, after which it is read as requests again
  (section 6).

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
* **A process of the same user that would read what a cell was given.** Once
  the launcher has read its options it writes over its own command line, so
  the process table and journald hold a title and not the arguments
  (section 15). For the few milliseconds before, they are there, as they are
  for any process.
* **A cell that would read or change what is said of it.** Its line and its
  record are written by the launcher, from outside the cell.
* **A tool call that would widen its cell.** The cell of `rsandbox mcp` is
  fixed by the command line the server was started with; a call names a
  command, a directory of the cell and a limit no longer than the server's
  own, and anything else is refused before any cell exists (section 17).
* **A cell that would outlive the server that started it.** Every launcher
  is tied to the thread that started it, and ends, with its cell, however
  the server went, killed included.

**Not held against:**
* **A gate that reads inside TLS.** It reads the hello, not the encryption
  after it: a request inside may ask a shared server for another name it
  serves (rule 7, section 6).
* **A cell saying a little through the names of a domain it was granted.**
  A label under it goes into a lookup (section 6).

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
* **A browser on one lock.** In a cell a browser runs without its own
  sandbox, on the cell's alone: it is confined, and so is every renderer it
  forks, but not one from another. A cell that has the network and runs a
  browser has `--listen`, and with it the limit above (section 18).
* **Whoever has the key of the record.** A signature shows who wrote a line
  to whoever has the public key from somewhere else. Whoever has the private
  one, which is this user and every program of theirs outside a cell, can
  write a whole record anew. Against them, and against newest lines that are
  gone, the digest of the last line is kept somewhere else (section 15).
* **What the caller keeps.** The history of the shell, the log a harness
  keeps of its tool calls and of what it was answered, and the environment
  the launcher itself was started with.
* **A harness that runs a command outside rSandBox.** A hook that does not
  run, fails or times out leaves the command bare, as both vendors say of
  theirs, and so does a call the hook is not made for. What holds is the
  cell once the command is in it, and the server where the harness's own
  shell tool is denied (section 17).
* **The standard streams.** They are passed as they are.
* **The host's memory and processor time, without a limit.** A cell given
  neither `--memory` nor `--cpus` can use all of them (section 8).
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
22. **A process's arguments are strings in its own memory, and `/proc` says
    where they are.** `/proc/<pid>/stat` prints the address where they start
    and the address after the last one (`fs/proc/array.c`: `arg_start` and
    `arg_end`), and the kernel means them to be written over:
    `/proc/<pid>/cmdline` gives what lies between the two while the last of
    them is a null byte, and takes the environment for part of the title
    when it is not (`fs/proc/base.c`, `get_mm_cmdline`). The strings of the
    environment come after `arg_end` and are not touched. Measured on 6.18:
    a process that had written a title there was shown that title and empty
    strings after it, by `/proc/<pid>/cmdline`, by `ps` and by journald's
    `_CMDLINE`.
23. **journald keeps no datagram longer than 4,096 bytes, and says nothing
    when it drops one.** Measured on 6.18 with systemd 260.1: of two
    datagrams sent one after the other, one of 4,094 bytes was kept and one
    of 4,101 was not. A line goes to journald whole when it is no longer than
    4,096 less `MESSAGE=` and the end of the datagram, and shortened
    otherwise (section 15).
24. **journald notes who sent a line from `/proc` when it gets round to the
    datagram, not when it arrives.** Measured on the same: of twelve senders
    that ended at once, four were noted with their command line and their
    program; of twelve that stayed a millisecond, all were. The launcher
    stays five milliseconds after it sends.
25. **A hostname is 64 bytes at most.** Read in the source of 6.18:
    `__NEW_UTS_LEN` is 64 (`include/uapi/linux/utsname.h`), and `sethostname`
    answers `EINVAL` beyond it, and asks for `CAP_SYS_ADMIN` in the user
    namespace that owns the UTS namespace (`kernel/sys.c`), which the stage
    has in the one it has just made. A cell's id is 64 digits in
    hexadecimal: it fits whole.
26. **A socket belongs to the network namespace it was made in, whoever
    holds its descriptor.** Measured on 6.18: the stage binds the gate's
    two listeners in the cell's new namespace and hands them to the
    launcher; the launcher takes the cell's connections on them from the
    host's namespace, and the cell's own `/proc/net/tcp` lists them among
    its sockets and none of the host's.

## 12. Requirements

* **Linux.** Written against 5.13 and later, where Landlock exists. The
  `mount_setattr` call needs 5.12; older kernels lock the one mount.
* **Unprivileged user namespaces.** The cell is built with no privileges, so
  the user must be allowed to create a user namespace. `rsandbox doctor` probes
  it and names the two common refusals: `kernel.unprivileged_userns_clone`
  set to 0, and, on Ubuntu 24.04 and later, `kernel.apparmor_restrict_unprivileged_userns`,
  which lets only programs with an AppArmor profile create one. For the second,
  `rsandbox apparmor` prints the profile, and the administrator loads it:
  ````
  rsandbox apparmor | sudo tee /etc/apparmor.d/rsandbox
  sudo apparmor_parser -r /etc/apparmor.d/rsandbox
  ````
  It is of the form Ubuntu ships for the programs it lets make namespaces:
  a name, `userns,`, and `flags=(unconfined)`, attached to the binary's path
  as the kernel knows it, every link followed (or to the paths given, as
  `rsandbox apparmor /usr/bin/rsandbox`). A path holding a character
  AppArmor reads as a pattern, a variable or a quote is refused rather than
  escaped. **What it gives up:** the restriction keeps a program without
  privileges from the capabilities a user namespace holds, and so from the
  code of the kernel those reach. With the profile, `rsandbox` has them
  while it builds the cell. The command the cell runs has none: it holds no
  capability, `no_new_privs` is set, and the filter refuses every call that
  makes a namespace. A build with debug assertions can take those locks off
  for its tests, so it prints no profile. Continuous integration runs the
  cells' suites on Ubuntu 24.04 with the restriction on and this profile
  loaded, and checks that without it a cell is refused with this advice.
  The other way is to lift the restriction for every program, with
  `sysctl -w kernel.apparmor_restrict_unprivileged_userns=0`.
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
  this one, `--net`, `--listen`, `--udp` and `--reach` are refused with a
  sentence, and a cell keeps a network of its own.
* **No privileges are used**, and none are asked for. Started by root, the
  launcher maps root to root: the cell's processes are root on the files they
  are given.
* **journald, for `--send-journal` only.** It is looked for before anything
  is made, and where its socket is not there the option is refused before
  anything runs. Nothing else needs it.

## 13. How it is tested

443 tests, run in debug and in release builds and one at a time, on
kernel 6.18 here, and by continuous integration on kernel 7.0, on x86-64 and
arm64, for every push and pull request. The counts in the items below are those of the day each
part was built; [rust.md](rust.md), section 2, has today's by file:

* **81 cell tests** start the real `rsandbox` and look at the cell from within,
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
  every step in turn** (section 4, "What a test can do to any step"): 25
  steps to stop at, 18 to hold at and then kill the launcher during. In each
  the command never runs, nothing stays on the host, and no directory is
  left behind. A cell held at each of the 18 is also asked to stop, and ends
  as a command does that was asked, and never as a cell that failed.
* **A time limit ends a cell** with `124`, after the grace period where the
  command ignores the request; **a line about the cell** is checked field by
  field, for a cell that ran, one that could not be built, and one whose line
  could not be written at all, which is known before anything runs.
* **A cell is known by its id**: `RSANDBOX_CELL` in the cell is 64
  hexadecimal digits, and is the cell's hostname.
* **A record is whole, and is tried every way**: two cells chain, each line
  carrying the digest of the one before it; a line that is edited, moved,
  cut out from inside, or cut off at the end against a witness is found, and
  named by its number; the record holds no argument and no value of the
  environment, only keyed digests, and a value that is known is found by
  its digest; the key is this user's own, mode 0600 in a directory of
  0700, and made once; a record that cannot be kept is known before
  anything runs, and nothing is added to a file that is no record; and a
  line goes to journald as a copy, where journald is, and is read back from
  the journal.
* **No process shows what a cell was given**: while the cell runs, the
  command line of the launcher and of every process it started is the title
  and not the arguments.
* **A plan says what the cell could do**, checked against what the same
  tests show the cell can change and reach; **a profile** adds its grants
  to the cell, and its rules ask for a person (exit `3`) until `--approve`
  says one approved.
* **The exposure guard refuses what could leak** (20 tests, in
  `tests/exposure.rs`, through the binary). A place marked confidential with
  the network needs a person, and runs with `--approve`; without a way out,
  or without anything confidential, it runs; a tmpfs over the place hides
  it; a grant inside a marked tree counts, and a neighbour whose name only
  starts the same does not; a store of credentials counts with no mark, when
  the home is a link, when the grant names another mount of it, and when a
  part of it is granted by itself; a
  socket inside a writable grant is a way out; a session bus that acts for
  the user is refused by `rsandbox run` with no profile and no mark, and
  the command never runs; a profile rule for exposure decides, and its deny
  is not lifted by `--approve`; every built-in profile asks a person; a mark
  that is relative, or not on the host, is refused; a file of secrets in a
  writable grant lets a cell with no way out run, and is named when the
  same cell is given a socket.
* **A signature is checked by somebody else** (11 tests, in
  `tests/sign.rs`). OpenSSL, which shares no code with this program, checks
  the attestation of each line over the bytes DSSE says are signed, reads the
  keys made here, and makes keys that sign here. A stranger with the record
  and the public key alone verifies it; and every way to change a record is
  tried by somebody who can write the file and has read how it is made: a
  line edited, all of it chained anew with the old signatures, with none, and
  with their own, under their own name and under the owner's. A cell is
  refused by every way to the key, a link and a second place included. While
  a command runs, the memory of the launcher and of every process of the cell
  is read, and the private key is in none of it. A key that is exchanged
  while the cell runs signs nothing. An authority of the test's own stamps
  the end of a record (RFC 3161), and the stamp is found again when the
  record has grown.
* **An engagement is held to from the outside** (11 tests, in
  `tests/engagement.rs`). Thirteen cells outside one are each refused with
  and without `--approve`, by `plan` too, with nothing run and a line in the
  record; the same cell inside it runs, and its line has the digest of the
  file. A file the cell could change is refused by each way there is to it:
  directly, as itself, through a link it could move and through one that
  leads there. What is out of scope inside a wider `--reach` is not reached,
  as IPv4 or as IPv6. Names are tested in a network namespace of the test's
  own, where two addresses of the public internet are on the loopback, the
  target's and a stranger's: a name in scope that leads to the stranger, and
  the pinned name once it is moved there, reach nothing, and both do without
  the engagement. A cell ends with its engagement; a command that ignores
  the request to stop reaches nothing after the end, and a tunnel it holds
  open is closed at the end. A server and a hook hold
  their cells to it.
* **A line says `failed` when nothing ran.** A cell that fails after the
  launcher forked — at a directory of the cell that is not there, at a
  program that cannot be run — ends `125` and `127` as before, and its line
  says `failed`, with the sentence, and no code and no time for a command.
  Each step of the building is broken in turn, and the line has to name the
  step; a grant with a file in its way is refused as a caller meets it, and
  the line and the record both say why.
* **The server is driven over pipes, as a harness drives it** (15 tests). A
  client of the suite's own speaks both revisions of the protocol, and each
  answer is checked in the shape of its own; a command runs in the cell and
  its line comes back; a call names nothing that widens the cell; only the
  end of what a command writes comes back; a request asked to stop is
  answered by nothing; a client that goes away ends every cell; a launcher
  ends with the server however the server went, killed with `SIGKILL`
  included; too much waiting is refused, and nothing more runs; as many
  cells run at once as the server was asked for; the server shows no more of
  its command line than its name; a server whose grants are wrong, or whose
  cell its profile does not let run, serves nothing.
* **A cell that was ready is the cell the call would have got** (20 tests).
  A directory or a file that takes the place of a grant, by a rename, by a
  link, or made again under the same name; a mount made inside a grant, and
  one made elsewhere; a socket that appears; a secret that appears beside a
  way out; a profile, an engagement or a limit that changes; each option of a
  profile, one at a time: each call gets what is there when it is made, or is
  refused. The gate of a cell that waited holds to the rules and the scope of
  the call. No two calls share a cell, its files, its processes or its name. A
  process of a waiting cell that is killed costs the next call nothing but the
  time to build, and a call given to a launcher as it ends is run by another,
  and once; a server that is killed leaves none; and the cgroups of cells
  whose launchers were killed are gone. The comparisons of the grants, the
  mounts, the sockets, the environment, the tmpfs, the processes, the limits
  and the gate were taken out one at a time, and a test failed for each but
  the last: a cell with a gate and one without also differ in their
  environment.
* **Each hook answers as its harness expects** (10 tests). A shell call
  comes back as the same call inside a cell, and the wrapped command runs
  there and comes whole; a call that is not the shell tool's is left alone;
  a call that names no command ends the call; where a profile needs a
  person, Claude Code is asked and shown the command as it would run, and
  Codex is refused; a cell its profile denies is wrapped for neither; what
  the hook cannot wrap, it refuses; a call's timeout makes the limit of the
  cell smaller; the shell is the one the harness names; a request that is
  no request ends the call.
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
* **71 unit tests** cover the option reader, the mount order, the ceilings of
  `doctor`, the line about a cell, the record (its keyed digest against RFC
  4231, the last line read from the end of a file, a file that is no record,
  what journald takes, the key made once and kept, and that the record holds
  no content), the reader of a record, the profiles and the sentence of a
  refusal, the doctor's report, the server's reading of a message, what it
  says of its cell, and the end of a stream it keeps, the hook's answer and
  the command it wraps, the filter's generated program (interpreted
  instruction by instruction, sockets and Fast Open included), the signal
  sets, the command line hidden, and the raw calls.
* **Fifteen tests** in `tests/gate.rs` run the gate in
  cells: what a cell reaches and what it does not, by address, by name and
  by every way of asking; a name looked up only where a rule names it and
  reached only where granted; a line for each connection, whole under
  `rsandbox verify`, and a copy in journald; the cell's own table of
  sockets, with none of the host's; the gate named in the environment, and
  the options it cannot go with; the launcher killed, and nothing left; the
  cell ended by its time limit with a connection open, which is `cut`; a
  line that cannot be kept, which ends the cell; every lock it needs; every
  step of a cell with a gate broken in turn; a connection the program keeps,
  with each request on it judged and carried with its address taken out, to
  two places, and one refused; and `curl`, a client that knows nothing of
  rSandBox, fetching through the gate. `pip`, `npm` and Python's `urllib`
  install and fetch through it from a registry of the suite's own, in
  `tests/tools.rs`. Seventeen unit tests and thirty-nine scenes
  in `src/gate.rs` read the rules and the requests and drive the gate in
  process: a connection the program keeps from request to request; a request
  for another place that waits for the move, with what came after it; a line
  not written as the protocol writes it; a tunnel only where the server
  switches; how long a request has, counted from its first byte; how many
  connections the gate keeps at once; and what it does when the other side
  ends first.
* **Eight tests** in `tests/walls.rs` run `rsandbox plan --probe`: every wall
  of a cell with no option is found closed; a way that was granted is found
  open, and the others stay closed; a file that a grant shows under another
  name is expected there; what the gate refuses is refused by it, and not for
  want of a gate; a cell that may not run is not built; and with a lock taken
  off, in a debug build, the walls it holds are found to have fallen, with the
  exit `1`.
* **10 tests run the recipes of the host's tools** ([tools.md](tools.md),
  `tests/tools.rs`): a shell, gcc, cargo offline, pip and npm offline, pip,
  npm and Python's `urllib` through the gate from a registry of the suite's
  own,
  Chromium headless with and without the network grant, Firefox, a screen
  of Xvfb's, and a device by name — each in a cell where the host has the
  tool, and said and returned where it has it not.
  `RSANDBOX_REQUIRE_TOOLS=1` makes a missing tool a failure. None of them
  sends anything beyond the loopback.
* **The option reader, the ceilings, the reader of a record, the profiles
  with their rules, the server's reader, the hook, and the gate's rules,
  names, addresses and readers are fuzzed**
  ([rust.md](rust.md), section 7): on every pull request, and every night
  with the address sanitizer.
* `rustfmt` and `clippy -D warnings` in both profiles; `forbid(unsafe_code)`
  everywhere but the crate of raw calls, where every block carries its reason,
  and the count of them is held.
* Built with the oldest Rust the project says it builds with, 1.85.0, every
  target of the workspace and of the fuzz crate ([rust.md](rust.md), section 6).
* Compile-checked for every Linux target the Rust toolchain publishes
  (section 14); the musl targets among them, where the C library differs.

## 14. Architectures

The table of system calls is generated by `tools/syscalls.py` from the kernel's
own headers (6.19 today): seventeen tables, and the machine codes for the
audit header the filter checks. The cells are built and tested on
x86-64 and arm64. rSandBox is compile-checked for every Linux target the official Rust
toolchain publishes (35, Android and OpenHarmony left out). The kernel has tables for machines Rust publishes no
target for; those tables are generated but could not be compiled here.

## 15. The record of a cell

`--result` tells the caller what happened (section 4, step 28). **`--record
FILE`** keeps it: one line of JSON per cell, appended to a file of the host,
each line carrying the digest of the line before it. The launcher writes both
from outside the cell, which can neither read them nor change them: a cell
has a file only where it was granted, and a grant of the record to a cell
would be a grant to change what is said of it.

### What a line holds

Around the line of `--result`, which is flattened into it:

* `schema`, the number of the shape of the line: `3` for every line 0.3
  writes, about a cell or about a connection through the gate. 0.2 wrote `2`
  and 0.1 `1`; a reader refuses a shape later than its own;
* `cell`, the id of the cell, and `launcher`, the user and the process that
  started it;
* `program`, as it was named on the command line;
* `arguments` and `environment`: one keyed digest for each argument and, for
  each variable, its name and the keyed digest of its value;
* `key`, by which key they were digested: the first sixteen digits of the
  digest of the key itself, which says which key to look under and nothing
  else;
* `engagement`, what the file of `--engagement` calls itself, who it says
  authorized it, when it ends, its SHA-256, and the key it was checked to be
  signed with, where the cell was held to one;
* `prev`, the digest of the line before this one, and nothing for the first
  line of a file;
* `started` and `ended_at`, each on the kernel's monotonic clock and on the
  wall clock;
* `signature`, the last member: `keyid`, the SHA-256 of the public key in DER,
  and `sig`, the signature. A line kept with `--unsigned` has none.

**The digests are keyed**: HMAC-SHA-256 (FIPS 198-1), over the kind of the
value, a null byte and the value, with the kinds `rsandbox 1 argument` and
`rsandbox 1 environment` (over `NAME=value`). Under one key a value always
gives the same digest, so a value that is already known can be looked for in
a record (`rsandbox digest` prints the digest of values named on its command
line, or read one per line from the standard input), and a record cannot be
read backwards into what ran. What is the policy stays as plain text: the
program, the paths of the grants, the names of the variables and the sentence
of a refusal. Without them the record would say nothing.

**The key** is 32 bytes of the kernel's randomness in a file of this user's
own: `$XDG_STATE_HOME/rsandbox/key`, else `~/.local/state/rsandbox/key`,
made with mode 0600 in a directory made with 0700, the first time a record is
asked for. `--record-key FILE` names another; a file that holds 64
hexadecimal digits is read as them. Two launchers that start together make it
once: the file is made with `O_EXCL`, and a launcher that finds it already
there waits up to a second for its 32 bytes. A key of all zeros is refused:
it is what a file of nulls would give.

**The chain.** Each line carries the SHA-256 of the line before it, as it
stands in the file, byte for byte. `rsandbox verify FILE` reads the record
from the start and names the first line that is not as it should be, by its
number: `not-a-line` (not one object of JSON that names a cell, or one that a
later rSandBox wrote), `broken` (it does not follow the line before it:
something was changed, moved or cut out from inside), or `truncated` (the
record does not end where `--expect-last HASH` says it should: the newest
lines are missing), and, of the signatures, `unsigned`, `other-key` or
`forged`. It exits `0` for a record that is whole, `1` for one that is not,
and `2` for a mistake in the options; `--json` says the same for a program.

A chain cannot show that the newest lines are gone, because nothing follows
them to disagree. So whoever keeps the record keeps the digest of its last
line somewhere else, and `--expect-last` answers whether the record still
ends there. `--expect-line HASH` answers whether it still holds that line,
for a record that has grown since: as every line carries the digest of the
one before, all up to that line is then as it was (`no-such-line` where it is
not there).

### The signature of a line

The chain shows that a line was changed. It does not show who wrote the
lines: whoever can write the file can write another whole record. The
signature does, to a reader who has the public key from somewhere else.

**What is signed is an attestation; what is kept is the line.** The signature
is not over the bytes of the line, but over a statement of
[in-toto](https://github.com/in-toto/attestation) that is made from the line
and from nothing else: its subject is the line without its signature, by its
SHA-256; its predicate is that same line; its type is
`https://rsandbox.github.io/record/v1`. The bytes that are signed are those
of a [DSSE](https://github.com/secure-systems-lab/dsse) envelope around it.
So a line stays one object that any tool reads, and `rsandbox attest FILE`
makes the envelopes out of the record with no private key, for a verifier
that has never heard of rSandBox. `prev` is in what is signed: a signature
speaks for the lines before its own, as they were when it was made.

**The signature is the last of the line and has one spelling.** Its key's
name and the signature itself have one length each, so a line has one form
with it and one without, and taking it off is cutting off so many bytes. A
line with a `signature` in any other place or spelling is `not-a-line`, and
is not taken for one without.

**`rsandbox verify FILE --public-key KEY`** wants every line signed with that
key, or with one of them where it is given more than once. Without it, the
lines that name this user's own key are held to it, and the answer says how
many were signed with a key that was not there, which nobody checked. Ed25519
is checked in the strict way of the library (`verify_strict`): a public key
of small order, by which a signature could be made to fit anything, is no
key.

**The key** is 32 bytes of the kernel's randomness, in the form every tool
reads (PKCS #8 in PEM, RFC 8410), at `rsandbox/signing-key.pem` beside the
other. It is written whole under another name and then linked to its own, so
launchers that start together make one, and none reads half of it.
`--sign-key KEY` names another, which has to be there and be its owner's
alone; `rsandbox public-key --new KEY` makes one, and so does `openssl
genpkey -algorithm ed25519`.

**Where the private key is.** The processes that build a cell are copies of
the launcher, with all that is in its memory. So the launcher looks at the
key before the cell and lets go of it, and reads it again for each line,
after the cell or from outside it; it wipes it each time. If it is another
key by then, nothing is signed with it, and the cell ends `125`. And a cell
that could read the file is refused before anything runs: it could write what
it likes in the launcher's name. Its place is found as the guard against
exposure finds one, through links and every mount of it, and the directory of
both keys is one of that guard's stores of credentials.

**A time from somebody else.** `rsandbox verify FILE --json` says the digest
of the last line in `last`. That is what a time-stamping authority takes (RFC
3161), and it stands for the whole record up to there:

```console
$ openssl ts -query -digest "$LAST" -sha256 -cert -out record.tsq
$ curl -sS -H 'Content-Type: application/timestamp-query' \
    --data-binary @record.tsq "$AUTHORITY" -o record.tsr
$ openssl ts -verify -digest "$LAST" -in record.tsr -CAfile authority.pem
$ rsandbox verify record.jsonl --public-key key.pem --expect-line "$LAST"
```

Only the digest goes to the authority. Kept apart from the record, the answer
is also the witness that its newest lines are not gone.

**When it is written.** Before anything is built, the launcher has loaded the
keys, looked at the file of the record, and seen whether journald is there
where a copy is asked for; so a record that cannot be kept is known before
anything runs. A file that holds anything but lines of rSandBox's is no
record, and nothing is added to it. When the cell has ended, the launcher
opens the record, holds it alone (`flock`), reads its last line from the end
of the file, and writes its line in one `write`, with the digest of that line
in it: launchers that end together chain one after the other. The line of
`--result` follows, carrying the digest of the line in the record.

**A launcher that is killed** (`SIGKILL`) **writes nothing**, and the record then has no line
for that cell. If it is killed inside the write, or the disk fills under it,
the last line of the record is cut short; no line is added after it, and the
refusal says why, until a person has moved the cut line away.

### A copy to journald

`--send-journal` sends the line to journald as one datagram, in the format
journald takes from programs (`MESSAGE=<line>`). It is a copy and not the
store: another process holds it, with its own access rules, and journald adds
who sent it: the user, the group and the process, from the datagram's own
credentials, and the program's name and command line, which it reads from
`/proc`. Three limits, each measured (section 11, facts 23 and 24):

* **4,096 bytes.** Journald silently drops a longer datagram, so a line
  longer than that less `MESSAGE=` is sent shortened: the cell, its
  predecessor, the digest of the whole line, the program, how it ended, the
  sentence of any error, the times and the key, with `"journal":
  "shortened"`. The line of `--result` says which of the two went, in
  `journal`.
* **The rate limit.** Ten thousand messages in thirty seconds by default; what
  passes it is dropped. The sender is not told; journald writes afterwards how
  many lines it dropped.
* **The sender's command line.** Journald reads it from `/proc` when it gets
  round to the datagram, so the launcher stays five milliseconds after
  sending, and a journald slower than that, as on a busy machine, notes only
  what it has from the kernel: the numbers of the process, the user and the
  group.

### The command line of the launcher

Journald keeps the command line of a sender as plain text, in a field of its
own (`_CMDLINE`). Without what follows, a copy of the record in the journal
would hold every argument of every cell, and so would the process table.

Once the options are read, the launcher writes over the strings of its own
arguments (section 11, fact 22) with a title, `rsandbox run`, and null bytes
to the end of them, and never beyond: the environment it was started with is
the caller's. From then on `/proc/<pid>/cmdline` shows the title and empty
strings, for the launcher and for every process it starts, as they are
forked after. `rsandbox plan` and `rsandbox digest` do the same, with their
own names, and so do `rsandbox mcp` and `rsandbox hook`, before the first
message is read and before any call is answered: the grants of a server, or
of a hook, may hold what no other process should read, as a variable of the
cell's environment does. Every launcher the server starts hides its own
command line in turn, as any launcher does.

It cannot be done before the options are read, so for those few milliseconds
the arguments are in the process table as those of any process. Where the
kernel does not let it be done, the launcher says so and goes on; with
`--send-journal` it refuses the cell before anything runs instead, because
journald would write the arguments for good.

### The lines of connections

Where a cell reaches through a gate and `--record` was given, one line of
JSON is kept for every connection, as it ends, in the same file and on the
same chain as the lines about cells, signed as they are: `schema` `3`, `kind`
`connection`, the cell's id, the digest of the line before it, and:

* `via`, how the program asked: `socks`, `connect` or `http`;
* `asked`, what it asked for, as it asked: `HOST:PORT`, whatever came of it;
  and `name` and `port` by themselves, the name only where it asked by one;
* `address`, the address that was reached, where one was;
* `ended`: `closed`, `refused`, `failed`; `cut`, which is the cell being
  ended with the connection open, or ending by itself with something of it
  still on its way (section 7); or `moved`, which is the program asking for
  another place on the same connection, where the gate let go of this one
  for that request, to make a connection to that place or to refuse it
  (section 6);
* `why`, the sentence where it was refused or failed;
* `ms`, how long it was open, and `sent` and `received`, the bytes that went
  each way;
* `requests`, how many requests of the web the gate read on it to this
  place: `0` on a tunnel, which it does not read, and on a request refused;
* `tls`, the name of the server a tunnel's TLS hello gave, where the tunnel
  was opened by name and spoke TLS: the name asked for, or, where the tunnel
  was refused for it, the one the hello gave instead.

The name asked for is plain text, as the program of a cell is in the line
about the cell: where a cell went is what the record is for. No path, no
query and no byte of what went across is in it. The line about the cell
carries a `gate` object: the port, the rules, and the counts of connections,
refusals, failures and bytes. A connection still open when a launcher is
killed has no line, as a cell then has none. `--send-journal` sends each
line of a connection to journald as it is kept, without the stay that the
line about a cell has (section 11, fact 24): the launcher is alive and
waiting on the cell when it sends, and at the cell's end the cell's own
line follows, with its stay, before the launcher ends.

## 16. What a cell could do, before it runs

Confinement says what a cell cannot touch. The other half of the question is
what it *could* change if the command did everything its grants allow.
**`rsandbox plan [GRANTS...] [-- COMMAND]`** answers it as JSON and builds
nothing (unless its walls are to be tried, below), and the launcher asks the same question of a cell before running it
wherever its profile has rules.

### The posture

The posture is the most the grants let the cell change, read from the grants
alone:

| Posture | The grants say | What no copy puts back |
|---|---|---|
| `nothing-to-undo` | read-only grants, and tmpfs directories of the cell's own | nothing |
| `file-reversible` | and a grant for writing | nothing, in principle: the cell could change exactly those places |
| `has-residue` | and a socket granted by itself, a socket in a directory it may write to, a device granted by itself, or the network | whatever those did |

Each grant's source is looked at once (`lstat`; no link is followed), as the
cell will see it. A directory granted for writing is looked through for
sockets three levels deep and in its first thousand entries, because what is
closed in a grant for reading is open in one for writing; where that look
stopped early, the answer says so (`looked_everywhere` is `false`). The
answer names the places (`changes`: each path on the host, and its place in
the cell where that differs), the sockets (`sockets`), and the kinds of
residue (`residue`: `socket`, `device`, `network`).

### Credentials

The answer also names what the cell could reach that acts for this user
(`credentials`: each a path and what it holds), and opens none of them:

* the session bus of this user, the sockets of Docker, Podman and libvirt,
  the system bus, `$SSH_AUTH_SOCK`, and `$XDG_RUNTIME_DIR/bus`;
* under the home directory, where a grant covers one: `.ssh`, `.gnupg`,
  `.aws`, `.azure`, `.config/gcloud`, `.kube`, `.docker/config.json`,
  `.config/containers/auth.json`, `.cargo/credentials.toml`, `.netrc`,
  `.npmrc`, `.pypirc`, `.git-credentials`, `.config/gh`, `.claude`, `.codex`,
  `.gemini`, and beside them `.claude.json`, the account details of the
  Claude Code harness and the servers it is told of;
* files named `.env` or `.env.something` at the top of every directory
  granted, and in the directories one level below one the cell may write to.
  The directories the Filesystem Hierarchy Standard keeps for programs and
  libraries (`/usr/bin`, `/usr/lib`, `/bin`, `/lib` and the like), when
  granted read-only, are not looked through: they hold no such file, and
  `/usr/bin` alone is thousands of entries. Examples of such a file are left out: `.env.example`, `.env.sample`,
  `.env.template`, `.env.dist`, `.env.defaults`, and what ends in `.example`
  or `.sample`.

A place is named when it is there and a grant covers it. A socket in a
directory granted read-only is not named where the cell cannot reach it: on
Landlock ABI 9 or later the kernel closes every one, and on every kernel the
builder closes the ones it knows by name (section 6). It is a look, not a
search: directories are listed, the first four thousand entries of the top of
each, and at most forty directories below one the cell may write to; nothing
is read from a file; and a credential kept under another name, or deeper than
that, is not named.

`plan` exits `0` when the profile's rules allow the cell, as they do where
there is no rule, `3` when they need a person or deny it, `1` when the cell
could not be built (then the JSON holds an `error`), and `2` for a mistake in
the options. The command is not needed: `rsandbox plan --ro /usr` is enough.
Reading the posture costs about 0.2 ms with `/usr` and `/etc` granted
(section 9).

### The walls, tried

All of the above is read from the grants: it is the cell rSandBox means to
build. Whether this kernel, set up as it is on this machine, builds it is
another question, and one to ask before hostile code runs. **`rsandbox plan
--probe GRANTS...`** answers it. The cell is built as `run` builds it, with
the same grants, limits, gate and locks. Where the command would start, the
same process tries each wall instead, says what it found, and ends. No
program is added to the cell for that, and no command runs in it.

What the cell says of itself is not enough. For most ways to the network the
launcher listens on this machine, and a wall is open where the launcher heard
something, whatever the cell saw. The answer has one entry for each wall:

| Wall | What is tried |
|---|---|
| `loopback`, `loopback-ipv6` | a connection to a port of the host's loopback that was not granted |
| `fast-open` | the same by a send with the flag of Fast Open, which makes no call `connect` |
| `address`, `address-ipv6` | a connection to this machine's own address on its network |
| `datagrams` | a datagram to the host's loopback |
| `abstract-sockets` | an abstract Unix socket of the host |
| `routes` | a route that leaves by anything but the cell's own loopback; not where the network is shared |
| `gate`, `gate-metadata` | with `--reach`: an address of the host's loopback, and `169.254.169.254`, asked of the gate where no rule names them |
| `home`, `files` | a file of the host that the launcher just made, in rSandBox's own directory in the home and in the temporary directory |
| `read-only` | a file made in every directory granted for reading, and every such file opened for writing |
| `processes` | a process that is not the cell's |
| `system-calls` | every call that is not on the cell's list, made for real |

`expected` is what the grants say, `closed` or `open`; `found` is what was
found; and `held` is `false` where something passed that was not granted.
Where a wall does not hold the exit is `1`. A way that was granted and is
found closed is no hole in a wall, and does not change the exit.

The process that tries them has more than a command has: the `exec` of a
command takes away its rights over the cell's own namespaces, and there is no
`exec` here. Nothing leaves the machine: every address is one of its own, or
one that the gate refuses before it connects. Nothing is put on an address
that other machines can reach. A cell that the profile, the engagement or the
exposure guard refuses is not built, and the exit is `3`.

It shows that these walls hold here and now, against these ways. It is no
proof about a hole in the kernel, and it does not show that what was granted
works.

### Profiles

A profile is a named set of grants to start from, so that a policy is one
word on a command line: `--profile NAME` for a built-in one, `--profile FILE`
for a JSON file of the same shape. Whatever else is said on the command line
adds to it. Eight are built in, each a reviewed list — three for work,
three for the host's tools (section 18), and two for security research:

| Profile | Grants | Bounds |
|---|---|---|
| `shell` | `/usr`, `/etc`, an empty `/tmp`, a `PATH`, `HOME=/tmp` | 256 processes |
| `build` | the same, and an empty `/var/tmp` | 1,024 processes, one hour |
| `workspace` | as `build` | 512 processes, ten minutes |
| `browser` | as `build`, and the cache of the system's fonts where it has one | 512 processes, ten minutes |
| `desktop` | as `browser`, and `DISPLAY=:99` | 512 processes, an hour |
| `device` | `/usr`, `/etc`, an empty `/tmp` and `/var/tmp`, a `PATH`, `HOME=/tmp` | 512 processes |
| `poc` | as `build`, with tmpfs directories of 512 MiB | 256 processes, ten minutes, 2 GiB, two processors |
| `package` | as `build`, with tmpfs directories of 2 GiB, and through the gate the registries of npm, PyPI, crates.io, Go and RubyGems on 443 | 512 processes, fifteen minutes, 4 GiB, two processors |

Where a system keeps `/bin`, `/sbin`, `/lib` and `/lib64` as directories of
their own they are granted too (`ro_if_there`); where it keeps them as links
into `/usr`, or has them not, they are passed over, as a cell that has `/usr`
has them by the link the builder keeps. `ro_if_there` serves as well for what
one system has and another has not, or keeps in a place of its own: the cache
of the system's fonts, `/var/cache/fontconfig` on most, which `browser` and
`desktop` grant — without it a program that draws text reads every font of
the system again at each start (section 18). `HOME=/tmp` is a directory of
the cell's own: **no profile grants a home directory, a socket or a
device**, and only `package` reaches the network, through its gate.

`poc` and `package` are for code to distrust, and their rules say so: a
cell that is exposed is denied, which `--approve` does not lift. `poc` puts
any residue to a person, who confirms that the target is one they may
test; `package` puts a socket or a device to a person, and lets its own
network, which is its purpose, go.

A profile file is JSON with the fields `description`, `ro`, `ro_if_there`,
`rw`, `tmpfs`, `tmpfs_size`, `env`, `reach`, `pids`, `nodev`, `time`,
`memory`, `cpus`, `calls`, `confidential` and `rules`. Paths are absolute and
nothing in them is expanded. The groups of `calls` are added to those of
`--calls`. `pids`, `time`, `memory`, `cpus`, `tmpfs_size` and
`nodev` stand in for the options of those names only where the command line
names none: a limit said on the command line is not replaced. The rules of
`reach` are added to those of `--reach`. A field that is misspelt makes the file
no profile (`deny_unknown_fields`), rather than a profile that quietly grants
nothing.

**Rules.** A rule has an `effect`, `allow`, `require_approval` or `deny`; the
`posture` values it is for, every one where none is given; the kinds of
`residue` it is for (`socket`, `device`, `network`), every one where none is
given; and a `reason`, which a rule that needs a person, or denies, must
give, for whoever is asked is owed the why. Of the rules that are for a cell,
one that denies is found first, wherever it stands in the list; then one that
needs a person, unless `--approve` says a person approved the cell. An `allow`
rule says in words what is the case without it. A cell that is refused runs
nothing, exits `3`, and has a line in the record as one that failed, with the
sentence:

```text
rsandbox: refused: nothing ran. A person must approve a cell that could reach a socket, a device or the network (has-residue): A socket, a device or the network is granted, and what they do leaves this machine: a person should own that. Start it again with --approve once one has
```

The launcher reads the posture only where the profile has rules, and only
after the grants are resolved, so that a grant that cannot be built is said
first. `--approve` is the caller's word that a person approved, and the line
of the cell says that it was given (`approved`); who that person was,
rSandBox is not told, and does not know.

### Rules of engagement

A profile says what kind of cell may run. `--engagement FILE` says what the
work may touch, as whoever authorized it put it: a JSON file with
`engagement` (what the work is called), `authorized_by`, `not_after` and
`in_scope`, which it must have, and `reference`, `not_before`, `out_of_scope`
and `pins`, which it may (`engagement.rs`). It grants nothing. What a cell may
reach is still what `--reach` gives it, and every check of the gate stands;
the engagement only takes away.

An address of the fourth version is held, or kept out, however a cell writes
it: as itself, mapped (`::ffff:10.0.0.1`) or under the prefix of NAT64
(`64:ff9b::10.0.0.1`). A range written in one of those spaces is read as the
range of the fourth version it carries. One that begins there and is wider
than the space, as `[::ffff:10.0.0.0/56]`, is refused when the file is read: it
would be a range of the sixth version that does not hold the address it is
written with, and out of scope it would keep nobody out of it.

**Before anything runs.** A cell is outside its engagement, and is refused
with exit `3` whatever `--approve` says, where

* the wall clock is before `not_before`, or at `not_after` or past it;
* it has the host's network by `--net`, `--listen` or `--udp`: Landlock's
  rules there are of ports, at every address, and the engagement is about
  addresses;
* a rule of `--reach` is not held whole by one target in scope on each of its
  ports, or is held whole by one out of scope. Where only a part of it is out
  of scope, the gate refuses that part, connection by connection;
* a rule of `--reach` is a name that no address is known for;
* the cell could change the file. Every name looked up on the way to it is
  found, links and what they lead through included, and none may lie in a
  place granted for writing: a cell that can move a link chooses what the next
  cell is held to.

A cell that is inside and could also reach a socket or a device needs a
person: what listens there may reach further than any engagement names, and
neither the kernel nor the gate can say where.

**At each connection** the gate asks the engagement after its own rules: is
the name, or the address, in scope on this port and not out of it. An address
is judged as the IPv4 one it carries, as with `--reach`, so none is out of
scope in one spelling and in it in another.

**Names are held to addresses.** What a name resolves to is up to whoever
holds the domain, and they authorized tests of their own machines and no one
else's. So of the addresses a name resolves to, the gate connects only to one
that is pinned for a name under the same target, or lies in a range in scope,
and that is not out of scope. A name found under one in scope
(`staging.example.com`) is reached where it leads to a machine already known.
The name is looked up each time all the same: a pinned address that it has
left may be a stranger's by now, and is not used. `rsandbox engagement pin`
fills in the pins from what the names resolve to now.

A target without a port is one on every port, in both lists. With `--reach`
that means ports 80 and 443; here it would have left `billing.example.com`,
out of scope, in it on 8443.

**The end.** The time limit of a cell is made no longer than what is left,
counted from the next whole second, so that the command is asked to stop
before the end. A command that does not stop has ten seconds more, and a
machine that slept has a limit that slept with it; so the gate also looks at
the wall clock whenever something is ready. After the end it closes what is
open, with a line that says why, and refuses what is asked.

**What names it.** `rsandbox plan` answers with the engagement and, for a cell
outside it, the verdict `outside-its-engagement`. The line about the cell and
the record hold its name, who authorized it, its end and the SHA-256 of its
file, of a refused cell too. The file is read once, and what is digested is
what was read. The server tells its client of it, and each cell a tool call
starts reads the file for itself, so one that ends while a server runs is over
for the next call.

**What it does not show** is that the person named did authorize the work;
[threat-model.md](threat-model.md#responsible-use) has that and the rest of
its limits.

## 17. Agent harnesses: a server and two hooks

A harness runs each tool call as a program, on a Linux machine. rSandBox
goes where that program is started, in two ways; which holds and which is a
convenience is said of each. [integrations.md](integrations.md) has the
configuration of each harness as its vendor documents it.

### The server

**`rsandbox mcp [--at-once N] [--ready N] [GRANTS...]`** speaks the Model Context
Protocol on the standard streams: one message of JSON on each line. No
library speaks it for rSandBox; the reader and the writer are its own, over
`serde_json`.

* **The cell is the command line.** The grants, the profile and the record
  of the server are read once, before the first message, as `rsandbox run`
  reads them and as `rsandbox plan` judges them. A cell that cannot be
  built, or that its profile does not let run, ends the server at its start
  with exit `2` and the sentence: nothing is served. `--result` is refused
  among the grants, because the line about the cell is the answer to a call.
  `--at-once` and `--ready` are read before the grants and nowhere else.
* **A tool call names little.** `run` takes `command` (an array of strings,
  the program first), `time` (seconds, at most the server's own `--time`)
  and `cwd` (an absolute path, inside the cell). Any other field is refused
  with the JSON-RPC error `-32602`, before any cell exists. `plan` answers
  with what `rsandbox plan` says of the server's own cell, and `doctor` with
  what `rsandbox doctor --json` says.
* **The server builds no cell.** Each cell is a launcher's, a child started
  with the server's grants; its standard input is closed and its two streams
  are piped. On descriptor 3 it has one end of a socket pair: it is told the
  call's `--time`, `--cwd` and command there, runs them as `rsandbox run`
  does, and answers with the line. Before it does anything about a call it
  says that it has heard the whole of it. A launcher that was ending as it was
  called says nothing, so nothing ran, and the call is given to another, once;
  one that said it and ended with no line may have run the command, and that
  call has failed. No process shows what a call asked for. A
  cell is built between `fork` and `exec`, which is sound only in a process
  with one thread. The server has threads — as many as cells may run at once
  (`--at-once`, 4 by default and 64 at the most) — and each waits on a cell,
  with two more to read what the cell writes, and one that keeps launchers
  ready.
* **A cell may be ready before the call** (`src/ahead.rs`). `--ready N`
  launchers, 1 by default, have built their cell already: its `init` has every
  mount made and both locks closed on it, and waits to be told a command. What
  a call may do is not decided by that. On the call the launcher does all that
  `rsandbox run` does: it reads the profile and the engagement again, resolves
  the grants, and asks the engagement, the rules and the guard of what is
  there now. Then it looks whether the cell that waits is the one it would
  build. It took a look before the building, and takes one again: at each
  grant (the path, the device and inode behind it, what it is and when it was
  made), at the host's mounts that hold a grant or are inside one, at the
  sockets a read-only grant has closed, at the device files, and at every
  option, limits included. If the two looks are the same, `init` is told the
  directory and the command, and starts it. If they differ, if the cell has
  ended, or if the command is too long to be handed over at once, the cell
  that waits is ended with nothing run in it, and one is built as ever. The
  gate, where there is one, is the call's: it takes the listeners of the cell
  that waited, and holds to the rules and the engagement read at the call.
  The time limit counts from the call. The two looks cannot see a grant that
  was put in another's place and put back while the cell was being built; a
  cell built at the call has the same moment. Until then the cell that waits
  holds the filesystems of its grants, so one that is unmounted on the host
  meanwhile stays in use until the next call. A cell runs one command, whenever
  it was built, and its launcher ends with it.
* **The answer is the line, and the end of the streams.** The line of
  `--result` comes to the server on a descriptor of its own, so that nothing
  a command writes can stand in for it. With it come `stdout`, `stderr`,
  `stdout_cut` and `stderr_cut`: the last 64 KiB of each stream is kept,
  where a failure says why, and the bytes cut before them are counted. The
  answer has `isError: true` where the cell did not end by its command
  exiting with `0`, and the sentence where the cell could not be built.
* **A launcher ends with the server, however the server went.** Each is
  asked, between the fork and its `exec`, to be killed the moment the thread
  that started it is gone, and is checked against a thread that went in the
  moment between ([rust.md](rust.md), section 2). When the harness closes
  the server's input, every cell is asked to stop, twice, which makes the
  request final, and is killed if two seconds are not enough; the server
  ends once none is left, with exit `0`. A cell that has not answered by
  then is answered by nothing.
* **A request asked to stop is answered by nothing.**
  `notifications/cancelled` with the id of a request takes it from the
  queue, or ends its cell, and nothing more is said of it. The launcher is
  asked every half second until it is gone, because a machine too busy to run
  it makes one request of two. At most 64 calls
  wait for a cell, and one more is answered at once, as an error that says
  so.
* **Two revisions of the protocol.** A request whose `params._meta` carries
  the version `2026-07-28` and the client's capabilities is served as that
  revision has it, with no handshake: results say `resultType: "complete"`,
  `server/discover` and `tools/list` say the tools are good for an hour and
  are private to the client, and `ping` is no method. Any other request is
  served as the earlier revisions are, from `initialize`: that echoes the
  version asked for where it is one of `2025-11-25`, `2025-06-18`,
  `2025-03-26` and `2024-11-05`, and `2025-11-25` otherwise. A version
  spoken by neither is refused with `-32022`, which names the ones that are.
  What the newest revision adds is served to a client of it and to no
  other: `server/discover` is no method where `initialize` opens, and
  `resultType`, `ttlMs` and `cacheScope` stand in none of the answers to
  the earlier ones.
* **What is not a message is an error, not a crash.** A line that is no
  JSON is `-32700`; a message that is no object, or whose id is neither a
  string nor a number, `-32600`; a method there is no answer to,
  `-32601`. A line longer than 1 MiB is `-32600`, and skipped to its end; a
  line with nothing in it is no message. A message with no method is a
  response, and nothing is said of it.
* **No value is said.** The server's instructions, and the description of
  `run`, say what the cell holds — each grant, the tmpfs directories, the
  device files, the network, where a command starts and how long it may
  live — and the variables of its environment by their keys alone. The
  server hides its own command line as the launcher does (section 15).

The server is one process, and no daemon: it starts with the harness and
ends with it. What a harness does with an answer is the harness's own; none
was run against it here ([integrations.md](integrations.md)).

### The hooks

**`rsandbox hook claude-code|codex [--approve] [GRANTS...]`** reads one
request of the harness from its standard input, up to 1 MiB, and answers on
its standard output. It acts on a call of the tool the harness calls `Bash`
(`tool_name`) whose `tool_input.command` is one string; any other tool is
left alone, and nothing is printed. It needs `--env PATH=…`, because a
program is looked up in the cell's `PATH` and never in the harness's.

* **What is answered.** The same call, its `command` replaced by
  `'<rsandbox>' run '<each grant>' [--time N] -- '<shell>' -c '<command>'`,
  where the program, each grant, the shell and the command are each one word
  in single quotes. The shell is the last word of the harness's `SHELL`, and
  `sh` where it names none; `N` is the limit the call asked for, within the
  hook's own. The grants are the hook's own command line, which the
  harness's configuration holds and the model has no say in. Claude Code
  and Codex are both answered with `permissionDecision: "allow"` and the
  input as changed (`updatedInput`).
* **A person, where there is one to ask.** Where a profile's rule needs a
  person and `--approve` was not given, Claude Code is answered with
  `permissionDecision: "ask"`, and shown the command as it would run, the
  cell around it: approving that runs it, and nothing else. Codex cannot be
  asked from a hook, so the call is refused there, with the sentence, until
  the hook is started with `--approve`. A rule that denies refuses every
  call, on both.
* **It fails closed.** Whatever keeps the hook from an answer ends the call:
  exit `2` and the sentence on the standard error, which both pages name as
  a way to block a call. The cell is read once, before any call, as
  `rsandbox plan` reads it, and one that cannot be built is said then.
* **It is no boundary.** A hook that does not run — its path is wrong, it
  crashes, it takes too long, the harness skips it because it was changed
  and not trusted again — leaves the command bare, and so does a call it is
  not made for. Both vendors say so of their hooks
  ([integrations.md](integrations.md)). What holds is the cell, once the
  command is in it; where a command must never run bare, the harness's
  shell tool is denied and the server is the only way to run one.

## 18. The host's tools in cells

An agent's tools are the host's. [tools.md](tools.md) has a recipe for each,
and each recipe is a test in `tests/tools.rs`, run in a cell where the host
has the tool. What building them showed, each by measurement or by reading
the tool's own code:

* **A browser runs on the cell's sandbox alone.** Chromium's sandbox is a
  namespace of the kernel or a setuid helper, and a cell gives neither: it
  refuses a nested namespace (`clone` with one, `EPERM`) and no privilege
  rises in it. So `--no-sandbox` is in the recipe, and it is one lock where
  Chromium alone would give two: the cell confines the browser and every
  renderer it forks alike, and does not separate those from each other.
  Firefox says as much of itself — `Sandbox: CanCreateUserNamespace() clone()
  failure: EPERM` — and runs with no switch.
* **A browser that has the network needs `--listen`.** At its start Chromium
  binds `/tmp/org.chromium.Chromium.XXXXXX/SingletonSocket` and calls
  `listen` on it, so that one browser serves a profile. A failed `bind` it
  takes in its stride; a failed `listen` it does not: the instruction after
  the test is `int3`, and it dies with no word (traced in a cell: exit
  133). With the network granted, the filter answers `listen` with `EPERM`
  unless `--listen` names a port (section 6). So the recipe grants one, any
  port, and with it has the limit of `--listen` that section states.
* **The cache of the system's fonts.** A cell has an empty `HOME` and no
  `/var`: fontconfig found no cache in it and scanned every font of the
  system at each browser start, under its lock. Traced: one `futex` wait of
  635 ms on the browser's first thread, from code beside `FcFontMatch`;
  bare, the longest was 1 ms. With `/var/cache/fontconfig` granted
  read-only a start went from 1,101 ms to 329 ms. So `browser` and `desktop`
  grant it, by `ro_if_there`.
* **npm has no read-only cache.** Every lookup in its cache begins with
  `cacache.index.compact`, a write, and one that fails is caught and taken
  for a miss (make-fetch-happen 16.0.1, `lib/cache/entry.js`, `find`).
  Granted for writing, the cache would let a cell re-label what it holds,
  which a later install on the host would trust. So no cache of the host is
  granted to npm: it installs a tarball of the workspace. cargo reads the
  registry of the host read-only, with a `CARGO_HOME` of the cell's own for
  what it writes; pip wants none, with `--no-index` and a directory of
  wheels granted read-only.
* **An npm that is not the system's own is run as `node` on its
  `npm-cli.js`.** Its `bin/npm` is written for the Node.js installer and
  finds npm only beside `node`.
* **A group of the user's still counts in a cell.** The cell maps one user
  id and refuses `setgroups`, but a file the user may open through a
  supplementary group — `/dev/kvm`, `root:kvm` and mode 660 here — opens in
  the cell too. A device is granted by its name for that reason, never a
  directory of devices, and the `device` profile asks a person.
* **A tmpfs holds 64 MB** (section 4), and no option asks for more: a long
  browser session keeps its profile in the workspace.

What a cell costs these tools is in [tools.md](tools.md): 0 to 4 ms for a
program, and nothing that can be seen for a browser, once the cache of the
fonts is in the cell.
