# rSandBox

**rSandBox runs programs and AI-agent tool calls directly on Linux, inside
"cells" that hold only what was explicitly granted.** There is no daemon, no
image and no virtual machine: the Linux kernel confines each cell, and a cell
starts in about three milliseconds. Everything is written in Rust.
Licence: AGPL-3.0-or-later.

**rSandBox is for Linux. It has no features for Windows or macOS.** It has no
graphical interface either: a command line, and a JSON report.

Status: a working prototype, released on 17 December 2026 (version 0.1.1):
a crate on crates.io, and one static binary for x86-64 Linux. `rsandbox run`
builds and runs cells, with the host's network by grant; `rsandbox doctor`
reports what a kernel allows.
The source holds more than that release does (a limit on time, a line about
each cell, and the capacity of a machine, all written up below);
[CHANGELOG.md](CHANGELOG.md) says what is unreleased.
Both are tested on two kernels: 6.18 in WSL2 and 7.0 on GitHub's runners,
both x86-64. The governance, identity and logging layers for agents are
designed ([docs/agents.md](docs/agents.md)) and not built.
[docs/roadmap.md](docs/roadmap.md) says what is next;
[docs/scale.md](docs/scale.md) says how many cells a machine holds;
[CHANGELOG.md](CHANGELOG.md) says what each release holds.

## Why

A container runtime is a poor fit for an agent that runs a thousand tool calls
an hour. It wants a daemon that holds root, an image to pull and keep, and tens
to hundreds of milliseconds before the first instruction of the command runs.

rSandBox starts from the other end: a cell is built from what the running
kernel already has, by the process that will wait for the command, with no
privileges. What a cell can touch is a short list on a command line, and that
list is enforced twice, so that a bug in either enforcement would still leave
the other.

| Starting a program that exits at once | median of 300 runs |
|---|---|
| directly | 0.28 ms |
| in a cell, granted only the program | 2.82 ms |
| in a cell with `/usr`, `/etc`, a writable directory, a tmpfs and a process limit | 3.15 ms |
| `unshare -U -r`, for scale (one namespace, no lock) | 0.90 ms |
| bubblewrap with every namespace, for scale | 3.44 ms |

Release build on WSL2, kernel 6.18, one x86-64 machine. Docker was not
measured: it needs a daemon and an image. Inside a cell, a system call costs
about 10 ns more than outside, and opening a file about 0.4 µs more. Real
commands paid the price of building the cell and nothing else: `gcc` compiling
a small file 34.1 → 37.6 ms, `git init`, add and commit 10.2 → 13.2 ms,
Python starting and importing `json`, `http` and `ssl` 26.9 → 30.1 ms
(alternating runs, 60 each). Sharing the host's network with `--net` adds
0.1 to 0.2 ms to the start of a cell.
[docs/architecture.md](docs/architecture.md) has
the method.

## Getting it

**From crates.io.** With Rust on the stable channel, and nothing else:

```console
$ cargo install --locked rsandbox
$ rsandbox --version
rsandbox 0.1.1
```

`cargo install` builds the binary on your machine, from the crate
[`rsandbox` on crates.io](https://crates.io/crates/rsandbox), and puts it
where Rust puts binaries it installs (`~/.cargo/bin`).

**The static binary.** Each release is also one static binary for x86-64
Linux, built from the tag by the release workflow. The tarball holds the
binary with the README, the licence, NOTICE, and the notices of the
third-party code in the binary.

```console
$ curl -LO https://github.com/rsh1k/rSandBox/releases/download/v0.1.1/rsandbox-0.1.1-x86_64-unknown-linux-musl.tar.gz
$ curl -LO https://github.com/rsh1k/rSandBox/releases/download/v0.1.1/SHA256SUMS
$ sha256sum -c SHA256SUMS
rsandbox-0.1.1-x86_64-unknown-linux-musl.tar.gz: OK
$ tar -xzf rsandbox-0.1.1-x86_64-unknown-linux-musl.tar.gz
$ mkdir -p ~/.local/bin
$ install -m 755 rsandbox-0.1.1-x86_64-unknown-linux-musl/rsandbox ~/.local/bin/rsandbox
$ rsandbox --version
rsandbox 0.1.1
```

GitHub attests that the tarball was built from the tag by this repository's
workflow; anyone can check that with
`gh attestation verify rsandbox-0.1.1-x86_64-unknown-linux-musl.tar.gz -R rsh1k/rSandBox`.

The examples below call `rsandbox` from the PATH. Where yours is elsewhere,
write its path in its place.

To build from the source instead, nothing is needed but Rust on the stable
channel: `git clone https://github.com/rsh1k/rSandBox`, then
`cargo build --release`; the binary is `target/release/rsandbox`.

## Quick start

```console
$ rsandbox doctor            # what this kernel allows
$ mkdir -p work && cd work
$ rsandbox run \
    --ro /usr --ro /etc --ro /bin \
    --tmpfs /tmp --rw "$PWD=/work" --cwd /work \
    --env PATH=/usr/bin:/bin --env HOME=/tmp \
    -- sh -c 'echo "I am $(id -un), in $(pwd), and my home is empty:"; ls -A "$HOME"; \
              test -e /home -o -e /root && echo "the host is here" || echo "nothing of the host is here"'
I am alice, in /work, and my home is empty:
nothing of the host is here
```

`rsandbox run` takes the grants, then `--`, then the command. It ends when the
command ends and returns the command's exit code. This cell holds four
grants and one tmpfs: `/usr`, `/etc` and `/bin` to read, the directory rSandBox
was started in as `/work` to write, and an empty `/tmp`. The command runs as
the same user on the same kernel, and finds nothing else: no home directory
of the host, no other file, no other process. What it writes to `/work` is
still there when the cell has ended; everything else it made is gone.

The host's network is a grant too. This cell fetches one page, and could
reach nothing but port 443:

```console
$ rsandbox run --ro /usr --ro /etc --ro /bin --ro /etc/resolv.conf \
    --tmpfs /tmp --env PATH=/usr/bin:/bin --env HOME=/tmp --net 443 --udp \
    -- curl --silent --show-error https://example.com -o /dev/null \
    && echo fetched
fetched
```

`--ro /etc/resolv.conf` is there because the name service is read from that
file, and a grant of `/etc` does not reach outside `/etc`. Where the file is
a link to one outside it, as it is under WSL, the cell has the link and not
what it points to, and resolves no name (measured: `curl` said "Could not
resolve host"). Where the file is not a link, the grant changes nothing.

What it needs: Linux with unprivileged user namespaces, and nothing else. Root
is not needed, and is not used: started by root, the cell's processes would be
root on the files they are given. Landlock (Linux 5.13 and later) supplies the
second lock; without it a cell has one lock and says so on start.
`--pids` needs Linux 5.14. The network grants (`--net`, `--listen`, `--udp`)
need Landlock ABI version 6 (Linux 6.12), which also closes the user's
abstract Unix sockets to a cell that shares the host's network.
On Ubuntu 24.04 and later, a system setting lets
only programs with an AppArmor profile create user namespaces;
`rsandbox doctor` says when that is the problem, and
[docs/architecture.md](docs/architecture.md#12-requirements) says what to do.
Where rSandBox itself runs, `/proc` must be whole: a container that masks
paths under it, as Docker does by default, has to be started with
`--security-opt systempaths=unconfined`, or the kernel lets no cell have a
`/proc` of its own. `rsandbox doctor` says so too.

## A limit on time, and a line about the cell

An agent harness that calls rSandBox thousands of times an hour needs two
things of every call: that it ends, and that it is told what happened.

**`--time SECONDS`** is the longest the cell may live. At the end of it the
command is asked to stop, and made to after ten seconds; the exit is then
`124`, as it is for `timeout`:

```console
$ rsandbox run --ro /usr --ro /etc --ro /bin --tmpfs /tmp --env PATH=/usr/bin:/bin \
    --time 1 -- sleep 30
$ echo "exit $?"
exit 124
```

**`--result FD`** or **`--result FILE`** asks for one line of JSON about the
cell when it ends: how it ended, how long the building and the command took,
and the grants as they were enforced. A descriptor from 2 up gets the line in
one write; a file is appended to, one line per cell, which makes a ledger of
everything that ran. Nothing of it goes to the command's own output, and a
cell that could not be built has a line too, with the sentence that says why.

```console
$ rsandbox run --ro /usr --ro /etc --ro /bin --tmpfs /tmp --env PATH=/usr/bin:/bin \
    --time 1 --result 3 -- sleep 30 3>&1 >/dev/null \
    | python3 -c 'import json, sys; line = json.loads(sys.stdin.readline()); print(line["ended"], line["time_limit"], line["total_ms"])'
time-limit 1 1002
```

Here descriptor 3 was given, and the shell's `3>&1` carries it into the pipe.
The line has these fields:

| Field | Meaning |
|---|---|
| `ended` | `exit`, `signal`, `stopped` (a request from the caller), `killed`, `time-limit`, or `failed` (the cell could not be built) |
| `code`, `signal` | the command's exit code, or the signal that ended it |
| `error` | the sentence, when the cell could not be built |
| `time_limit` | the limit in seconds, where one was given |
| `build_ms`, `command_ms`, `total_ms` | how long the cell took to build, the command took, and the whole call took |
| `grants` | every path as enforced: where it is on the host, where it is in the cell, and whether it may be written |
| `tmpfs`, `max_processes`, `devices`, `network`, `locks`, `landlock_abi` | the rest of the cell as it was built |

## What a cell is

* **An empty root with grants in it.** The command sees its grants, a `/proc`
  of its own and a small `/dev`. Nothing else of the host is there to be found.
* **Held by two locks and a filter.** The mounts a cell is given are made
  read-only by the kernel; Landlock allows exactly the granted rights on top of
  that; a seccomp filter refuses the calls that could change the view, such as
  mounting, making namespaces and loading kernel code.
* **No network unless it is granted.** A program can talk to itself over
  127.0.0.1; nothing else is reachable, in either direction. With `--net` the
  cell shares the host's network, and only the ports granted can be reached.
* **Alone.** It sees none of the host's processes, has no controlling terminal,
  and inherits nothing from its launcher but the standard streams. Its
  environment holds only what was given with `--env`.
* **Found by its own PATH.** A program is looked up in the cell's PATH, never in
  the launcher's.
* **Ended by ending.** It ends when its command ends and when its launcher
  ends, taking everything the command started with it. With `--time` it ends
  when the limit runs out.
* **Reported.** Where `--result` asked for it, one line of JSON says how it
  ended and what it held.

## Grants

| Option | Meaning |
|---|---|
| `--ro PATH` or `--ro SRC=DEST` | a file or directory the cell may only read |
| `--rw PATH` or `--rw SRC=DEST` | one the cell may also change |
| `--tmpfs DIR` | an empty memory-backed directory in the cell |
| `--env KEY=VALUE` | one variable of the environment; none are inherited |
| `--cwd DIR` | where the command starts; `/` by default |
| `--pids N` | the most processes the command and all it starts may run at once; a thread counts |
| `--nodev` | no device files |
| `--net [PORTS]` | TCP connections to the host's network: any port, or only those named, as `80,443,8000-8999` |
| `--listen PORTS` | TCP ports the cell may listen on, in the host's network |
| `--udp` | UDP datagrams, to and from any port; what resolving a name needs |
| `--time SECONDS` | the longest the cell may live; the exit is `124` when the limit ended it |
| `--result FD`, `--result FILE` | one line of JSON about the cell when it ends, on a descriptor from 2 up or appended to a file |

Rules, so that a grant means one thing:

* **Grants and tmpfs directories are mounted parents before children**, whatever
  order they are given in. A tmpfs may hold a grant (`--tmpfs /tmp` with a
  writable directory under `/tmp`), or hide a directory a read-only grant keeps:
  `--ro "$HOME" --tmpfs "$HOME/.ssh"` gives the cell the home directory with an
  empty `.ssh`. A mount point inside a read-only grant has to exist on the host;
  it cannot be made there, and rSandBox says so.
* **One place, one mount.** The same path cannot be granted twice, be both a
  grant and a tmpfs, or be a tmpfs twice.
* **Nothing is mounted through a link of the host.** On systems where `/bin`
  is a link into `/usr`, the link is kept; if something is to be mounted at its
  name, a directory of the cell's own is made there instead.
* **`/proc` is the cell's own,** and so is `/dev` while the cell has device
  files: `null`, `zero`, `full`, `random`, `urandom`, its own pseudo-terminals
  and its own `/dev/shm`. With `--nodev`, `/dev` is free for grants.

### What "read-only" means

Read-only is enforced twice, and rSandBox closes what neither lock would
close on its own:

* **Files** in a read-only grant cannot be written, created, removed or renamed.
* **Device files** inside a granted directory are inert, read-only or not. A
  device works when it is granted by itself: `--rw /dev/ttyUSB0`. One granted
  `--ro` opens for reading only and takes no command; that promise is held by
  Landlock alone, because the kernel does not apply a read-only mount to a
  device file, so it is refused on a kernel without Landlock, and for a device
  the cell already has for writing.
* **Sockets** are closed. What listens on a socket acts with the rights of the
  user: a session bus starts programs, a container daemon is root on the host,
  an agent signs with the user's keys. A socket the cell must reach is granted
  by itself: `--ro /run/user/1000/bus`.
  On kernels with Landlock ABI 9 or later (7.1 and later), the kernel closes
  every socket in a read-only grant. On every kernel, rSandBox closes the ones
  it knows by name: `bus`, `dbus/system_bus_socket`, `docker.sock`,
  `docker/podman.sock`, `podman/podman.sock`, `containerd/containerd.sock`,
  `libvirt/libvirt-sock`, `snapd-snap/socket`, `systemd/private`, `wayland-0`,
  `wayland-1`, `X11-unix/X0`, `X11-unix/X1`, `pipewire-0`, `pulse/native`,
  `ssh-agent`, `gcr/ssh`, `gnupg/S.gpg-agent`, `gnupg/S.gpg-agent.ssh`, each at
  its path from the grant's root. `rsandbox doctor` says which case a kernel is
  in.

### The network, by grant

Without one of the three network grants a cell has a network namespace of its
own, with nothing in it but a loopback. With any of them it shares the host's
network. What it can do there is held by Landlock and the call filter
**together**: Landlock holds the ports, the filter closes what goes around
Landlock, and neither can do without the other, so a cell shares the network
only where both are on.

* **`--net PORTS`** lets the cell open TCP connections to those ports, as a
  list and ranges: `--net 443`, `--net 80,443,8000-8999`. `--net` on its own
  is every port. A connection to another port is refused by the kernel.
* **`--listen PORTS`** lets the cell bind and listen on those TCP ports, in
  the host's network. It grants no connection: add `--net` for that.
* **`--udp`** lets the cell send and receive UDP datagrams, to and from any
  port. It is what the system's resolver needs to look a name up: with TCP
  alone a cell resolves no name.

What a cell with the network granted still cannot do:

* **Reach a port that was not granted, by any call.** A send with the flag of
  TCP Fast Open starts a connection without the call `connect`, which is the
  one Landlock looks at; on kernel 6.18 that went past the rule (measured;
  the kernel 7.0 measured refuses it). The filter refuses the flag on every
  kernel.
* **Listen without `--listen`**, or bind a TCP port at all.
* **Make any other kind of socket.** No netlink (measured: it hands a message
  to the sockets of the host's processes, and on 6.18 the events of the
  host's processes to the cell), no packet, raw, Bluetooth or VSOCK socket.
  In the internet family only TCP, and UDP with `--udp`.
* **Reach the user's abstract Unix sockets.** The cell's own work, inside the
  cell.

A grant is a port, not an address: `--net 5432` reaches that port on the
host's loopback as well as anywhere the host can route to, and `--listen 8080`
opens the port on the host's addresses, where the host's firewall applies.
The cell has no address of its own; its traffic is the host's.

### Stopping a cell

A request to stop the launcher (`TERM`, `INT`, `HUP`, `QUIT`) reaches the
command first. A second request, or ten seconds without an answer, ends the
command for good. Killing the launcher ends the cell at once. The time limit
(`--time`) does what a request does, and only ever once.

### Exit codes

| Code | Meaning |
|---|---|
| the command's own | it ran and ended |
| `125` | the cell could not be built; the reason is on stderr |
| `127` | the command could not start; the reason is on stderr |
| `128 + n` | the command was killed by signal `n`; the launcher dies by the same signal |
| `124` | the time limit ended the cell |
| `2` | a mistake in the options; the usage is on stderr |

A cell that cannot be built says why in a sentence, for example `'/usr' is
granted and also made a tmpfs: one of the two`, or `there is no '/usr/nothing'
on the host, and it cannot be made inside a read-only grant`. When a limit of
the machine is the reason, the sentence names the limit and says that
`rsandbox doctor` says which one binds.

## How many cells a machine holds

A cell costs four processes and one namespace of each kind, and the kernel
publishes a limit for each. `rsandbox doctor` reads them and does the
arithmetic:

```console
$ rsandbox doctor | tail -17
CAPACITY: cells at once for this user, from the limits the kernel publishes
LIMIT                               VALUE       PER CELL        CELLS
cgroup pids.max                      9518        4 tasks         2379
RLIMIT_NPROC                        31727        4 tasks         7931
kernel.threads-max                  63455        4 tasks        15863
user.max_user_namespaces            31727    1 namespace        31727
user.max_mnt_namespaces             31727    1 namespace        31727
user.max_pid_namespaces             31727    1 namespace        31727
user.max_ipc_namespaces             31727    1 namespace        31727
user.max_uts_namespaces             31727    1 namespace        31727
user.max_cgroup_namespaces          31727    1 namespace        31727
user.max_time_namespaces            31727    1 namespace        31727
user.max_net_namespaces             31727    1 namespace        31727
kernel.pid_max                    4194304        4 tasks      1048576

The limit that binds: cgroup pids.max, about 2379 cells at once.
Memory the kernel can give: 7405 MiB. No ceiling is computed from it: what a cell costs depends on its command.
```

That is one machine, a 7.9 GB virtual machine: about 2,400 cells at once by
its limits. A million agents do not need a million cells at once, because
they think between tool calls: at one call every 30 seconds, two seconds
each, a million agents keep about 67,000 cells alive across the fleet.
[docs/scale.md](docs/scale.md) has the arithmetic, what building many cells
at once costs, and what one cell costs in memory.

## For agents

A cell's command line is a complete statement of what the command can touch.
That makes it three things at once: the policy, the blast radius, and the
record of what was allowed. rSandBox is built to be called by an agent
harness, thousands of times an hour: no prompts, no terminal needed, about
three milliseconds, an exit code, one line about the cell where asked for
(`--result`), and one sentence to act on. Every call ends: with its command,
with its launcher, or with `--time`. A cell with no
network grant cannot let anything out and cannot be talked to; with `--net
PORTS` its reach is that list of ports, held by the kernel whatever the
command does. [docs/scale.md](docs/scale.md) says how many calls a machine
takes at once, and how a scheduler should read the answer from
`rsandbox doctor`.

[docs/agents.md](docs/agents.md) sets out the governance, security and logging
design on top of that: grants as authority, a cell record for a ledger,
reversibility read from the grants, and how it joins the author's
[agent-governance](https://github.com/rsh1k/agent-governance) tools.

## Architectures

The cells are built and tested on x86-64. The rest is compile-checked: rSandBox
compiles for every Linux target the official Rust toolchain publishes, 35 of
them (Android and OpenHarmony left out), from `aarch64-unknown-linux-gnu` to
`x86_64-unknown-linux-gnux32`. Its
tables of system calls are generated from the Linux 6.18 kernel headers for
every machine the kernel has a table for, including those Rust publishes no
target for (MIPS, m68k, 32-bit RISC-V and SPARC, CSKY, Hexagon, big-endian
ARM, AArch64 ILP32): those tables are generated but could not be compiled here.

## Limits, stated plainly

* **A network grant is a port, not an address.** `--net 5432` reaches that
  port on the host's loopback as well as anywhere else.
* **With `--listen`, the ports are exact only for sockets that were bound.** A
  socket that was never bound can still listen, on a port the kernel picks:
  Landlock has no rule for `listen`, and no filter can see whether a socket
  was bound.
* **A cell that shares the network can read its tables.** `/proc/net/tcp`,
  `/proc/net/unix` and the rest show the host's sockets: addresses, ports,
  the paths of its Unix sockets. No kernel lets a procfs hide `net` yet.
* **UDP is all or nothing.** `--udp` opens every port, in both directions:
  the kernel has no rule for UDP ports yet.
* **No names over TCP alone.** A cell with `--net` and no `--udp` resolves no
  name. Add `--udp`, or use addresses.
* **The resolver's file is a grant.** A cell resolves names through
  `/etc/resolv.conf` as the host has it. Where that file is a link to one
  outside `/etc` (under WSL it is), grant it by its name as well:
  `--ro /etc/resolv.conf`. Without it no name resolves.
* **Ports the system keeps are not given.** Below
  `net.ipv4.ip_unprivileged_port_start` (1024 on most systems) a cell cannot
  listen, as no process without privileges over the host's network can;
  `--listen` there is refused with a sentence.
* **The kernel is shared.** A command that exploits the kernel itself is outside
  what rSandBox can do.
* **Streams are passed as they are.** A command can write to whatever its
  standard streams are; if the launcher was started on a terminal, the command
  can write to that terminal.
* **Without Landlock**, a named pipe inside a read-only grant still takes
  writes, and a device cannot be granted read-only.
* **Before Landlock ABI 9**, a socket in a read-only grant is closed only if it
  is on the list above.
* **Two kernels have run the tests:** 6.18 in WSL2, and 7.0 on GitHub's
  runners (through continuous integration); both x86-64, both in virtual
  machines. Other kernels and machines have been compiled for, not run.
* **The tests of the network by grant ran on one kernel.** In 0.1.0 and
  0.1.1 they returned without running, on both, because a gate that asks
  whether the kernel has what it takes always answered no. The gate is fixed,
  they ran on 6.18, and they run on 7.0 with the next push
  ([docs/roadmap.md](docs/roadmap.md) says what happened).
* **No limits yet** on processor time and memory, only on processes (`--pids`)
  and on wall-clock time (`--time`).

## Contributing

Contributions are welcome. [CONTRIBUTING.md](CONTRIBUTING.md) says how to
build and test, which invariants a change must keep, what is welcome and what
is not. The most valuable things right now are the test-suite run on other
kernels and machines, a report from a kernel with Landlock ABI 9 or later, a
report of a cell with a network grant that reaches past its ports, and
packaging.

* Something exploitable goes to [SECURITY.md](SECURITY.md), never to a public
  issue.
* [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) applies to everyone.
* [MAINTAINERS.md](MAINTAINERS.md) says who decides.
* [docs/roadmap.md](docs/roadmap.md) says what is next.

## Repository

```
crates/rsandbox        the launcher: cells, doctor, checks      no unsafe
crates/rsandbox-sys    one raw Linux call per function           the only unsafe
fuzz/                  the readers of the program, fuzzed         no unsafe
tools/syscalls.py      generates the tables from kernel headers
tools/release.sh       builds, tests on the binary, and packs a release
tools/licences.py      writes the notices of third-party code
tools/unsafe-count.py  counts the `unsafe` blocks and holds the count
docs/                  architecture, agents, roadmap, research, NIST, Rust, scale
CHANGELOG.md           what each release holds
```

About 11,200 lines of hand-written Rust, 2,500 of them the test-suite, a
540-line generator, and one generated table of 1,400 lines. Three direct
dependencies: `libc`, `serde` and `serde_json`. The static binary each
release ships is about 0.9 MB. [NOTICE](NOTICE) covers licences.

## History

The project was called rBSD and was first planned as a phone operating system
derived from FreeBSD. That plan is kept under
[docs/history/](docs/history/2026-12-16-freebsd-phone/README.md); what came
right after the change of direction is in [docs/research.md](docs/research.md).
