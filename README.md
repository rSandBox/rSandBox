# rSandBox

**rSandBox runs programs and AI-agent tool calls directly on Linux, inside
"cells" that hold only what was explicitly granted.** There is no daemon, no
image and no virtual machine: the Linux kernel confines each cell, and a cell
starts in about three milliseconds. Everything is written in Rust.
Licence: AGPL-3.0-or-later.

**rSandBox is for Linux. It has no features for Windows or macOS.** It has no
graphical interface either: a command line, and a JSON report.

Status: a working prototype (16 December 2026). `rsandbox run` builds and runs
cells; `rsandbox doctor` reports what a kernel allows. Both are tested on one
machine. The governance, identity and logging layers for agents are designed
([docs/agents.md](docs/agents.md)) and not built. [docs/roadmap.md](docs/roadmap.md)
says what is next.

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
(alternating runs, 60 each). [docs/architecture.md](docs/architecture.md) has
the method.

## Quick start

```console
$ cargo build --release
$ target/release/rsandbox doctor            # what this kernel allows
$ target/release/rsandbox run \
    --ro /usr --ro /etc --ro /bin \
    --tmpfs /tmp --rw "$PWD=/work" --cwd /work \
    --env PATH=/usr/bin:/bin --env HOME=/tmp \
    -- make
```

`rsandbox run` takes the grants, then `--`, then the command. It ends when the
command ends and returns the command's exit code.

What it needs: Linux with unprivileged user namespaces, and nothing else. Root
is not needed, and is not used: started by root, the cell's processes would be
root on the files they are given. Landlock (Linux 5.13 and later) supplies the
second lock; without it a cell has one lock and says so on start.
`--pids` needs Linux 5.14. On Ubuntu 24.04 and later, a system setting lets
only programs with an AppArmor profile create user namespaces;
`rsandbox doctor` says when that is the problem, and
[docs/architecture.md](docs/architecture.md#requirements) says what to do.
Where rSandBox itself runs, `/proc` must be whole: a container that masks
paths under it, as Docker does by default, has to be started with
`--security-opt systempaths=unconfined`, or the kernel lets no cell have a
`/proc` of its own. `rsandbox doctor` says so too.

## What a cell is

* **An empty root with grants in it.** The command sees its grants, a `/proc`
  of its own and a small `/dev`. Nothing else of the host is there to be found.
* **Held by two locks and a filter.** The mounts a cell is given are made
  read-only by the kernel; Landlock allows exactly the granted rights on top of
  that; a seccomp filter refuses the calls that could change the view, such as
  mounting, making namespaces and loading kernel code.
* **No network but its own loopback.** A program can talk to itself over
  127.0.0.1. It cannot reach anything else, in either direction.
* **Alone.** It sees none of the host's processes, has no controlling terminal,
  and inherits nothing from its launcher but the standard streams. Its
  environment holds only what was given with `--env`.
* **Found by its own PATH.** A program is looked up in the cell's PATH, never in
  the launcher's.
* **Ended by ending.** It ends when its command ends and when its launcher
  ends, taking everything the command started with it.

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

### Stopping a cell

A request to stop the launcher (`TERM`, `INT`, `HUP`, `QUIT`) reaches the
command first. A second request, or ten seconds without an answer, ends the
command for good. Killing the launcher ends the cell at once.

### Exit codes

| Code | Meaning |
|---|---|
| the command's own | it ran and ended |
| `125` | the cell could not be built; the reason is on stderr |
| `127` | the command could not start; the reason is on stderr |
| `128 + n` | the command was killed by signal `n`; the launcher dies by the same signal |
| `2` | a mistake in the options; the usage is on stderr |

A cell that cannot be built says why in a sentence, for example `'/usr' is
granted and also made a tmpfs: one of the two`, or `there is no '/usr/nothing'
on the host, and it cannot be made inside a read-only grant`.

## For agents

A cell's command line is a complete statement of what the command can touch.
That makes it three things at once: the policy, the blast radius, and the
record of what was allowed. rSandBox is built to be called by an agent
harness, thousands of times an hour: no prompts, no terminal needed, about
three milliseconds, an exit code and one sentence to act on.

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

* **A cell has no network.** None, in either direction, beyond its own
  loopback. Giving a cell network access by grant is on the roadmap.
* **The kernel is shared.** A command that exploits the kernel itself is outside
  what rSandBox can do.
* **Streams are passed as they are.** A command can write to whatever its
  standard streams are; if the launcher was started on a terminal, the command
  can write to that terminal.
* **Without Landlock**, a named pipe inside a read-only grant still takes
  writes, and a device cannot be granted read-only.
* **Before Landlock ABI 9**, a socket in a read-only grant is closed only if it
  is on the list above.
* **One machine has run the tests:** x86-64, kernel 6.18, in WSL2. Other
  kernels and machines have been compiled for, not run.
* **No limits yet** on processor time and memory, only on processes (`--pids`).

## Contributing

Contributions are welcome. [CONTRIBUTING.md](CONTRIBUTING.md) says how to
build and test, which invariants a change must keep, what is welcome and what
is not. The most valuable things right now are the test-suite run on other
kernels and machines, a report from a kernel with Landlock ABI 9 or later,
and packaging.

* Something exploitable goes to [SECURITY.md](SECURITY.md), never to a public
  issue.
* [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) applies to everyone.
* [MAINTAINERS.md](MAINTAINERS.md) says who decides.
* [docs/roadmap.md](docs/roadmap.md) says what is next.

## Repository

```
crates/rsandbox        the launcher: cells, doctor, checks      no unsafe
crates/rsandbox-sys    one raw Linux call per function           the only unsafe
tools/syscalls.py      generates the tables from kernel headers
docs/                  architecture, agents, roadmap, research, NIST, Rust
```

About 7,000 lines of hand-written Rust, 1,700 of them the test-suite, a
500-line generator, and one generated table of 1,300 lines. Three direct
dependencies: `libc`, `serde` and `serde_json`. The release binary is 0.9 MB.
[NOTICE](NOTICE) covers licences.

## History

The project was called rBSD and was first planned as a phone operating system
derived from FreeBSD. That plan is kept under
[docs/history/](docs/history/2026-12-16-freebsd-phone/README.md); what came
right after the change of direction is in [docs/research.md](docs/research.md).
