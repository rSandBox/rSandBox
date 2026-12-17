# Changelog

Every release is a tag `vX.Y.Z` on `main`, from which the release workflow
builds a static binary; nothing in a release is built on a developer's
machine. Each section says what that release can do, where it was tested, and
what is not there. rSandBox is for Linux: it has no features for Windows or
for macOS.

## 0.1.1

17 December 2026. The same program as 0.1.0, in one more place: on crates.io.

```console
$ cargo install --locked rsandbox
```

Nothing changed in what a cell does; 0.1.0 below says what that is. What
changed is the manifest: `rsandbox` names `rsandbox-sys` as a dependency of
the same workspace, and crates.io requires a version for it, so the crate
could not be published as 0.1.0. The version is 0.1.1, and the crate and the
tag `v0.1.1` are one tree. `rsandbox-sys` is on crates.io as well, as the
dependency.

A binary built by the release workflow from the tag is on the release page,
as for 0.1.0.

## 0.1.0

17 December 2026. A working prototype: read this section before relying on it.

**What it is.** The first thing a person can download and run: `rsandbox`, one
static binary for x86-64 Linux, built against musl. It builds and runs cells:
a command inside an empty root that holds only what was granted, confined by
the Linux kernel, with no daemon, image or virtual machine, and no
privileges. `rsandbox doctor` reports what the kernel allows, in words or as
JSON with `--json`.

**Grants.** `--ro`, `--rw` (each as `PATH` or `SRC=DEST`), `--tmpfs`, `--env`,
`--cwd`, `--pids`, `--nodev`, and three network grants: `--net PORTS` for TCP
connections to those ports and no others, `--listen PORTS` for TCP ports to
listen on, and `--udp` for datagrams.

**How it holds.** Two locks and a call filter: read-only mounts, Landlock, and
a seccomp filter that refuses the calls that could change the view. A cell
with no network grant has a loopback and nothing else. Where the network is
shared, Landlock and the filter hold a cell to its ports together, and a cell
built with either lock taken off shares no network at all.

**What a caller gets.** A cell starts in about three milliseconds, ends when
its command ends and when its launcher ends, and returns the command's exit
code. A cell that cannot be built says why in one sentence. Nothing is sent
anywhere: there is no telemetry.

**Where it was tested.** 91 tests, on two kernels, both x86-64 and both in
virtual machines: 6.18 in WSL2, and 7.0 on GitHub's runners, where continuous
integration runs every test. Other kernels and machines have been compiled
for, not run.

**What it needs.** Linux with unprivileged user namespaces, and a whole
`/proc` where rSandBox itself runs. Landlock (Linux 5.13 and later) supplies
the second lock; `--pids` needs Linux 5.14; the network grants need Landlock
ABI version 6 (Linux 6.12). Root is not needed, and is not used.

**Not there yet.**

* The governance and logging layers for agents are designed and not built:
  no cell record, no `rsandbox plan`, no `rsandbox undo`, no signed
  delegation, and no limits on processor time or memory.
* A network grant is a port, not an address.
* A cell that shares the network can read the network's tables (`/proc/net`).
* With `--listen`, a socket that was never bound can still listen, on a port
  the kernel picks.
* UDP is all or nothing.

The rest is under "Limits, stated plainly" in the
[README of this tag](https://github.com/rsh1k/rSandBox/blob/v0.1.0/README.md#limits-stated-plainly).

**The download.** `rsandbox-0.1.0-x86_64-unknown-linux-musl.tar.gz` holds the
binary with the README, the licence (AGPL-3.0-or-later), NOTICE, and the
notices of the third-party code in the binary. `SHA256SUMS` holds the
checksum of the tarball. GitHub attests that the tarball was built by this
repository's release workflow from this tag, which anyone can check:

```console
$ gh attestation verify rsandbox-0.1.0-x86_64-unknown-linux-musl.tar.gz -R rsh1k/rSandBox
```

**Source.** The tag `v0.1.0`, under AGPL-3.0-or-later.

**Problems.** Anything that lets a command do what its grants did not allow
is a security issue:
[SECURITY.md](https://github.com/rsh1k/rSandBox/blob/v0.1.0/SECURITY.md) says
how to report it privately.
