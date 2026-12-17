# Roadmap

rSandBox is for Linux. No step below adds a feature for Windows or for macOS,
and none adds a graphical interface: neither is planned.

Status on 17 December 2026: phase 0 is done, and so is the first part of
phase 2, the network by port. Both are tested on two kernels, 6.18 and 7.0,
and released as version 0.1.0. In the source, tested here on 6.18 and not
released: the wall-clock limit of phase 5, the first two lines of a cell
record (`--result`, one JSON line about how a cell ended), the capacity of a
machine in `rsandbox doctor` ([scale.md](scale.md)), and the hardening of the
suite that section "By port" below tells of. Each phase says what would show
that it is finished.

The plan from here, agreed with the owner on 17 December 2026, is one release
at the end of five steps, and nothing pushed before all five are done: (1)
what the source holds now; (2) phase 1, a cell that can be read; (3) every
agent platform, through a stdio server of rSandBox's own and two hooks;
(4) the host's tools, as tested recipes and profiles; (5) the network by
name, through a gate in the launcher.

## Phase 0: the cell (done)

`rsandbox run` and `rsandbox doctor`. Two locks and a call filter, a cell that
starts in about three milliseconds, ends with its command, and leaves nothing
behind. 91 tests; formatting and lint clean in debug and release;
compile-checked for every Linux target the Rust toolchain publishes.

What would show it is finished on more than one machine: the suite run on bare
metal, and on a machine that is not x86-64. Through continuous integration it
has run on a second kernel series.

## Phase 1: a cell that can be read

Make a cell legible to the tools that already govern agents.

* `rsandbox plan GRANTS...` prints, as JSON, what a cell with these grants could
  change, and what could leave it: the posture of
  [agents.md](agents.md#4-reversibility-read-from-the-grants).
* `rsandbox run --record FILE` appends one line per cell: the grants as
  enforced, the start and the end, the kernel's allowances, how the cell ended;
  digests in place of content. `rsandbox verify FILE` checks the chain.
  `--send-journal` sends the same line to journald.
* A copy of each writable grant taken before the command starts, and
  `rsandbox undo CELL` to put it back, drilled on a copy before it is reported
  as held.
* A profile file, and rules on posture; exit code 3 when a rule would need a
  person and there is none to ask.

Finished when: a cell's record can be verified after an edit, a reorder and an
interior deletion, and the truncation of its newest line is caught by a
witness; and `plan` agrees with what the suite shows a cell can change.

## Phase 2: network by grant

A cell has no network unless it is granted. Most agent tools need one, and an
agent tool that cannot run in a cell is not governed. The design constraint is
the property itself: what a cell can reach must be no more than its grants.

### By port (done)

The form of this the kernel can hold without privileges, and with no code
between the command and the kernel: the cell shares the host's network, and
Landlock and the call filter hold it to its grants together
([architecture](architecture.md), section 6).

* `--net PORTS`: TCP connections to those ports, and to no others, by no call.
* `--listen PORTS`: those TCP ports bound and listened on; nothing else
  listens.
* `--udp`: datagrams to and from every port.
* No other socket: not netlink, not a packet socket; the user's abstract Unix
  sockets stay closed.

Finished when: a cell with no network grant cannot open one connection, with
the suite showing it; a cell with a network grant reaches exactly the ports
granted, and nothing else, by `connect` and by every other call that could
start a connection; and a cell that shares the network cannot listen, send a
datagram or make a socket of another kind without a grant. It is: ten tests
of the suite say so.

**A correction of 2026-12-17.** Those ten tests were there in 0.1.0 and
0.1.1, but they were not running. Each begins by asking whether the kernel
has what it takes, and the question was put as a search for one spelling of
the doctor's report while another was printed; so the answer was always no,
and every one of them returned with "skipped" and counted as passed, on both
kernels, in every run of continuous integration. The way around Landlock
that the filter closes (Fast Open) had been found by hand, and the filter had
been measured by hand on both kernels, but the suite had not shown it. The
question is put to the report read as JSON now; a host that cannot run cells
at all fails the run instead of skipping; and the ten ran on 6.18 the same
day. What the suite says of the network on 7.0 is therefore: nothing yet. It
will say it with the first run of continuous integration after this change.

### By address, by name, and on the record (to do)

A grant is a port, not an address, and the tables of the network are readable
from the cell. Both need a network the cell cannot see:

* A connection the host makes for the cell: a socket granted by itself,
  through which the cell asks for a destination, and the host connects or
  refuses. The cell keeps a network namespace of its own, so it sees no table
  of the host's.
* Every connection is a line in the cell record: destination, bytes,
  duration; never content.
* Names resolved through the same gate, so that a cell has no resolver of its
  own.
* Rules by address and by name: a domain, a range, a port on one host only.
* Nothing else: no interface, no route, no address of a cell's own on the
  host's network, which would need privileges the launcher does not have.

Finished when: a cell with a network grant reaches exactly the destinations
allowed, and nothing else; its `/proc/net` shows none of the host's sockets;
and the record holds every connection.

When the kernel's rules for UDP ports reach a release (Landlock ABI 10), `--udp`
takes ports as `--net` does.

## Phase 3: who asked for this cell

* `rsandbox run --delegation FILE`: the launcher verifies a signed delegation
  against a public key it holds, before it builds anything.
* A cell id from `getrandom`, set as the cell's hostname and given in its
  environment, so that a program's own output can be joined to its record.

Finished when: a cell is not built for a delegation that is expired, widened,
or signed by nobody in the chain.

## Phase 4: the built-in agents

Each in a cell of its own, least grants, one channel: the gate, the recorder,
the watcher and the inspector of [agents.md](agents.md#8-built-in-agents).
Finished when: an agent whose own cell is compromised can change nothing
outside that cell's grants, and the suite shows it by compromising one on
purpose.

## Phase 5: limits

* Processor time and memory, through a delegated cgroup v2 subtree where the
  user has one, and refused with a sentence where there is none.
* A wall-clock limit for a cell, in the grammar of stopping: a request first,
  then the end. **Done, in the source:** `--time SECONDS`, exit `124`.

## What the suite tries to break (done, in the source)

* Every step of a cell is stopped at in turn, and the launcher is killed at
  every step in turn: the command never runs, nothing stays.
* 64, 256 and 1,024 cells at once, each ending well, nothing left behind;
  the building times are in [scale.md](scale.md).
* The option reader and the ceilings of `doctor` are fuzzed, on every pull
  request and every night ([rust.md](rust.md)).
* The count of `unsafe` blocks is held by a tool in continuous integration.
* Two defects were found by this and fixed: the gates above, and a launcher
  that panicked on a reader going away (`rsandbox doctor | head`).

## Phase 6: joining the author's tools

* rSandBox as the sandbox of retie, in place of bubblewrap: retie's rule, "a
  sandboxed, network-cut shell is reversible so it runs without prompting",
  then rests on two locks instead of one.
* The cell record as input to revoco's ledger, and the posture of a cell as
  its `min_reversibility`.
* MCP tool calls through mcp-gate, each call run in the cell mcp-gate's verdict
  describes.

Finished when: `revoco contain` on a grant stops every cell under it, and
their records say so.

## Phase 7: reach

* A static binary for x86-64 is what each release is
  ([changelog](../CHANGELOG.md)). To do: packages for the distributions,
  binaries for other machines, and an AppArmor profile for the systems that
  want one before they let a program create a user namespace.
* The kernel tables that Rust publishes no target for (MIPS, m68k, 32-bit
  RISC-V and SPARC, CSKY, Hexagon, big-endian ARM, AArch64 ILP32) compiled
  with `-Z build-std` in continuous integration, if that proves possible.
* The suite run on other machines than x86-64, in emulation or on hardware.

## Phase 8: releases

Version 0.1.0 was released on 17 December 2026: a working prototype, one
static binary for x86-64 Linux, built from the tag by the release workflow
([changelog](../CHANGELOG.md)). Version 0.2 comes when phases 1 to 3 are
done, and the suite has run on machines that are not virtual. Until then
everything here is a prototype, and the documents say so.

## Not planned

* **Features for Windows or macOS.** rSandBox is for Linux.
* **A graphical interface.**
* **A daemon, an image, a virtual machine.**
* **An interface, an address or a route of a cell's own on the host's
  network.** They need privileges the launcher does not have.
