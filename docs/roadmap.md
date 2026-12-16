# Roadmap

rSandBox is for Linux. No step below adds a feature for Windows or for macOS,
and none adds a graphical interface: neither is planned.

Status on 16 December 2026: phase 0 is done and tested on one machine. Nothing
else is built. Each phase says what would show that it is finished.

## Phase 0: the cell (done)

`rsandbox run` and `rsandbox doctor`. Two locks and a call filter, a cell that
starts in about three milliseconds, ends with its command, and leaves nothing
behind. 73 tests; formatting and lint clean in debug and release; compile-checked
for every Linux target the Rust toolchain publishes.

What would show it is finished on more than one machine: the suite run on bare
metal, on another kernel series, and through continuous integration.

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

A cell has no network. Most agent tools need one, and an agent tool that cannot
run in a cell is not governed. The design constraint is the property itself:
what a cell can reach must be no more than its grants.

* A connection the host makes for the cell: a socket granted by itself, through
  which the cell asks for a destination, and the host connects or refuses.
  Every connection is a line in the cell record: destination, bytes, duration;
  never content.
* Names resolved through the same gate, so that a cell has no resolver of its
  own.
* Nothing else: no interface, no route, no address of its own, which would
  need privileges the launcher does not have.

Finished when: a cell with no network grant cannot open one connection, with
the suite showing it; a cell with a network grant reaches exactly the
destinations allowed, and nothing else; and the record holds every connection.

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
  then the end.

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

* Packages for the distributions, a static musl binary, and an AppArmor profile
  for the systems that want one before they let a program create a user
  namespace.
* The kernel tables that Rust publishes no target for (MIPS, m68k, 32-bit
  RISC-V and SPARC, CSKY, Hexagon, big-endian ARM, AArch64 ILP32) compiled
  with `-Z build-std` in continuous integration, if that proves possible.
* The suite run on other machines than x86-64, in emulation or on hardware.

## Phase 8: a first release

When phases 1 to 3 are done and the suite has run in continuous integration on
more than one kernel: version 0.2. Until then everything here is a prototype,
and the documents say so.

## Not planned

* **Features for Windows or macOS.** rSandBox is for Linux.
* **A graphical interface.**
* **A daemon, an image, a virtual machine.**
* **A network a cell can reach by itself.**
