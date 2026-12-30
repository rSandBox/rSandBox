# Roadmap

rSandBox is for Linux. No step below adds a feature for Windows or for macOS,
and none adds a graphical interface: neither is planned.

**Status on 31 December 2026: version 0.3.0.** rSandBox is the Research
SandBox: a local layer that runs AI agents, proofs of concept and untrusted
packages in cells whose reach is set outside the model, and leaves a record
of every run that someone else can check. In short: **scope outside the
model, evidence outside the agent.** The order below comes from the research
of 20 December 2026 on what security researchers lack (its report is kept
outside the repository): scope and evidence first, because no other
sandbox offers them.

**Changed on 30 December 2026: one speciality.** From here on rSandBox is
built for one job: finding out whether a vulnerability report proves what it
claims, with a small model that runs on the same machine. The model designs
the experiments, cells run them, and a fixed rule decides. A feature is built
where that job needs it, and what was planned for other uses is listed under
[Set aside](#set-aside) with the reason. Cases that need a kernel of their
own run rSandBox inside a VM ([threat-model.md](threat-model.md)).

[direction.md](direction.md) holds the design underneath: BSD's ideas built
in Rust on the cells (jails, unveil, pledge, Capsicum, ZFS-style snapshots,
DTrace-style receipts) and five pillars. The phases after the releases are
the record of how 0.1 and 0.2 were built, and what showed each part was
finished.

## 0.2.0: an honest foundation (released)

Built on the five steps agreed on 17 December 2026 and the exposure guard
(the phases below), with what security research needs first:

* The gate checks that a tunnel opened by name speaks TLS to that name, and
  refuses private, link-local and metadata ranges unless they are granted.
* Every line of the record says how the cell was held: `isolation`, the
  kernel, the architecture, the hypervisor or container, and the digest of
  the filter. Lines are shape 2.
* `rsandbox apparmor`, for Ubuntu 24.04 and later, tested there with the
  restriction on.
* A threat model for users, with when to use a VM.
* The profiles `poc` and `package`.
* The filter refuses the requests that type into a terminal; `--tmpfs-size`.
* Memory and processor limits through cgroup v2.

## 0.3.0: scope and evidence (released)

* **Rules of engagement.** A file that states an
  engagement: who authorized it, until when, the targets by name and range,
  the ports, what is out of scope. Every cell is checked against it before it
  runs, names are pinned to the addresses they resolved to when it was
  agreed, and the record carries its digest
  ([architecture.md](architecture.md#rules-of-engagement)). Whoever
  authorizes the work can sign the file.
* **Cells ready before the call.** The server of
  `rsandbox mcp` keeps cells built and waiting, and sets up their limits once.
  What a call may do is still decided when it is made
  ([architecture.md](architecture.md#the-server)).
* **Signed records.** Each line signed with Ed25519
  by a key of the launcher's, in the form of in-toto attestations, so that a
  reader who was not there can check who ran what under which scope
  ([architecture.md](architecture.md#the-signature-of-a-line)). The digest
  of the last line is what an RFC 3161 authority stamps, and what is kept off
  the host as a witness.
* **A filter that denies by default.** An allow
  list of system calls, widened by `--calls` or a profile where a tool needs
  more, in place of the deny list ([system-calls.md](system-calls.md)).
* **The walls of a cell, tried.** `rsandbox plan
  --probe` builds the cell and tries to get out of it, before anything hostile
  is run on that machine ([architecture.md](architecture.md#the-walls-tried)).
* **The suite on arm64** in continuous integration: small machines are where
  a local model is wanted, and many of them are arm64.

Finished when: a cell outside its engagement is refused before it runs; a
record verifies offline with a public key alone; and the deny-by-default
filter runs every recipe of [tools.md](tools.md). It is: each of the three is
a test.

## 0.4: proving a report

A command that takes a report's claim and its proof of concept, runs the
experiments that tell a real vulnerability from one that only looks it, and
says **proven**, **not proven** or **cannot tell**. It needs no model: a
person can write the experiments. The first kind of report is one of memory
safety in a C or C++ program that reads a file or its standard input, because
there the kernel and the sanitizer say what happened, and the proof of
concept has no say in it.

* **Experiments in one file:** the claim, a harmless twin of the input, a
  guard at the place the report blames, a check that the program still does
  its work, and other versions the report names.
* **The same clean copy for every run.** No run sees what another one left.
* **A signal the proof of concept cannot fake:** how the target itself ended,
  as the kernel tells it, and not what is printed about it.
* **A fixed rule,** written down and tested against reports made to fool it.
  Whatever it cannot decide is "cannot tell", with the reason.
* **A signed verdict** that names the runs it rests on, so that someone else
  can check it offline and run it again.

Finished when: on a set of known vulnerabilities with their patches, and of
false reports made from them, the rule separates the two; no false report of
the set is called proven; and every verdict verifies with a public key alone.

## 0.5: the model beside it

* **The benchmark,** about 200 reports, half of them true, with projects that
  were never used for training. The same reports, cells and rule for every
  model it measures.
* **The model's three forms:** the twin, the guard and the command that runs
  the target, each in a shape that is checked before it is used.
* **More kinds of report,** one at a time, each with a signal of its own that
  cannot be faked, and each only after the one before it holds.

## Set aside

Planned before, and not built, because proving a report does not need them:

* Tripwires and decoy credentials. They notice a theft after it happened. A
  proof of concept runs with no network and no credentials, so there is
  nothing for it to take and nowhere to send it.
* A proxy for other MCP servers, credentials added at the gate, exports to
  STIX and MISP, and a provider for AISI's Inspect toolkit.
* The network laboratory: a sinkhole, packet capture and interception of TLS.
* Cedar for policy, and a transparency log for records.
* A microVM tier, for kernel exploits and live malware. A report about the
  kernel ends as "cannot tell" here, and says why.
* What the phases below still list as to do: undo, a check of delegations, the
  built-in agents, and joining other tools. Workspaces that roll back, of
  [direction.md](direction.md), come only as far as 0.4 needs them: the same
  clean copy for every run.

## Phase 0: the cell (done)

`rsandbox run` and `rsandbox doctor`. Two locks and a call filter, a cell that
starts in about three milliseconds, ends with its command, and leaves nothing
behind. 91 tests; formatting and lint clean in debug and release;
compile-checked for every Linux target the Rust toolchain publishes.

What would show it is finished on more than one machine: the suite run on bare
metal. Through continuous integration it has run on a second kernel series,
and since 0.3.0 on a machine that is not x86-64: arm64.

## Phase 1: a cell that can be read

Make a cell legible to the tools that already govern agents.

* **Done, in the source:** `rsandbox plan GRANTS...` prints, as JSON, what a
  cell with these grants could change, and what it could reach: the posture of
  [agents.md](agents.md#4-reversibility-read-from-the-grants), the places it
  could change, and the credentials it could reach.
* **Done, in the source:** `rsandbox run --record FILE` appends one line per
  cell: the grants as enforced, the start and the end, the kernel's
  allowances, how the cell ended; keyed digests in place of content.
  `rsandbox verify FILE` checks the chain, and `--expect-last HASH` is the
  witness that catches the newest lines gone. `--send-journal` sends the same
  line to journald. The launcher hides its own command line once it has read
  it, so that neither the process table nor the journal keeps what a cell was
  given.
* **To do:** a copy of each writable grant taken before the command starts,
  and `rsandbox undo CELL` to put it back, drilled on a copy before it is
  reported as held.
* **Done, in the source:** profiles, `--profile shell`, `build`, `workspace`,
  `browser`, `desktop`, `device`, `poc` or `package`, or a JSON file of the same shape, and
  rules on posture; exit code 3 when a rule would need a person and there is
  none to ask.
* **Done, in the source:** the signature of each line of a record.

Finished when: a cell's record can be verified after an edit, a reorder and an
interior deletion, and the truncation of its newest line is caught by a
witness; and `plan` agrees with what the suite shows a cell can change. It
is: each of the four is a test, and `plan` is checked against what the other
tests show a cell can change and reach.

## Every agent platform (step 3, done in the source)

rSandBox stays model-agnostic: the model never matters, only where the tool
call executes does, and rSandBox can confine only a call that executes on a
Linux machine the caller controls. Three adapters, strongest first:

* `rsandbox mcp`: a server on the standard streams, with the tools `run`,
  `plan` and `doctor`, for every harness that has an MCP client. It enforces
  where the harness's own shell tool is denied and this is the only way to
  run a command. **Built:** the cell is the server's own command line, read
  once before the first message; a tool call names a command and can make a
  limit smaller. Two revisions of the protocol are spoken, the newest
  without a handshake.
* `rsandbox hook claude-code` and `rsandbox hook codex`: they read the
  request a harness makes before a tool call, and answer with the same call
  wrapped in a cell. Convenience, and no boundary: both vendors say that a
  hook which does not run leaves the command bare. **Built:** a profile's
  rule that needs a person is put to the person where the harness can be
  asked, and refuses the call where it cannot.
* The command line, wherever the tool is the caller's own code.

Not planned: in-process bindings for a language. A cell is built between
`fork` and `exec`, which is safe only in a single-threaded process. No
JSON-RPC dependency either: newline-delimited JSON on the standard streams,
as the MCP specification has it.

Finished when: a test client drives the server over pipes; each hook is fed
a request shaped as its harness sends one, and its answer is checked field by
field; and one document of integrations has a row per platform, each naming
the vendor page checked and the date, or saying "not verified". It is:
fifteen tests drive the server and ten the hooks, and
[integrations.md](integrations.md) has a row per platform. Not done, and said
there: no agent harness was run against the server on this machine; what
each does with an answer is as its pages say.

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
* `--listen PORTS`: those TCP ports bound and listened on; without the grant,
  `listen` is refused. One socket is not held by it: a socket that was never
  bound can still listen, on a port the kernel picks (the README's "Known
  limits").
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

### By address, by name, and on the record (step 5, done in the source, on one machine)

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
 It is: each is a test of `tests/gate.rs`. A cell reaches what its rules
name, by address and by name, and nothing else, by every way a program asks
a proxy and without asking the gate at all; its own table of sockets holds
the gate's listeners and none of the host's; and every connection is a
line, whole under `rsandbox verify`, with a copy in journald. `curl`,
`pip`, `npm` and Python's `urllib`, which know nothing of rSandBox, reached
through the gate from cells: `pip` and `npm` from a registry of the suite's
own, and by hand from pypi.org and from registry.npmjs.org. In 0.2.0 a
tunnel opened by name must speak TLS to that name. Not done, and said in the
README's "Known limits": what is inside TLS is not read, and no datagram is
carried.

When the kernel's rules for UDP ports reach a release (Landlock ABI 10), `--udp`
takes ports as `--net` does.

## The host's tools (step 4, done in the source, on one machine)

An agent's tools are the host's: a shell and a build, a browser, a desktop, a
device, a package. Each is a recipe run in a cell from a test, and a profile
carries it: `browser`, `desktop` and `device`, beside `shell`, `build` and
`workspace`. No profile grants a home directory, a socket, the network or a
device: the caller names those. [tools.md](tools.md) has each recipe, what it
was found to need, what it costs, and what could not be run here.

* **Shell and build.** bash and the coreutils; `cargo build`, `pip install`
  and `npm install` into the workspace or a prefix of the cell's own, with no
  network. A cache is granted read-only where the tool can read one it cannot
  write: cargo's registry can, and npm's cannot, so none of the host's is
  shared with it.
* **Browsers.** Headless Chromium with `--no-sandbox`, because the cell
  refuses it a nested namespace and the cell is the sandbox: one lock where
  Chromium alone would give two. Firefox runs as it comes. The fonts and
  their cache, and the certificates, where the system keeps them; an empty
  profile under `/tmp`. With the network, `--listen` too: a browser listens
  on a socket of its own at its start, and with the grant comes the limit
  above.
* **Desktop.** Never the host's display: Xvfb inside the cell, and a
  screenshot read back into the workspace. xdotool and scrot were not run
  here.
* **Devices.** Device nodes by name, never a whole `/dev`; a cell that names
  one is approved by a person. Run with `/dev/kvm`; a GPU's render node, a
  camera and an ALSA control were not on this machine to run.
* **Packages.** A prefix of the user's own inside the cell, with no new
  kernel surface; an install script runs inside the cell or not at all. A
  throwaway copy of a base tree before the run comes after, and overlayfs
  last, only after a review of how the kernel treats an upper layer it does
  not trust.

Finished when: each recipe runs in a cell from a test and says what it
grants; the profile that carries it is built in; and what could not be run
here says so. It is, for every tool this machine has: ten tests, skipped one
by one where a tool is not there, and failures with
`RSANDBOX_REQUIRE_TOOLS=1`. What remains is said in [tools.md](tools.md):
the tools not on this machine, Playwright and Puppeteer, and a second kernel,
which only continuous integration can give.

## Phase 3: who asked for this cell

* `rsandbox run --delegation FILE`: the launcher verifies a signed delegation
  against a public key it holds, before it builds anything.
* A cell id from `getrandom`, set as the cell's hostname and given in its
  environment, so that a program's own output can be joined to its record.
  **Done, in the source.**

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
  user has one, and refused with a sentence where there is none. **Done, in
  the source:** `--memory SIZE`, `--cpus N`, ended `memory-limit`.
* A wall-clock limit for a cell, in the grammar of stopping: a request first,
  then the end. **Done, in the source:** `--time SECONDS`, exit `124`.

## What the suite tries to break (done, in the source)

* Every step of a cell is stopped at in turn, and the launcher is killed at
  every step in turn: the command never runs, nothing stays.
* 64, 256 and 1,024 cells at once, each ending well, nothing left behind;
  the building times are in [scale.md](scale.md).
* The option reader, the ceilings of `doctor`, the reader of a record and the
  profiles with their rules are fuzzed, on every pull request and every night
  ([rust.md](rust.md)).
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
  ([changelog](../CHANGELOG.md)). Done in 0.2.0: `rsandbox apparmor`, the
  profile for the systems that want one before they let a program create a
  user namespace, tested on Ubuntu 24.04 with the restriction on. To do:
  packages for the distributions, and binaries for other machines.
* The kernel tables that Rust publishes no target for (MIPS, m68k, 32-bit
  RISC-V and SPARC, CSKY, Hexagon, big-endian ARM, AArch64 ILP32) compiled
  with `-Z build-std` in continuous integration, if that proves possible.
* The suite run on machines other than x86-64 and arm64, in emulation or on
  hardware.

## Phase 8: releases

Version 0.1.0 was released on 17 December 2026: a working prototype, one
static binary for x86-64 Linux, built from the tag by the release workflow
([changelog](../CHANGELOG.md)). Version 0.1.1 followed the same day, with no
change to the program. Version 0.2.0 was released on 21 December 2026, with
the five steps above, the exposure guard and the foundation for security
research; 0.1.1 was yanked on crates.io the same day. Version 0.2.1 followed on
24 December 2026, with the bugs of 0.2.0 that testing its claims in real cells
found, and version 0.3.0 on 31 December 2026, with rules of engagement, signed
records and a filter that denies by default. From 0.2.0 on, the release workflow publishes both crates to
crates.io from the tag, so a GitHub release and a crates.io version are one
tree. The suite has not run on machines that are not virtual. Until the bare
metal, everything here is a prototype, and the documents say so.

## Not planned

* **Features for Windows or macOS.** rSandBox is for Linux.
* **A graphical interface.**
* **A daemon, an image, a virtual machine.**
* **An interface, an address or a route of a cell's own on the host's
  network.** They need privileges the launcher does not have.
* **eBPF, or a helper that runs as root, in the core.**
* **A profile for live malware that runs without a VM tier.** A cell
  shares the kernel; such a profile would promise what it cannot hold.
* **Windows or macOS guests, and interactive analysis with a graphical
  interface.** Other tools do these; rSandBox hands off to them.
