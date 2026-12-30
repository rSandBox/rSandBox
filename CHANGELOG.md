# Changelog

Every release is a tag `vX.Y.Z` on `main`, from which the release workflow
builds a static binary; nothing in a release is built on a developer's
machine. Each section says what that release can do, where it was tested, and
what is not there. rSandBox is for Linux: it has no features for Windows or
for macOS.

## 0.3.0

31 December 2026. Rules of engagement, signed records, a system-call filter
that denies by default, and a self-check of a cell's walls. **It also fixes the
exposure guard, which missed credentials in three cases in 0.2.0 and 0.2.1
(under Security): upgrade.**

```console
$ cargo install --locked rsandbox
```

Three command lines that ran under 0.2.1 may be refused something now: a
debugger or tracer outside the profile `build`; a cell with `--record` that is
granted the whole of your home; and a cell with a way out whose credentials
the guard used to miss. The entries below say why, and what to do.

### Added

* **Rules of engagement: `--engagement FILE`.** A JSON file says who
  authorized the work, from when and until when, and which names, ranges and
  ports are in scope and out of it. It grants nothing; it takes away from
  what `--reach` grants. A cell outside it is refused before it runs, exit
  `3`, and `--approve` does not lift that: before it begins or after it
  ends, with a `--reach` the scope does not hold whole, with `--net`,
  `--listen` or `--udp`, or with a writable grant through which the cell
  could change the file itself, a link on the way to it included. A cell that
  could also reach a socket or a device needs a person. At each connection
  the gate refuses what is out of scope inside a wider `--reach`, and an
  address that a name resolves to and the engagement does not know: a name in
  scope that is pointed at somebody else's machine reaches nothing. The cell
  is stopped at the engagement's end, and the gate carries nothing after it.
  `rsandbox plan` answers `outside-its-engagement`; the result line and the
  record name the engagement and its SHA-256.
* **Cells that are ready before the call: `rsandbox mcp --ready N`.** The
  server keeps N cells built (1 by default, up to 64, 0 for none), and a tool
  call's command starts in one at once: a call of `true` took 16 ms in place
  of 29 on a busy machine. What a call may do is still decided when it is made. The launcher
  reads the profile and the engagement again, resolves the grants, and asks
  the rules, the engagement and the guard against exposure of what is there
  then; and it uses the cell that waits only if that is the cell it would
  build: every grant the same file or directory and no other in its place, the
  same mounts and sockets, the same options. If not, that cell is ended with
  nothing run in it, and one is built as before. A cell runs one command,
  whenever it was built. The line about it says `ready`.
* **Limits are set up once for a server.** `rsandbox mcp` with `--memory` or
  `--cpus` asks systemd for one scope when it starts, and the cgroup of each
  cell is made in that. Before, each call asked for a scope of its own. On the
  same busy machine such a call took 41 ms in place of 57, and 24 with a cell
  ready.
* **Records are signed.** Every line of a record ends with an Ed25519
  signature by a key of yours, made the first time it is needed
  (`~/.local/state/rsandbox/signing-key.pem`, or `--sign-key KEY`). Whoever
  has the record and the public half (`rsandbox public-key`) can check it
  anywhere, offline: `rsandbox verify RECORD --public-key KEY` wants every
  line signed with it, and names the first that is not. What is signed is an
  in-toto statement in a DSSE envelope, made from the line and nothing else,
  so `rsandbox attest RECORD` prints the lines as attestations for tools that
  know no rSandBox, with no private key at hand. `--unsigned` keeps a record
  as before.
* **An engagement can be signed by whoever authorized the work.** `rsandbox
  engagement sign FILE` prints the signature, to be kept beside it as
  `FILE.sig`; `--engagement-key KEY` then refuses every cell unless the file
  is the one they signed. The record says who did.
* **`rsandbox verify --expect-line HASH`**: a digest kept long ago, or stamped
  by a time authority (RFC 3161), is still found in a record that has grown
  since.
* **`--calls GROUP`**, and `calls` in a profile, open one of three groups of
  system calls that the new filter keeps closed: `debug` (gdb, strace, py-spy,
  the leak check of AddressSanitizer), `aio` (libaio) and `numa`. The profile
  `build` opens `debug`. `rsandbox plan` and the record say what was opened,
  as `calls`.
* **`rsandbox plan --probe`** builds the cell and tries its walls from inside
  it, in place of a command: the ways to the host's network, its files and its
  processes, the grants for reading, and every system call that is not on the
  list. A listener outside hears what came through, whatever the cell says of
  itself. The exit is `1` where a wall does not hold on this machine. Nothing
  leaves it.
* **`rsandbox engagement pin FILE [NAME...]`** prints the file with every
  name in scope pinned to what it resolves to now, and **`rsandbox engagement
  check FILE`** says what a file states and whether it is open.
* **The whole suite runs on arm64 as well**, on kernel 7.0, for every push and
  pull request.

### Changed

* **The system-call filter denies by default.** A cell may make the calls on
  a list and no other; before, it could make every call but about fifty. The
  list is in [docs/system-calls.md](docs/system-calls.md), and every recipe of
  [docs/tools.md](docs/tools.md) runs under it. Two things may need an option
  now: a debugger or tracer outside the profile `build` (`--calls debug`), and a
  program that insists on libaio or on placing its memory (`--calls aio`,
  `--calls numa`; most go on without).
* **A cell that could read the key its record is signed with is refused**,
  with the exit `125`: one with `--record` that is granted the whole of your
  home, most likely. Grant less, lay `--tmpfs ~/.local/state/rsandbox` over
  it, keep the key elsewhere with `--sign-key`, or keep the record with
  `--unsigned`.
* **The lines of a record are of shape 3**, which 0.2 does not read. A record
  that 0.2 began goes on, and `rsandbox verify` says which of its lines are
  signed.

### Security

* **The guard against exposure missed credentials in three cases**, in 0.2.0
  and 0.2.1: a cell with a way out could be given them and
  nobody was asked. It looked for each store of credentials at one path, and
  compared that with the paths granted. (1) A home that is reached through a
  link: `HOME` names the link, the grant leads to the place. (2) A place that
  is mounted twice, granted by its other name, as after `mount --bind`. A place
  marked `--confidential` was missed in the same way. (3) A part of a store
  granted by itself, as one key of `~/.ssh`. Places are now compared, not
  paths, through links and every mount; and a part of a store counts, but for
  `known_hosts`, `config` and `*.pub` of `~/.ssh`. The walls of the cell
  were not affected: it reached what it was granted, and nothing else.

### Fixed

* **On 32-bit ARM, PowerPC and MIPS, a cell with a port grant could reach
  other TCP ports**, by a send with the flag of Fast Open: they have `send` as
  a call of its own, and only its three relatives were looked at. x86-64 and 64-bit ARM have no such call. Found by sorting every call
  of every machine for the new list.
* **A tmpfs over a store of credentials now hides it from the guard**, as it
  does from the cell: `--ro ~ --tmpfs ~/.ssh` no longer needs a person for
  `~/.ssh`.
* **The server said a cell with `--reach` had no network.** What `rsandbox
  mcp` tells a client of its cell said "it has no network but its own
  loopback" where the cell reached places through the gate, and the tool
  `run` was marked `openWorldHint: false`. The cell was held to its rules all
  the same. It now names the places, and the mark is `true`.
* **A cell that had ended could be missing from the record.** A request to stop
  that came in the moment between the end of the command and the writing of its
  line ended the launcher, and the line was lost. The line is now written
  first. Where many cells keep one record, a signal that came while a launcher
  waited for its turn lost the line of a connection, and ended the cell with
  it; now it goes on waiting.
* **A command that a signal ended was written down as one that exited.** The
  result line and the record said `exit` with the code `134` for an abort,
  which a program can also give by itself. They now say `signal`, with the
  signal and no code. The exit of `rsandbox run` is what it was, `128 + n`.
* **A cancelled call could take ten seconds to end on a busy machine**, and not
  half a second: the server asks its launcher twice, and the kernel makes one
  request of two that come before the launcher runs again. It is now asked
  until it is gone.
* **`--memory` and `--cpus` failed on a busy machine** where the user's systemd
  took more than five seconds to answer. It is given 25, as D-Bus's own
  libraries give it, and the refusal says that it did not answer.

## 0.2.1

24 December 2026. A patch release with eight bugs of 0.2.0 fixed. Three of them
let a cell reach or do more than the documents say: a rule for an IPv6 range
reached the host's own IPv4 services, a command started by root kept its
capabilities, and a limit of processes did nothing for root. They were found
by testing what the documents claim in real cells. **0.2.0 is superseded:
upgrade.**

```console
$ cargo install --locked rsandbox
```

Two command lines that ran under 0.2.0 may be refused something now: one with
`--reach` for a range of IPv6 that relied on it for an IPv4 address, and one
started by the host's root with `--pids` or a profile (each built-in profile
limits processes). The entries below say why.

### Fixed

* **The gate: a grant of IPv6 reached IPv4 in disguise.** A rule for an
  IPv6 range was matched against an address as it was written. So
  `--reach '[::/0]'` also matched `::ffff:127.0.0.1` and
  `::ffff:169.254.169.254`, and a socket made to either goes to the IPv4
  address: the host's loopback, or a cloud's metadata on the web ports. An
  address that carries an IPv4 one (mapped, or under NAT64's `64:ff9b::/96`)
  is now named only by a rule for the IPv4 address, or by a rule written for
  the space that carries it (`[::ffff:10.0.0.0/104]`, `[64:ff9b::/96]`).
  Rules of IPv4, names, and IPv6 rules that do not cover these spaces are
  unchanged. Whether a rule reaches the host's loopback, which decides what
  `NO_PROXY` names, is judged the same way. Found by the audit below; a live
  test reaches the host's loopback the old way and is refused, and the gate's
  fuzz target holds the rule over any rule it reads.
* **A command started by root kept its capabilities.** Where `rsandbox run`
  was itself started by root, as in a container, the kernel gave the command
  every capability back at its `exec`, over the namespaces of its own cell.
  The documents say it has none. The mounts, Landlock and the system-call
  filter held all the same: it could not mount, change a read-only grant or
  make a namespace. It could change the network and the hostname of the cell,
  and so reach code of the kernel that a cell is there to keep out of reach.
  The command now has none, whoever starts it, and can gain none. A cell
  started by any other user never had them. rSandBox is still not meant to be
  run as root.
* **`--pids` did nothing where root started the cell.** The kernel holds every
  user to that limit but the host's root, a container's included where its ids
  are the host's. A cell with a limit of processes, `--pids` or a profile's, is
  now refused there, with a sentence, as it was already on a kernel too old for
  the limit. Before, it ran with no limit and its line said it had one.
* **A request to stop could be forgotten while a cell was built.** One that
  came before the command had started (`SIGTERM`, `Ctrl-C`, a call that an MCP
  client cancelled) could reach the command's process while it was still a copy
  of the cell's `init`, and its `exec` forgot it. The command started all the
  same, was never asked to stop, and was killed ten seconds later. In a test
  that asks 161 cells to stop at moments of their first 16 milliseconds, 36
  requests were lost. None is now: the command ends at once, or never starts.
  A request could also end a system call of the building, and the cell then said
  that it could not be built (exit 125). Requests now wait until it is built.
* **One request to stop could be taken for two, and a second one kills.** A
  terminal sends `Ctrl-C` to every process of the group in front, and `timeout`
  signals its child and then the child's group, so one request came to a cell
  by two ways. Of 180 cells ended by `timeout`, 86 had their command killed
  with no time to clean up. The launcher alone counts requests now, and what
  comes within a quarter of a second of the first is the first again. A program
  that sent two requests at once to end a cell has to send `SIGKILL`, or wait
  that long between them. `rsandbox mcp` was one: a call that its client
  cancelled could go on for ten seconds where the command ignored the request,
  and is now ended after half a second.
* **The cgroup of a cell that ran out of memory could be left behind.** The
  kernel may end the process the launcher waits for before the others, and
  they can take longer to go than the 0.2 seconds the launcher gave them. It
  now waits up to three.
* **A connection that was over was often recorded as `cut`.** A program that
  has its answer, closes the connection and ends, as `curl` does, is gone
  before a server that is far away has closed its own side. The line about the
  connection then said `cut`, as if the cell had been ended in the middle of
  it. It says `closed` now, and `cut` only where a cell was stopped or ran out
  of its time with the connection open, or where something the program said was
  still on its way. The bytes counted were right.
* **A cell that could not be built was recorded as a command that exited.**
  When the building failed after the launcher had forked (a grant that is to
  be where a file is in the way, say), the line of `--result` and the entry in
  the record said `exit` with code 125, no `error`, and a `build_ms` of 74
  years. Nothing had run, and both now say so: `failed`, with the
  sentence, and no code. What came on the error output, and the exit code of
  `rsandbox run`, were right and are unchanged. Records written before keep
  what they say: an entry of 0.2.0 or earlier that `ended` with `exit` and
  `code` 125, and whose `build_ms` is above 2,000,000,000,000, is of a cell that
  was never built.

### Tested

* **Every call the filter refuses, from inside a cell.** Before, the filter's
  refusals (but for `unshare`, x32, unused numbers, `TIOCSTI` and the
  socket rules) were tested on its program alone. Now each of the 47 refused
  calls is made for real in a cell, with arguments that make nothing, and
  gets the filter's answer. With only the filter off they are made again
  and the kernel answers each itself, and not as the filter does, so the
  refusals are shown to be the filter's. Among them: the mount family, a
  `clone` asking for each namespace, `clone3`, `setns`, `bpf`,
  `perf_event_open`, `userfaultfd`, the keyring and `io_uring`. A unit test
  fails if a call the filter refuses is left out of the list.
* **A 32-bit call from a 64-bit cell.** `getpid` made by `int 0x80` kills the
  cell with `SIGSYS`; with only the filter off it answers.
* **Every change to a read-only grant, one lock at a time.** A write,
  cutting a file by its path, opening it again for writing through
  `/proc/self/fd`, making a file, a directory, a hard link (beside it and
  under another directory) or a symbolic link, moving, renaming, removing:
  each is refused with every lock on, with the mounts alone and with
  Landlock alone, and each goes through with neither, so the test sees it.
* **Where only one lock holds a read-only grant.** The audit found two
  places, and the README said "a bug in one still leaves the other" of
  every grant. In a read-only grant, a file's mode, owner, times and
  extended attributes are held by the read-only mount alone: Landlock has no
  rule for them. And a read-only grant inside a writable one
  (`--rw . --ro ./.git`) is held by the mount alone: Landlock gives a path
  the rights of every rule above it, and cannot make a directory stricter
  than one it is in. Both are now said in the README, the threat model and
  the architecture, and tested. Each test fails if Landlock comes to hold
  them, so that the documents change with it.

## 0.2.0

21 December 2026. The release that turns rSandBox from a cell launcher into
a way to govern AI agents and a research sandbox for security work: it says
what a tool call could do before it runs, stops the calls that could leak
secrets, keeps a tamper-evident record of every cell that says how the cell
was held, runs proofs of concept and packages under profiles made for them,
and plugs into agent harnesses. **0.1.0 and 0.1.1 are superseded;
both 0.1.1 crates are yanked on crates.io.** Upgrade with:

```console
$ cargo install --locked rsandbox
```

### Upgrading from 0.1.x

Everything a 0.1.x command line did, it still does, with one deliberate
exception, and one change to the record:

* **A cell that could reach confidential data and also has a way out is now
  refused** before anything runs, with exit code `3`. Confidential data is a
  place marked with `--confidential`, or a store of credentials the grants
  reach (`~/.ssh`, `~/.aws`, `~/.kube`, `.env` files, a session bus, a
  container daemon's socket and the rest that `rsandbox plan` names). A way
  out is the network (`--net`, `--listen`, `--udp`, `--reach`) or any socket
  the cell could reach. Such a cell runs only with `--approve` (a person
  approved it), or under a profile with a rule for `"exposure"`. This is the
  "lethal trifecta" of agent security, closed by default. Before upgrading,
  run your command lines through `rsandbox plan`: any that say
  `"exposed": true` need one of the two.
* **Records are shape 2.** 0.2.0 verifies the records 0.1.x wrote. The
  lines it writes say `"schema": 2`, which `rsandbox verify` of 0.1.x
  refuses rather than misreads: verify them with 0.2.0.

### New

* **The exposure guard.** `--confidential PATH` marks a host path as
  confidential (it grants nothing). `rsandbox plan` reports `exposure`: what
  confidential data the cell could reach, its ways out, and whether it holds
  both. Profiles take `"confidential": [...]` and rules take
  `"exposure": true|false`. The result line and the record say `exposed`.
  The six general profiles ask a person before an exposed cell runs; `poc`
  and `package` refuse it.
* **`rsandbox plan`.** Without building anything, says what a cell could
  change (`nothing-to-undo`, `file-reversible` or `has-residue`), the
  credentials it could reach, its exposure, and what its profile's rules
  decide.
* **Profiles and rules.** `--profile shell|build|workspace|browser|desktop|device|poc|package`
  or `--profile FILE`: a reviewed set of grants plus rules on a cell's
  posture and exposure. A rule allows, needs a person (exit `3` unless
  `--approve`), or denies (exit `3` whatever anyone says).
* **The record.** `--record FILE` appends one JSON line per cell, each
  carrying the SHA-256 of the line before it. Arguments and environment
  values are stored only as keyed digests (HMAC-SHA-256) under a key of this
  user's own. `rsandbox verify FILE` names any line that was edited, moved or
  removed; `rsandbox digest` finds a known value; `--send-journal` copies
  each line to journald. The launcher hides its own command line from the
  process table.
* **A server for agent harnesses.** `rsandbox mcp` speaks the Model Context
  Protocol on stdin/stdout, with three tools: `run`, `plan`, `doctor`. A tool
  call can narrow the server's cell, never widen it.
* **Hooks** for Claude Code and Codex CLI (`rsandbox hook claude-code`,
  `rsandbox hook codex`), which put the harness's shell calls in cells. A
  convenience, not a boundary: the server is the boundary.
* **The network by name.** `--reach RULE` lets a cell reach named domains or
  address ranges, through a proxy (gate) in the launcher that speaks HTTP,
  `CONNECT` and SOCKS5. The cell has no route of its own. With `--record`,
  each connection is a line: destination, address reached, outcome, bytes.
  A tunnel opened by name that starts TLS must name that server in its
  hello (SNI), or it is closed before a byte goes on and its line says the
  name it gave: a cell cannot open a tunnel to a granted name and then ask
  the same address for another service. Needs Linux 6.12.
* **Limits and reports.** `--time SECONDS` (exit `124` at the end);
  `--memory SIZE` and `--cpus N`, kept by cgroup v2 in a cgroup of the
  cell's own, below a scope this user's systemd delegates (a cell over its
  memory is ended whole and says `memory-limit`; the line gives
  `memory_peak` and `cpu_time_us`); `--result FD|FILE` for one JSON line
  about how the cell ended; every cell has a 256-bit id (`RSANDBOX_CELL`);
  `rsandbox doctor` says how many cells this machine holds, which kernel
  limit binds first, and whether memory and processor limits can be kept.
* **Profiles for security research.** `poc` runs a proof of concept or an
  exploit against a lab target: no network unless granted, a person
  approves any residue, and bounded time, processes, memory and processors.
  `package` installs and runs a package: through the gate it reaches only
  the registries of npm, PyPI, crates.io, Go and RubyGems, and every other
  place its scripts ask for is refused and recorded. Both refuse an exposed
  cell outright. A profile can now hold gate rules (`reach`).
* **`rsandbox apparmor`** prints the AppArmor profile that lets rSandBox
  build cells on Ubuntu 24.04 and later, where only programs with a profile
  may create user namespaces. It allows `userns` and confines nothing else,
  attached to the binary's real path. `doctor` and a refused cell name it.
  CI runs the cells' suites with the restriction on and the profile loaded.
* **A cell cannot type into a terminal.** The filter refuses the `ioctl`
  requests `TIOCSTI` and `TIOCLINUX` on any descriptor, read from the lower
  32 bits as the kernel reads them, on every kernel whatever its settings.
* **`--tmpfs-size`** sets the most each `--tmpfs` directory holds (64M by
  default), and a profile's `tmpfs_size` does the same. The result line says
  it.
* **Every line says what held the cell.** The result line and the record
  carry `isolation` (`cell`) and `host`: the kernel, the architecture, the
  hypervisor or container the machine runs in where it says so, and the
  SHA-256 of the system-call filter. A reader of a record can judge how
  strongly each cell was held. The record's lines are shape `2`.
* **A threat model for users** (docs/threat-model.md): what a cell holds
  against, what it does not, and when to run it inside a VM.
* **Documents.** A manual at https://rsandbox.github.io;
  [docs/direction.md](docs/direction.md), the architecture decision (why
  rSandBox builds BSD's ideas in Rust instead of running a BSD);
  [docs/nist-alignment.md](docs/nist-alignment.md), the mapping to NIST
  SP 800-53, SP 800-218 and the AI RMF; [docs/scale.md](docs/scale.md), what
  a machine holds.
* **Releases publish to crates.io from the release workflow**, by crates.io
  Trusted Publishing: a GitHub release and the crates.io version are always
  the same tag, and no token is stored anywhere.

### Fixed

* `rsandbox doctor | head` panicked on the broken pipe.
* **A command could start after its launcher was killed.** The kernel ends
  the stage with the launcher, but a stage still being ended could hold the
  pipe the cell's `init` checked, so in about one run in fifteen under load
  the command started anyway. `init` now checks a pipe whose writing end only
  the launcher holds, as the last thing before the command starts. Found by
  the suite's kill-at-every-step test, run 40 times under full load.
* A cell that failed after the fork (a missing directory, a program that
  cannot run) was reported as `exit` with code `125` or `127`; it is
  reported as `failed`, with the reason.
* **The network tests never ran in 0.1.0 and 0.1.1.** Their gate looked for
  the wrong spelling of `doctor`'s report, so they always skipped, and a
  skipped test counted as passed. They run now, and a host that cannot run
  cells fails the suite instead of skipping it.
* Rust 1.85 was claimed but not met (four `let` chains of Rust 1.88). It is
  met now, and CI compiles everything with 1.85.0.
* The gate had protocol bugs, found while it was built and by fuzzing: it
  read only the first request of a kept-alive connection, accepted bare line
  feeds where HTTP requires CRLF, tunnelled an `Upgrade` before the server
  agreed, missed two spellings of loopback, and read an IPv4 address with a
  trailing dot as a name. All fixed, each with a test. The static musl build
  had broken; it builds and is checked on 35 targets.

The step-by-step notes of how 0.2.0 was built, with every bug found on the
way, are in [docs/history](docs/history/0.2.0-development-notes.md).

### Tested

* **321 tests**, in debug and release builds and one at a time, on kernel
  6.18 (WSL2, x86-64), and on kernel 7.0 (GitHub's runners) by continuous
  integration before this release. 15 of them drive the exposure guard,
  and 7 the memory and processor limits, through the binary. The cells'
  suites also run on Ubuntu 24.04 with AppArmor's restriction on and the
  profile of `rsandbox apparmor` loaded.
* **Nine fuzz targets**, on every pull request and every night. Before
  this release the `profile` and `hook` targets ran about two million
  inputs each against the exposure rules, `bus` two million and `tls`
  seven million, and found nothing.
* Compiles with Rust 1.85.0, and on all 35 Linux targets the Rust toolchain
  publishes. Both crates were packed and built from the package with
  `cargo publish --dry-run`.
* **Not run:** bare metal, any architecture but x86-64, and any agent
  harness against the MCP server or the hooks (they were tested with a
  client of the suite's own and with requests shaped as each harness sends
  them).

### Not there yet

* **Memory and processor limits need a delegated cgroup**: a systemd user
  manager, or a cgroup this user owns. Without one, `--memory` and `--cpus`
  are refused, and a cell without them can use all of the host's memory.
* **The seccomp filter is a deny list:** about forty calls are refused and the
  rest allowed. A deny-by-default filter is planned.
* **The kernel is shared.** A kernel exploit escapes any cell. A microVM tier
  for high-risk calls is on the roadmap.
* **The exposure guard reads grants, not data flows.** It does not follow
  data that one cell writes and a later cell reads, and covert channels are
  out of scope.
* **No external audit** has been done.

The full list is under "Known limits" in the README.

### Dependencies

`sha2` was added for the record's digests: four direct dependencies.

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
[README of this tag](https://github.com/rSandBox/rSandBox/blob/v0.1.0/README.md#limits-stated-plainly).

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
[SECURITY.md](https://github.com/rSandBox/rSandBox/blob/v0.1.0/SECURITY.md) says
how to report it privately.
