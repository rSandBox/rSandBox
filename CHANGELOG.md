# Changelog

Every release is a tag `vX.Y.Z` on `main`, from which the release workflow
builds a static binary; nothing in a release is built on a developer's
machine. Each section says what that release can do, where it was tested, and
what is not there. rSandBox is for Linux: it has no features for Windows or
for macOS.

## Unreleased

In the source, not yet in a release. The version is settled when the work is.

**A limit on time.** `--time SECONDS` is the longest a cell may live. At the
end of it the command is asked to stop, and made to after ten seconds; the
exit is `124`, as it is for `timeout`.

**A line about the cell.** `--result FD` or `--result FILE` asks for one line
of JSON when the cell ends: how it ended, how long the building and the
command took, and the grants as they were enforced. A cell that could not be
built has a line too, with the sentence that says why.

**How many cells a machine holds.** `rsandbox doctor` reads every limit the
kernel publishes for what a cell costs, four tasks and one namespace of each
kind, and says which one binds and how many cells it lets exist. `--json`
has the same as `capacity`. A cell refused by a limit says which one.

**Fixed.** `rsandbox doctor | head` panicked: Rust starts programs with a
broken pipe reported as an error, where a program of the shell ends by it.
The launcher ends as a program of the shell does now.

**Corrected.** The tests of the network by grant, and those behind the gate
of Landlock, returned without running in 0.1.0 and 0.1.1, on every kernel:
their gate looked for one spelling of the doctor's report while another was
printed, so it always said the ability was missing, and a skipped test
counted as passed. The gate reads the report as JSON now, a host that cannot
run cells fails the run, and the tests ran on kernel 6.18. What they say on
kernel 7.0 is said by the first run of continuous integration after this
change.

**The suite tries to break it.** Every step of a cell is stopped at in turn,
and the launcher is killed at every step in turn; 64, 256 and 1,024 cells
run at once and each must end well; nothing is left behind on the host. 138
tests, from 91.

**Fuzzing, and a ratchet.** The option reader, the ceilings of `doctor`, the
reader of a record and the profiles with their rules are fuzzed on every pull
request and every night (`fuzz/`, four targets). The count of `unsafe` blocks
in the crate of raw calls is held by `tools/unsafe-count.py`, which found on
its first run that the count in the documents was one short.

**Measured.** [docs/scale.md](docs/scale.md) is new: how many cells a machine
holds, how fast many start together, and what a fleet of agents needs of
them.

**Mapped.** [docs/nist-alignment.md](docs/nist-alignment.md) maps the
development of rSandBox to the practices of NIST SP 800-218 (the Secure
Software Development Framework), read from the publication itself.

**A cell is known by its id.** Every cell has an id of 256 random bits, which
is its hostname and `RSANDBOX_CELL` inside it.

**A record of every cell.** `--record FILE` keeps one line of JSON per cell,
each carrying the digest of the line before it. What was given to the cell is
not in it: every argument and every value of the environment is a keyed
digest (HMAC-SHA-256) under a key of this user's own, so a value that is
already known can be looked for (`rsandbox digest`) and the record cannot be
read backwards into what ran. `rsandbox verify FILE` reads a record back and
names a line that was edited, moved or cut out; `--expect-last HASH` says
whether the newest lines are still there. `--send-journal` sends each line to
journald as a copy, in another process with its own access rules. It costs
less than 0.1 ms a cell.

**The command line of the launcher is hidden.** Once the options are read,
the launcher writes over its own command line, so no other process can read
from the process table, or from journald, what was given to a cell: journald
keeps the command line of every sender as plain text (measured on systemd
260), and with `--send-journal` a command line that cannot be hidden refuses
the cell before anything runs.

**What a cell could do, before it runs.** `rsandbox plan` says, as JSON and
without building anything, the most a cell could change from its grants
(`nothing-to-undo`, `file-reversible` or `has-residue`) and what it could
reach that looks like a credential: the places a home directory keeps them
in, a session bus, and files named like `.env`.

**Profiles.** `--profile shell`, `build` or `workspace` is a reviewed set of
grants to start from, and `--profile FILE` reads a JSON file of the same
shape. No profile grants a home directory, a socket, the network or a
device. A profile may carry rules on a cell's posture: one that needs a
person refuses the cell with exit code `3` unless `--approve` says a person
approved it, and one that denies refuses it whatever anyone says.

**A server for every agent harness.** `rsandbox mcp` speaks the Model
Context Protocol on the standard streams, for any harness with a client of
it: Claude Code, Codex CLI, the OpenAI Agents SDK, Gemini CLI, Google ADK,
Qwen-Agent and the rest. Three tools: `run`, `plan` and `doctor`. The
server's cell is its own command line; a tool call names a command and can
make a limit smaller, and nothing more. Every cell is `rsandbox run`,
started as a child of the server and tied to it, so that it ends however the
server ends. Two revisions of the protocol are spoken: the newest, without a
handshake, and the earlier ones from `initialize`. A call through the server
costs about 0.5 ms more than the launcher started by hand. No dependency
was added for any of it.

**Hooks for Claude Code and Codex.** `rsandbox hook claude-code` and
`rsandbox hook codex` answer the request a harness makes before a shell call
with the same call in a cell. They are a convenience and no boundary, as
both vendors say of their hooks: where a command must never run outside a
cell, the harness's own shell tool is denied and the server is the way. A
profile's rule that needs a person asks the person where the harness can be
asked, and refuses the call where it cannot. No harness was run here;
[docs/integrations.md](docs/integrations.md) says, for each, what was read
and when.

**Fixed.** When a cell failed after the launcher had forked — a directory
of the cell that is not there, a program that cannot be run — the line about
the cell said `exit` with code `125` or `127`, as if the command had run.
The sentence comes back to the launcher on a pipe of the cell's own now, and
the line says `failed`, with it.

**One more credential is named.** `rsandbox plan` names `.claude.json` in a
home directory it is granted: the account details of the Claude Code
harness, and the servers it is told of.

**The suite grows.** 177 tests, from 138: fifteen drive the server over
pipes, in both revisions of the protocol, and ten feed each hook a request
shaped as its harness sends one. Two more are fuzzed, the reader of the
server and the hook: six targets, from four.

**The host's tools in cells.** Three more profiles — `browser`, `desktop` and
`device` — carry what the recipes of [docs/tools.md](docs/tools.md) were
found to need: a shell and a build; cargo, pip and npm with no network and no
directory of any user's; a browser without a display; a screen of the cell's
own; a device by name. Each recipe is a test, run where the host has the
tool, and what could not be run here is said there. What they found:

* A browser that has the network needs `--listen`: it listens on a socket of
  its own at its start, and dies without a word when a cell refuses it.
* Without the cache of the system's fonts a browser reads every font again
  at each start — 1,101 ms here, against 329 with it — so `browser` and
  `desktop` grant it where the system has it.
* npm cannot read a cache it cannot write, so none of the host's is shared
  with it: what it installs is a tarball of the workspace.
* A group of the user's still counts in a cell: a device the group may open,
  the cell opens when it is granted.

**The suite grows again.** 187 tests, from 177: ten run the recipes in cells.
`RSANDBOX_REQUIRE_TOOLS=1` makes a tool the host has not a failure, on a
machine known to have them.

**The network by name, through a gate.** `--reach RULE` names destinations,
a domain with everything under it or a range of addresses, with a port or
without, and the cell keeps a network of its own: it cannot send a packet
anywhere by itself, and asks a gate in the launcher for every connection.
The gate speaks as a proxy does, over HTTP in absolute form, `CONNECT` and
the fifth version of the protocol named after socks, so that a program which
finds `HTTP_PROXY` in its environment needs no change; under TLS it carries
bytes it does not read. A name is looked at before it is looked up, an
address needs a rule for its range, and what a granted name resolves to is
reached only where it is on the public internet or its range is granted too.
The cell's `/proc/net` shows none of the host's sockets. Needs Linux 6.12
and both locks; not with `--net`, `--listen` or `--udp`.

**A line for every connection.** With `--reach` and `--record`, each
connection is a line (`schema` 2) on the same chain: how it was asked, the
name and the port, the address reached, how it ended (`closed`, `refused`,
`failed` or `cut`), why, how long, and how many bytes each way; never what
went across. `--send-journal` copies each to journald. A gate that cannot
keep a line closes itself and the cell is ended, with the exit `125`.

**Found by hand, after fourteen tests in cells had passed.** `pip` and `npm`
were tried through the gate against a registry of the suite's own, over
plain HTTP, and both failed. A program that keeps a connection sends its
second request in the form a proxy is asked in, and the gate had read only
the first request of a connection: every request after it went on unread,
not rewritten, so that servers which take only their own form answered
nothing; not judged by the rules; not in the record. The gate reads a
connection of the web that the program keeps request by request now, as it
read the first; `Host` has to be the place the request asks for; a request
for another place that a rule names moves the connection, and the line of
the place it left says `moved`; and each line says how many requests it
read. It is a test of the tools now, with `pip`, `npm` and Python's
`urllib` as the clients, and a test in cells; fifteen scenes drive it in
process.

**Found by reading the gate once more, after all of that was green.** A
request for another place on a kept connection whose move could not happen
at once (all was not given to the place before, or that place was not
reached yet) waited; but what came after its head in the same reading went
on being read as the next request, so that a body was refused as a head
that was not one, or taken for a request. It waits with the request now
and goes on after the move, and the program's side is not read while it
waits. A request that waited was made even after the other side had ended
the connection and the program was told so, and one that waited when the
time ran out was dropped with no line: both are refused now, each with a
line of its own under its own address, and the place before has its line
as one that closed. The time a request on a kept connection had began
again with every byte of it, so that one said a byte at a time was never
refused; it is counted from the first byte, as it is for a first request.
And one scene of the places depended on how fast the machine is: it held
every clock by hand and expires the places by hand now.

**Read a second time, and found.** The gate took a line of a request as
ended by a line feed alone, where the protocol writes a carriage return
before it, and servers read that differently: what the gate took for one
head, another could take for two. Every line of a head, of a chunk and of a
trailer has to end as the protocol writes one now, and a byte below a space
is in a line only as a tab; else the connection is ended. A request that
asked to upgrade the connection made a tunnel of it before any answer came,
whatever the server would say: on a connection the server never switched,
what the program sent went on unread, with no request judged and no `Host`
looked at. The tunnel begins with the server's `101` now, and the first
line of the answer is read as the protocol writes it; on any other answer
the connection is read as requests again. The loopback was known to the
gate by two of its spellings only, so that a rule reaching it as the
address of the sixth version mapped to the fourth, or as one written under
the well-known prefix of translation, left the programs told in `NO_PROXY`
to leave it alone. And the static binary had not been built since the gate
came, and did not build: the widths of a message header's control data are
glibc's under glibc and musl's under musl. They are cast to the width of
the place now, which is neither; and every target is checked after each
change to a raw call, and not only when a stage is done.

**Found by the fuzzer, and by the checks of the documentation.** In a
corpus of the day's first runs was a rule written as an address of the
fourth version with a full stop at the end. It was read as a name, since an
address is read without the stop and a name is read with one; and said as
the record says it, without the stop, it read back as an address: the line
about a cell did not re-read as the grant it had enforced. Such an address
is that address now, in a rule as in a request. The fuzzer's oracle also
claimed that no `://` is in the first line a server is given; a query is
the program's own and may hold one, and the claim is gone. And the README's
blocks of the gate were not as a reader could follow them: the server was
read on the line after it was started, and a refusal was on the error
stream where the block shows it as output. And three tests of the server
failed when the suite was run under a load of twenty on four processors:
one counted on a thread's waking before a sixty-fifth call came, and two on
a starved launcher ending before the server's two seconds were up. What
each may promise is written in it now; the server was as it should be, in
a hundred runs under the load with every answer written down.

**Found while the gate was built.** The line of a connection said `closed`
when the time limit ended the cell: a program that is killed lets go of its
sockets as one that closes them does, and the gate could not tell the two
apart. The launcher tells the gate the cell is being ended now, before the
stop is passed on, and the line says `cut`. The table of what is not on the
public internet was read again against the IANA registries: it lacked
`2001::/23` as a whole, `5f00::/16`, `100:0:0:1::/64` and `192.88.99.0/24`,
and an address of the sixth version that carries one of the fourth was
judged as the one it carries by one caller only. The method of a request
went on to the server without being looked at; it has to be written as a
method is now.

**Corrected.** The program said it built with Rust 1.85, and since the
record was built it had not: four conditions of the kind Rust 1.88 added
were written, one in the tests before it and three in the program. They are
written as they were before 1.88, and everything, the fuzz crate included,
is compiled with Rust 1.85.0 to say so.

**The suite grows once more.** 262 tests, from 187: fifteen run
the gate in cells, one test of the tools has `pip`, `npm` and Python's
`urllib` install and fetch through it, and the gate's rules, names,
addresses and readers are a seventh target of the fuzzer. **Measured:** what a gate costs is in
[docs/scale.md](docs/scale.md).

**One more dependency.** `sha2`, for the digests of the chain: four direct
dependencies, from three.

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
