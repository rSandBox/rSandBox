# rSandBox

**The Research SandBox.** Run AI agents, proofs of concept and untrusted
packages inside kernel-enforced cells on Linux, and keep a record of what each
one reached. A cell holds only what you grant it: files, a working directory,
the network by port or by name. The Linux kernel enforces that. There is no daemon, no container
image and no virtual machine. A cell starts in about 3 ms. rSandBox is a single
static binary written in Rust.

**[Manual](https://rsandbox.github.io)** ·
[Direction](docs/direction.md) ·
[Changelog](CHANGELOG.md) ·
[Security](SECURITY.md) ·
[Threat model](docs/threat-model.md) ·
[NIST alignment](docs/nist-alignment.md)

```console
$ rsandbox run --profile workspace --rw "$PWD=/work" --cwd /work -- make test
```

That one line gives `make test` the system's programs (read-only), this
directory (writable, as `/work`), an empty `/tmp`, no network, no home
directory, no other processes, at most 512 processes and ten minutes. It
returns the command's exit code.

---

## Contents

- [Why rSandBox](#why-rsandbox)
- [Status](#status)
- [Install](#install)
- [Quick start](#quick-start)
- [What a cell is](#what-a-cell-is)
- [Granting access](#granting-access)
- [The network](#the-network)
- [Governing agents](#governing-agents)
- [Connecting an agent harness](#connecting-an-agent-harness)
- [Limits, results and capacity](#limits-results-and-capacity)
- [Exit codes](#exit-codes)
- [Requirements](#requirements)
- [Known limits](#known-limits)
- [Performance](#performance)
- [Project](#project)

---

## Why rSandBox

An agent that runs a thousand tool calls an hour needs every call contained,
fast, and accounted for. Containers need a root daemon and an image; microVMs
need KVM and a guest kernel. rSandBox takes a third path: each call runs in a
**cell** built from what the running kernel already offers to an ordinary
user, by the process that waits for the command.

What it gives an agent platform:

- **Containment by default.** A cell sees an empty root plus its grants.
  No network unless granted. Nothing inherited except the standard streams.
- **Two independent locks and a filter.** Read-only mounts *and* Landlock
  enforce every grant, so a bug in one still leaves the other. Two
  exceptions, where the read-only mount alone holds a grant: Landlock has no
  rule for a file's mode, owner, times or extended attributes; and it cannot
  make a directory stricter than one it is in, so a read-only grant inside a
  writable one (`--rw . --ro ./.git`) is writable as far as Landlock knows. A
  seccomp filter denies by default: a cell may make the
  [system calls on a list](docs/system-calls.md), and no other reaches the
  kernel, not even one that a later kernel adds. Mounting, new namespaces,
  kernel modules, `io_uring` and `bpf` are not on it. Nor are the two `ioctl`
  requests that type into a terminal (`TIOCSTI`, `TIOCLINUX`), so a cell
  cannot put a command into the shell that started it.
- **Governance built in.** Before a call: what it could change, whether it
  could leak secrets, and whether a person must approve it. After a call: a
  JSON result line and a tamper-evident record.
- **One way in for every harness.** An MCP server (Claude Code, Codex,
  Gemini CLI, OpenAI Agents SDK, Google ADK, Qwen-Agent and any MCP client),
  hooks for Claude Code and Codex, and a plain command line for everything
  else.

What it gives a security researcher: **scope outside the model, evidence
outside the agent.**

- **Scope the agent cannot talk its way out of.** The gate allows the names
  and ranges you grant and nothing else, refuses private and metadata
  addresses behind a public name, and checks that a TLS tunnel goes to the
  server it was opened for.
- **Rules of engagement the launcher enforces.** One file says who
  authorized the work, until when, and what is in scope and out of it. A
  cell outside it is refused before it runs, and nobody can approve it
  ([Rules of engagement](#rules-of-engagement)).
- **Profiles for the work.** `poc` runs a proof of concept against a lab
  target, with a person confirming the target; `package` installs a package
  and shows every host its scripts tried to reach
  ([Security research](#security-research)).
- **Evidence a reviewer can check.** Every cell and every connection is a
  line in a hash-chained record, with the kernel, the hypervisor and the
  filter it ran under.
- **Honest limits.** A cell shares the host's kernel. The
  [threat model](docs/threat-model.md) says when to run it inside a VM.

rSandBox is for Linux only. It has no features for Windows or macOS, and no
graphical interface.

## Status

**Version 0.3.0.** A working prototype, not yet independently audited.

- Tested on Linux 6.18 (WSL2, x86-64) and 7.0 (GitHub's runners, x86-64 and
  arm64).
- Compiles for every Linux target the Rust toolchain publishes (35).
- 443 tests; every input reader fuzzed (ten targets) on every pull
  request and nightly.

Upgrade from any earlier version with `cargo install --locked rsandbox`.
0.3.0 fixes the [exposure guard](#the-exposure-guard), which missed credentials
in three cases in 0.2.0 and 0.2.1, and lets a cell make only the
system calls on a list. Two things may need an option now: a debugger outside
the profile `build` (`--calls debug`), and a recorded cell that is granted your
whole home, because the key that signs the record is in it. Earlier versions
are superseded, and 0.1.1 is yanked on crates.io. The
[changelog](CHANGELOG.md) has the details. Where the project is going, and
why it does not embed a BSD, is in [docs/direction.md](docs/direction.md).

## Install

**From crates.io** (needs Rust stable):

```console
$ cargo install --locked rsandbox
$ rsandbox --version
rsandbox 0.3.0
```

**As a static binary** for x86-64 Linux. Every release is built from its tag
by the release workflow and attested by GitHub:

```console
$ V=0.3.0
$ curl -LO https://github.com/rSandBox/rSandBox/releases/download/v$V/rsandbox-$V-x86_64-unknown-linux-musl.tar.gz
$ curl -LO https://github.com/rSandBox/rSandBox/releases/download/v$V/SHA256SUMS
$ sha256sum -c SHA256SUMS
$ gh attestation verify rsandbox-$V-x86_64-unknown-linux-musl.tar.gz -R rSandBox/rSandBox
$ tar -xzf rsandbox-$V-x86_64-unknown-linux-musl.tar.gz
$ install -m 755 rsandbox-$V-x86_64-unknown-linux-musl/rsandbox ~/.local/bin/
```

**From source:** `git clone https://github.com/rSandBox/rSandBox && cd rSandBox && cargo build --release`.
The binary is `target/release/rsandbox`.

## Quick start

```console
$ rsandbox doctor                     # what this kernel allows, and how many cells fit
$ mkdir -p work && cd work
$ rsandbox run --ro /usr --ro /etc --ro /bin --tmpfs /tmp \
    --rw "$PWD=/work" --cwd /work --env PATH=/usr/bin:/bin --env HOME=/tmp \
    -- sh -c 'pwd; test -e /home && echo "host home visible" || echo "no host home"'
/work
no host home
```

The command ran as you, on the same kernel, and saw only what was granted.
Whatever it wrote to `/work` stays in `work/`; everything else it made is gone
when the cell ends.

## What a cell is

- **An empty root with grants mounted in it**, plus a `/proc` and a small
  `/dev` of its own (`null`, `zero`, `full`, `random`, `urandom`, its own
  pseudo-terminals and `/dev/shm`).
- **Its own namespaces:** user, mount, PID, network, IPC and UTS. It cannot
  see the host's processes.
- **Locked:** read-only mounts, Landlock rules for exactly the granted rights,
  and a seccomp filter. All three are irreversible and inherited by every
  process the command starts.
- **Ended with its launcher.** When the command ends, or the launcher is
  killed, or `--time` runs out, everything in the cell ends.
- **Identified.** Each cell has a 256-bit random id. It is the cell's hostname,
  `RSANDBOX_CELL` in its environment, and the `cell` field of every line about
  it.
- **Private.** Once options are read, the launcher overwrites its own command
  line, so `ps` shows only `rsandbox run`.

## Granting access

| Option | Meaning |
|---|---|
| `--ro PATH` or `--ro SRC=DEST` | a file or directory the cell may read |
| `--rw PATH` or `--rw SRC=DEST` | a file or directory the cell may also change |
| `--tmpfs DIR` | an empty in-memory directory (64 MB) |
| `--tmpfs-size SIZE` | the most each `--tmpfs` holds, as `512M` or `2G`; it counts toward `--memory` |
| `--env KEY=VALUE` | one environment variable; nothing is inherited |
| `--cwd DIR` | the starting directory (default `/`) |
| `--pids N` | the most processes and threads at once |
| `--memory SIZE` | the most memory the cell may hold, as `512M` or `2G` ([limits](#limits-results-and-capacity)) |
| `--cpus N` | the processor time the cell may use, as `2` or `0.5` processors |
| `--nodev` | no device files at all |
| `--calls GROUP` | system calls beside [those every cell may make](docs/system-calls.md): `debug` for gdb, strace and leak checks, `aio` for libaio, `numa` for placing memory |
| `--profile NAME\|FILE` | start from a named set of grants ([profiles](#profiles-and-rules)) |
| `--confidential PATH` | mark a host path as confidential; grants nothing ([exposure](#the-exposure-guard)) |
| `--approve` | a person approved what the profile or the exposure guard asks a person to approve |

Rules that keep a grant meaning one thing:

- **Parents are mounted before children,** whatever the order given. A tmpfs
  can hide part of a grant: `--ro "$HOME" --tmpfs "$HOME/.ssh"` gives the home
  directory with an empty `.ssh`.
- **One path, one mount.** The same path cannot be granted twice, or be both
  a grant and a tmpfs.
- **Nothing is mounted through a host symlink.** On merged-`/usr` systems the
  `/bin → usr/bin` link is kept.
- **Read-only means read-only for everything.** Files cannot be written,
  created, removed or renamed, and their mode, owner, times and extended
  attributes cannot be changed. Device files inside a granted directory are
  inert; a device works only when granted by itself (`--rw /dev/ttyUSB0`).
  Sockets inside a read-only grant are closed: by the kernel on Landlock ABI 9
  and later (Linux 7.1), and on every kernel for well-known sockets by name
  (the session bus, `docker.sock`, `podman.sock`, `containerd.sock`,
  `ssh-agent`, `gpg-agent`, X11, Wayland, PipeWire, PulseAudio and others).
  A socket the cell must use is granted by itself.

## The network

Without a network grant a cell has its own network namespace with only a
loopback: nothing outside is reachable, in either direction.

### By port

| Option | Meaning |
|---|---|
| `--net [PORTS]` | TCP connections to the host's network: any port, or only those listed (`80,443,8000-8999`) |
| `--listen PORTS` | TCP ports the cell may listen on |
| `--udp` | UDP to and from any port (needed to resolve names) |

```console
$ rsandbox run --ro /usr --ro /etc --ro /bin --ro /etc/resolv.conf --tmpfs /tmp \
    --env PATH=/usr/bin:/bin --env HOME=/tmp --net 443 --udp \
    -- curl -sS https://example.com -o /dev/null && echo fetched
fetched
```

With a port grant the cell shares the host's network. Landlock holds the
ports, and the filter closes what goes around Landlock: TCP Fast Open, raw,
packet and netlink sockets, and any socket family other than Unix, IPv4, IPv6
and the kernel's cipher service.

### By name, through the gate

`--reach RULE` keeps the cell in its own network and sends every connection
through a **gate** in the launcher, which checks the destination, connects,
and relays the bytes. Programs find the gate through `HTTP_PROXY`,
`HTTPS_PROXY` and `ALL_PROXY`, so `curl`, Python, `pip` and `npm` need no
changes.

| Rule | Reaches |
|---|---|
| `example.com` | `example.com` and its subdomains, ports 80 and 443 |
| `api.example.com:8443` | that name, that port |
| `10.0.0.0/8:5432` | an address range, that port |
| `[2001:db8::/32]:443` | an IPv6 range |

Before connecting, the gate checks that:

- a name no rule covers is refused **without** being looked up, so no resolver
  learns what the cell asked for;
- an address needs a rule for its range, and a name rule grants no address;
  an IPv4 address written as IPv6 (`::ffff:169.254.169.254`, `64:ff9b::…`)
  needs a rule for the IPv4 address, so `[::/0]` grants no IPv4 address;
- a granted public name that resolves to a private, loopback or metadata
  address is refused, unless that range is granted too;
- over plain HTTP, `Host` matches the destination requested;
- in a tunnel opened by name, a TLS hello names that same server (SNI), or
  the tunnel is closed before a byte of it goes on.

Every connection is a line in the record (destination, outcome, bytes, never
the content). `--reach` needs Linux 6.12 and cannot be combined with `--net`,
`--listen` or `--udp`. TCP only.

## Governing agents

rSandBox answers four questions about every tool call:

1. **What could it change?** (posture)
2. **Could it leak secrets?** (exposure)
3. **May it run without a person?** (profiles, rules, approval)
4. **What happened?** (result line, record)

### Posture: what a call could change

`rsandbox plan` reads the grants and builds nothing:

```console
$ rsandbox plan --ro /usr --ro /etc --rw "$PWD=/work" \
    | python3 -c 'import json,sys; a=json.load(sys.stdin); print(a["posture"], a["verdict"])'
file-reversible allow
```

| Posture | The grants | What a backup cannot undo |
|---|---|---|
| `nothing-to-undo` | read-only grants and its own tmpfs | nothing |
| `file-reversible` | plus writable grants | nothing, in principle |
| `has-residue` | plus a socket, a device or the network | whatever those did |

`plan` also lists credential stores the cell could reach (`~/.ssh`,
`~/.aws`, `~/.kube`, `~/.config/gh`, agent-harness logins, `.env` files, the
session bus and others). It looks at names only; it never reads a file.

**Check the walls on your own machine.** `plan` reads what the cell is meant
to be. `plan --probe` builds that cell and tries its walls from inside, with a
listener outside to hear whether anything came through. No command runs, and
nothing leaves the machine. Do it once before you run something hostile, and
again after a kernel update:

```console
$ rsandbox plan --probe --ro /usr --ro /etc \
    | python3 -c 'import json,sys; w=json.load(sys.stdin)["walls"]; print(w["held"], *[t["wall"] for t in w["tried"] if not t["held"]])'
True
```

The exit is `1` if a wall does not hold
([what is tried](docs/architecture.md#the-walls-tried)).

### The exposure guard

A prompt injection leaks data when one context holds **private data** and **a
way out**. Agents read untrusted text all the time, so rSandBox treats those
two legs as the danger. A cell is **exposed** when it could reach
confidential data *and* holds a way out.

Confidential data is:

- any path you mark with `--confidential PATH` (or a profile's `confidential`
  list) that a grant reaches, unless a tmpfs or a deeper grant covers it; and
- every credential store `plan` finds, including the sockets that act for
  you (the session bus, a container daemon, an SSH agent).

A way out is:

- the network: `--net`, `--listen`, `--udp` or `--reach`; or
- any socket the cell could reach: one granted by itself, one found inside a
  directory granted writable, or one that acts for you. Whatever listens on a
  socket can carry data further than the cell.

**An exposed cell does not run unless a person approves it** (`--approve`), or
its profile has a rule for exposure. This holds with no profile at all, so an
agent on its own never runs a cell that holds both secrets and a way out.

```console
$ mkdir -p data/customers
$ rsandbox plan --ro "$PWD/data" --confidential "$PWD/data/customers" --net 443 \
    | python3 -c 'import json,sys; a=json.load(sys.stdin); print(a["verdict"], a["exposure"]["exposed"], a["exposure"]["ways_out"])'; echo "exit ${PIPESTATUS[0]}"
needs-a-person True ['network']
exit 3
$ rsandbox plan --ro "$PWD/data" --confidential "$PWD/data/customers" \
    | python3 -c 'import json,sys; a=json.load(sys.stdin); print(a["verdict"], a["exposure"]["exposed"])'
allow False
```

The fix the refusal suggests is the safe design: **give the reading and the
reaching out to two cells.** The guard is computed before the cell is built,
from grants the kernel then enforces. A `.env` file at the top of a granted
directory, or one level down in a writable one, counts as a credential
store: move it out, or approve the cell, when that is intended. (The
directories of programs and libraries, such as `/usr/bin`, are not looked
through.) A cell that holds no way out skips that look altogether, so the
guard costs a plain cell nothing measurable.

`rsandbox plan` exits `0` when the cell would run, `3` when it would be
refused, `1` when the grants cannot be read or, with `--probe`, a wall does
not hold, and `2` for a mistake in the options.

### Profiles and rules

A profile is a named, reviewed set of grants: `--profile NAME` for a built-in
one, `--profile FILE` for your own JSON. Grants on the command line add to it.

| Profile | For | Bounds |
|---|---|---|
| `shell` | a shell with the system's programs | 256 processes |
| `build` | compiling and testing | 1,024 processes, 1 hour |
| `workspace` | an agent's turn of work in a granted directory | 512 processes, 10 minutes |
| `browser` | a headless browser, or anything that draws text | 512 processes, 10 minutes |
| `desktop` | a program that needs a display (Xvfb inside the cell) | 512 processes, 1 hour |
| `device` | a program that uses a device granted by name | 512 processes |
| `poc` | a proof of concept or exploit against a lab target you may test | 256 processes, 10 minutes, 2 GiB, 2 processors |
| `package` | installing and running a package from a public registry | 512 processes, 15 minutes, 4 GiB, 2 processors |

All eight grant `/usr` and `/etc` read-only, an empty `/tmp`, a `PATH` and
`HOME=/tmp`. **No profile grants a home directory, a socket or a device,**
and only `package` reaches the network: the registries, through the gate.
The first six ask a person before a cell with residue and before an exposed
cell. `poc` and `package` treat what runs as code to distrust: an exposed
cell is refused outright, and `--approve` does not lift that. They set
memory and processor limits, so they need a delegated cgroup (see
Requirements).

### Security research

**A proof of concept against a lab target.** The cell reaches the target
and nothing else, and a person confirms the target is theirs to test:

```console
$ rsandbox run --profile poc --ro "$PWD/poc=/poc" --cwd /poc \
    --reach 10.0.5.20:8443 --record poc.jsonl --approve -- python3 exploit.py
```

Without `--approve` the cell is refused before anything runs, and says why.
Given confidential data and a way out, it is refused even with `--approve`.

**What a package does when it is installed.** The gate lets the package
manager reach its registry, refuses every other place the install scripts
ask for, and keeps both in the record:

```console
$ rsandbox run --profile package --rw "$PWD=/work" --cwd /work \
    --record pkg.jsonl -- pip download --no-deps -d /work six
```

Lines of the record, shortened (measured on WSL2, 2026-12-21):

```text
connect pypi.org:443               closed   tls=pypi.org                sent 2444  received 15290
connect files.pythonhosted.org:443 closed   tls=files.pythonhosted.org  sent 3125  received 22283
```

A script that phones home gets `403` from the gate, and its line says
`refused`, with "no rule of the gate names example.com:443". The registries
are npm's, PyPI's, crates.io's, Go's and RubyGems'; add your own with
`--reach`. [docs/threat-model.md](docs/threat-model.md) says when a cell is
not enough and a VM is needed.

### Rules of engagement

`--engagement FILE` holds a cell to what was authorized:

```json
{
  "engagement": "Example Ltd, external test, December 2026",
  "authorized_by": "A. Person, CISO, Example Ltd",
  "reference": "SOW-2026-118",
  "not_before": "2026-12-01T08:00:00Z",
  "not_after": "2027-01-15T18:00:00Z",
  "in_scope": ["example.com", "10.20.0.0/16:22,443,8000-8099"],
  "out_of_scope": ["billing.example.com", "10.20.9.0/24"]
}
```

```console
$ rsandbox engagement pin engagement.json > pinned.json
$ rsandbox run --profile poc --engagement pinned.json --reach example.com:443 \
    --record work.jsonl --approve -- python3 check.py
```

**It grants nothing.** `--reach` still says what a cell may reach, and the
engagement takes away from that:

- **Before anything runs,** a cell is refused with exit `3` when the
  engagement has not begun or is over, when a `--reach` is not wholly in
  scope or is out of it, when the cell has the network by `--net`, `--listen`
  or `--udp`, or when it could change the engagement's own file. `--approve`
  does not lift any of these. A cell that could also reach a socket or a
  device needs `--approve`: what is behind one may lead anywhere.
- **At each connection,** the gate refuses what is out of scope inside a
  wider `--reach`, however the address is written.
- **At the end,** the cell is stopped as by `--time`, and the gate carries
  nothing more.

**A name is held to its addresses.** Permission to test `example.com` is none
to test whoever its DNS points at tomorrow. So a name reaches only an address
that is pinned for it in the file, or in a range that is in scope, and only
while the name still resolves there. `rsandbox engagement pin` looks the names
up and prints the file with `pins` filled in; read it before it is agreed. A
name behind a service that changes its addresses often needs the service's
ranges in `in_scope`.

**A target** is a domain with everything under it, an address or a range. The
ports follow a colon, and **without them it is every port**, in both lists. The
two moments are in UTC. A misspelt field makes the file invalid.

`rsandbox engagement check FILE` says what the file states, whether it is open
now (exit `3` where it is not), and which names have no address yet. `rsandbox
plan`, the result line and the record name the engagement and the SHA-256 of
its file. rSandBox cannot know that the person named did authorize the work:
the file is a claim, and the digest shows which one a cell was held to.

### A profile of your own

`--profile FILE` takes a JSON file of this shape:

```json
{
  "description": "Build in a workspace; nothing leaves this machine",
  "ro": ["/usr", "/etc"],
  "tmpfs": ["/tmp"],
  "env": { "PATH": "/usr/bin:/bin", "HOME": "/tmp" },
  "confidential": ["/srv/customer-data"],
  "pids": 1024,
  "time": 3600,
  "rules": [
    { "effect": "deny", "exposure": true,
      "reason": "Customer data never shares a cell with the network." },
    { "effect": "allow", "posture": ["nothing-to-undo", "file-reversible"] },
    { "effect": "deny", "posture": ["has-residue"],
      "reason": "Nothing leaves this machine from a build." }
  ]
}
```

Fields: `description`; `ro`, `rw`, `tmpfs` (absolute paths, `SRC=DEST`
allowed, nothing expanded); `ro_if_there` (granted only where the system has
the directory and it is not a link into `/usr`); `env`; `pids`, `time`,
`memory`, `cpus`, `tmpfs_size` and `nodev` (used where the command line
names none); `reach` (rules as `--reach` takes them, added to the command
line's); `calls` (groups as `--calls` takes them, added to the command
line's); `confidential`; `rules`.
A misspelt field makes the file invalid rather than quietly granting nothing.

A rule has an `effect` (`allow`, `require_approval`, `deny`) and may narrow
what it applies to by `posture`, by `residue` (`socket`, `device`, `network`)
and by `exposure` (`true` or `false`). Rules that deny or need a person must
give a `reason`. **Deny wins wherever it is;** then a rule that needs a
person, unless `--approve` was given. A refused cell prints one sentence and
exits `3`. Nothing runs.

### The result line

`--result FD` (a descriptor from 2 up) or `--result FILE` (appended) gives one
JSON line per cell when it ends, without touching the command's own output:

```console
$ rsandbox run --ro /usr --ro /etc --ro /bin --tmpfs /tmp --env PATH=/usr/bin:/bin \
    --time 1 --result 3 -- sleep 30 3>&1 >/dev/null \
    | python3 -c 'import json,sys; l=json.loads(sys.stdin.readline()); print(l["ended"], l["time_limit"])'
time-limit 1
```

| Field | Meaning |
|---|---|
| `cell` | the cell's id |
| `ended` | `exit`, `signal`, `stopped`, `killed`, `time-limit`, `memory-limit` or `failed` |
| `code`, `signal` | the exit code, or the signal that ended the command |
| `error` | the sentence, when the cell could not be built or was refused |
| `build_ms`, `command_ms`, `total_ms` | how long building, the command and the whole call took |
| `ready` | `true` where the server had built the cell before the call; `build_ms` then counts from the call |
| `grants`, `tmpfs`, `tmpfs_size`, `max_processes`, `devices`, `network`, `gate`, `locks`, `landlock_abi` | the cell as it was actually built |
| `profile`, `approved`, `posture`, `exposed` | the governance decision and what it was based on |
| `engagement` | the rules of engagement the cell was held to: `name`, `authorized_by`, `reference`, `not_after`, and the `digest` of the file |
| `memory_limit`, `cpu_limit`, `memory_peak`, `cpu_time_us` | the limits asked for, and what a limited cell used |
| `isolation`, `host` | what held the command (`cell`), and the machine: kernel, architecture, the hypervisor or container it runs in where it says so, and the SHA-256 of the system-call filter. A reader of a record can judge how strongly each cell was held |
| `record`, `journal` | the record digest and journald status, when asked for |

### The record

`--record FILE` keeps every cell's line in an append-only JSON Lines file.
Each line carries the SHA-256 of the line before it. The launcher writes it
from outside the cell, so a cell can neither read nor change it.

**Every line is signed** (Ed25519), by a key made for you on first use. Give
somebody the record and the public key, and they can check who wrote it,
offline, on a machine that has never seen yours:

```console
$ rsandbox public-key > lab.pem
$ rsandbox verify work.jsonl --public-key lab.pem
whole: 12 lines, the last ending at 5c1e…
signed: every line, with the key given (9f0a…)
```

`rsandbox attest work.jsonl` prints the same lines as
[in-toto](https://in-toto.io) attestations, for tools that check those. A cell
that could read the signing key is refused.

**Arguments and environment values are never stored.** Each is replaced by a
keyed digest (HMAC-SHA-256 under a key of yours, made on first use at
`~/.local/state/rsandbox/key`, mode 0600). You can still search for a value
you already know: `rsandbox digest --key KEY VALUE` prints its digest. The
program name, grant paths and variable names *are* stored, because they are
the policy.

`rsandbox verify FILE` checks the chain and names any line that was edited,
moved or removed from the middle. A chain cannot show that the *newest* lines
were removed, so keep the last digest elsewhere and check with
`--expect-last HASH`, or with `--expect-line HASH` once the record has grown.
Any time-stamping authority can [stamp that
digest](docs/architecture.md#the-signature-of-a-line). Exit `0` whole, `1` not whole, `2` usage error.
`--send-journal` also sends each line to journald (lines over 4,096 bytes are
shortened to the id, outcome and digest).

## Connecting an agent harness

**`rsandbox mcp`** is a [Model Context Protocol](https://modelcontextprotocol.io)
server on standard input and output, with three tools: `run`, `plan` and
`doctor`. The server's own command line fixes the cell. A tool call names a
command and may only *narrow* the limits (a shorter `time`, a `cwd` inside the
cell). Nothing a model writes can widen the cell. Every cell ends when the
server's input closes, so a harness that goes away takes its cells with it.

The server keeps one cell built and waiting (`--ready N` for more, `0` for
none), so a call does not wait for the building. Everything is still decided
when the call is made: the profile, the engagement and the guard are asked of
what is on the host then, and a cell that is no longer the one the call would
get is thrown away unused. Each cell runs one command and is gone.

```console
$ rsandbox mcp --profile workspace --rw "$PWD=/work" --cwd /work
```

The reply carries the result line plus the last 64 KiB of each output stream.
**To make the cell the only way to run commands, deny the harness's own shell
tool** and give it this server.

**`rsandbox hook claude-code`** and **`rsandbox hook codex`** rewrite each
shell call so it runs inside `rsandbox run` with the hook's grants. A hook is
a convenience, **not a boundary**: if a hook fails to run, the command runs
unconfined, as both vendors document. Use the MCP server where that matters.

Configuration for each harness, with the vendor page and the date it was
checked, is in [docs/integrations.md](docs/integrations.md).

## Limits, results and capacity

- **`--time SECONDS`** is the longest a cell may live. At the end the command
  gets `TERM`, then `KILL` ten seconds later; the exit is `124`.
- **`--pids N`** bounds processes and threads (Linux 5.14+). The kernel holds
  no such limit against the host's root, so it is refused to root.
- **`--memory SIZE`** bounds what the cell may hold in memory: what its
  processes allocate, the files of its tmpfs and its page cache, with no swap
  beyond it. A cell that needs more is ended, all of it, and its result line
  says `memory-limit`. **`--cpus N`** bounds its processor time. Both are
  kept by cgroup v2, in a cgroup of the cell's own; the result line then
  also gives `memory_peak` and `cpu_time_us`. An unprivileged process may only
  divide a cgroup that was delegated to it, so the launcher asks this user's
  systemd for a scope with its cgroup delegated, as rootless Podman does (or
  uses the cgroup it is in, where it owns it and is alone in it). Where
  neither can be had, a cell that asks for a limit is refused, and `rsandbox
  doctor` says why.
- **Stopping:** `TERM`, `INT`, `HUP` or `QUIT` to the launcher reaches the
  command first. A second request, a quarter of a second or more after the
  first, or ten seconds, ends it for good. Killing the launcher ends the cell at
  once.

**`rsandbox doctor`** reports what the kernel allows and how many cells fit.
Each cell costs four tasks and one namespace of each kind:

```console
$ rsandbox doctor | sed -n '/^CAPACITY/,/^The limit that binds/p'
CAPACITY: cells at once for this user, from the limits the kernel publishes
LIMIT                               VALUE       PER CELL        CELLS
cgroup pids.max                      9518        4 tasks         2379
...
The limit that binds: cgroup pids.max, about 2379 cells at once.
```

`--json` gives the same as data. A million agents do not need a million cells
at once: at one call every 30 seconds lasting 2 seconds, they keep about
67,000 alive across a fleet. [docs/scale.md](docs/scale.md) has the
arithmetic.

## Exit codes

| Code | Meaning |
|---|---|
| the command's own | it ran and ended |
| `124` | the time limit ended it |
| `125` | the cell could not be built, or its gate failed; the reason is on stderr |
| `127` | the command could not start |
| `128 + n` | the command was killed by signal `n` |
| `3` | a profile rule or the exposure guard refused it, it is outside its engagement, or it needs `--approve`; nothing ran |
| `2` | a mistake in the options |

## Requirements

- Linux with **unprivileged user namespaces**. Root is not needed, and should
  not be used: a cell started by root would be root on its grants.
- **Landlock** (5.13+) for the second lock; without it the cell has one lock
  and says so. `--pids` needs 5.14. Network grants and `--reach` need Landlock
  ABI 6 (6.12).
- For **`--memory` and `--cpus`**: cgroup v2 and a systemd user manager
  that is delegated the memory and cpu controllers (`rsandbox doctor` says
  whether it is; older systemd delegates cpu only with a drop-in, as for
  rootless Podman), or a cgroup this user owns and the launcher is alone in.
- **Ubuntu 24.04+** restricts user namespaces to programs with an AppArmor
  profile. `rsandbox doctor` detects this. rSandBox prints its own profile,
  which allows it user namespaces and confines nothing else:

  ```sh
  rsandbox apparmor | sudo tee /etc/apparmor.d/rsandbox
  sudo apparmor_parser -r /etc/apparmor.d/rsandbox
  ```

  It attaches to the binary's real path, so print it again after moving the
  binary. A debug build prints none.
  [docs/architecture.md](docs/architecture.md#12-requirements) says what the
  profile gives up.
- **Inside Docker**, `/proc` must not be masked (`--security-opt
  systempaths=unconfined`); `doctor` says so.

## Known limits

Stated plainly, so nobody relies on what is not there:

- **The kernel is shared.** A kernel exploit is outside what a cell can stop.
  Where one is plausible, run rSandBox inside a VM
  ([threat model](docs/threat-model.md)).
- **Memory and processor limits need a delegated cgroup.** On a machine
  without a systemd user manager (or another cgroup this user owns), a cell
  that asks for `--memory` or `--cpus` is refused, and one that asks for
  neither can use the host's memory.
- **A program that needs a system call outside the list fails in a cell,**
  with "Operation not permitted" or "Function not implemented". `--calls`
  opens three groups; the rest stays closed. Under `--profile build` programs
  may trace each other, under the other profiles not.
- **A port grant is a port, not an address:** `--net 5432` reaches that port
  on loopback and everywhere else. Use `--reach` for destinations.
- **`--listen` is exact only for sockets that were bound;** an unbound socket
  can still listen on a kernel-chosen port.
- **A cell sharing the network can read `/proc/net`** (the host's socket
  table).
- **UDP is all or nothing,** and names do not resolve over TCP alone.
- **Through the gate, what is inside TLS is not read.** A tunnel opened by
  name must name that server in its TLS hello, but a request inside the
  encryption may still ask a shared server for another name it serves
  (domain fronting), and a tunnel opened to a granted address may name any
  server. Only TCP is carried (no QUIC). At most 256 connections per cell.
- **The exposure guard reads grants, not data flows, one cell at a time.** It
  does not follow data written by one cell and read by a later one. A socket
  deeper in a writable directory than `plan` looks, or one that appears after
  the cell starts, is not counted. Covert channels (timing) are out of scope.
- **`plan` looks, it does not prove:** a credential stored under an unknown
  name, deeper than it looks, or as a hard link outside its store, is not
  found. `plan --probe` tries the walls,
  and says nothing of a hole in the kernel itself.
- **The record is signed with your key.** Whoever has that key, which is every
  program of yours outside a cell, can write a record anew. A digest or a time
  stamp kept elsewhere shows that. A killed launcher writes no line.
- **Hooks are not a boundary;** the MCP server is.
- **The standard streams are passed as they are:** if the launcher runs on a
  terminal, the command can write to it.
- **A tmpfs holds 64 MB.**
- **Tested on two kernels, both in virtual machines**, on x86-64 and arm64.
  Other kernels and architectures are compiled for, not run.

## Performance

| Starting a program that exits at once | median of 300 runs |
|---|---|
| directly | 0.28 ms |
| in a cell with only the program granted | 2.82 ms |
| in a cell with `/usr`, `/etc`, a workspace, a tmpfs and a process limit | 3.15 ms |
| `unshare -U -r` (one namespace, no lock), for scale | 0.90 ms |
| bubblewrap with every namespace, for scale | 3.44 ms |

Release build, WSL2, kernel 6.18, one x86-64 machine. Inside a cell a system
call costs about 10 ns more, opening a file about 0.4 µs more. Real commands
paid the start-up cost and nothing else: `gcc` 34.1 → 37.6 ms, a `git`
commit 10.2 → 13.2 ms, Python importing `json`, `http` and `ssl` 26.9 → 30.1 ms.
Method in [docs/architecture.md](docs/architecture.md).

A tool call through `rsandbox mcp` finds its cell built already. Measured on
the same machine while it was busy with other work (a load of 10 to 14 on four
processors), so read the columns against each other and not as what an idle
machine does:

| A tool call that runs `true`, as the client sees it | built at the call (`--ready 0`) | a cell ready (`--ready 1`) |
|---|---|---|
| `/usr` and `/etc` granted | 29 ms | 16 ms |
| the same, with `--memory` and `--cpus` | 41 ms | 24 ms |

## Project

**Direction.** rSandBox works *like* a BSD (jails, unveil, pledge, Capsicum,
ZFS-style snapshots) without being one ([docs/direction.md](docs/direction.md)).
What comes next serves one job: finding out whether a vulnerability report
proves what it claims, with a small model on the same machine. The model
designs experiments, cells run them, and a fixed rule decides. See
[docs/roadmap.md](docs/roadmap.md).

**What a cell contains.** [docs/threat-model.md](docs/threat-model.md) says
what a cell holds against, what it does not (an exploit of the shared
kernel), and when to run the cell inside a VM.

**Governance and standards.** [docs/agents.md](docs/agents.md) is the design
for governing agents. [docs/nist-alignment.md](docs/nist-alignment.md) maps
rSandBox to NIST SP 800-53, the AI RMF and its Generative AI Profile, SP 800-218
and SP 800-207.

**Repository.**

```
crates/rsandbox       the launcher: cells, gate, record, plan, profiles,   no unsafe code
                      the MCP server and the hooks
crates/rsandbox-sys   one raw Linux call per function                       the only unsafe code
fuzz/                 fuzz targets for every input reader
tools/                syscall-table generator, release, licence notices, unsafe counter
docs/                 direction, architecture, agents, integrations, tools, scale,
                      NIST, Rust practices, research, roadmap
```

Six direct dependencies: `ed25519-dalek`, `zeroize`, `libc`, `serde`, `serde_json`, `sha2`.

**Contributing.** See [CONTRIBUTING.md](CONTRIBUTING.md). Most valuable now:
test runs on other kernels and machines, a report from a kernel with Landlock
ABI 9, and packaging. Report anything exploitable privately, as
[SECURITY.md](SECURITY.md) says, never in a public issue.

**Licence.** AGPL-3.0-or-later. See [NOTICE](NOTICE) for third-party code.

**History.** The project began as rBSD, a phone OS derived from FreeBSD.
That plan is kept in [docs/history/](docs/history/2026-12-16-freebsd-phone/README.md);
why rSandBox does not embed a BSD is in [docs/direction.md](docs/direction.md).
