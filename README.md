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
The source holds more than that release does: a limit on time, a line about
each cell, a record of every cell, a plan of what a cell could do before it
runs, profiles, a server for agent harnesses and two hooks, and the capacity
of a machine, all written up below;
[CHANGELOG.md](CHANGELOG.md) says what is unreleased.
Both are tested on two kernels: 6.18 in WSL2 and 7.0 on GitHub's runners,
both x86-64. Of the governance, identity and logging layers for agents
([docs/agents.md](docs/agents.md)), the record, the posture and the profiles
are built in the source; delegation and the built-in agents are designed
and not built.
[docs/roadmap.md](docs/roadmap.md) says what is next;
[docs/scale.md](docs/scale.md) says how many cells a machine holds.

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
one write; a file is appended to, one line per cell. Nothing of it goes to the
command's own output, and a cell that could not be built has a line too, with
the sentence that says why.

```console
$ rsandbox run --ro /usr --ro /etc --ro /bin --tmpfs /tmp --env PATH=/usr/bin:/bin \
    --time 1 --result 3 -- sleep 30 3>&1 >/dev/null \
    | python3 -c 'import json, sys; line = json.loads(sys.stdin.readline()); print(line["ended"], line["time_limit"], "over 999 ms:", line["total_ms"] > 999)'
time-limit 1 over 999 ms: True
```

Here descriptor 3 was given, and the shell's `3>&1` carries it into the pipe.
The line has these fields:

| Field | Meaning |
|---|---|
| `cell` | the cell's id: 64 hexadecimal digits, which are also its hostname and `RSANDBOX_CELL` in it |
| `ended` | `exit`, `signal`, `stopped` (a request from the caller), `killed`, `time-limit`, or `failed` (the cell could not be built, or its profile refused it) |
| `code`, `signal` | the command's exit code, or the signal that ended it |
| `error` | the sentence, when the cell could not be built |
| `time_limit` | the limit in seconds, where one was given |
| `build_ms`, `command_ms`, `total_ms` | how long the cell took to build, the command took, and the whole call took |
| `grants` | every path as enforced: where it is on the host, where it is in the cell, and whether it may be written |
| `tmpfs`, `max_processes`, `devices`, `network`, `locks`, `landlock_abi` | the rest of the cell as it was built |
| `record`, `journal` | where one was asked for: the digest of the cell's line in the record, and whether the whole line or a shortened one went to journald |
| `profile`, `approved`, `posture` | the profile the grants came from, whether a person approved the cell, and what it could have changed |

## A record of every cell

`--result` tells the caller what happened. **`--record FILE`** keeps it: one
line of JSON per cell, appended to a file, each line carrying the SHA-256 of
the line before it. The launcher writes it from outside the cell, so a cell
can neither read it nor change it.

```console
$ mkdir -p work && cd work
$ rsandbox run --ro /usr --ro /etc --ro /bin --tmpfs /tmp --env PATH=/usr/bin:/bin \
    --record cells.jsonl --record-key record.key \
    -- sh -c 'echo "this argument is not kept: $1"' sh SWORDFISH-7f3a
this argument is not kept: SWORDFISH-7f3a
$ rsandbox run --ro /usr --ro /etc --ro /bin --tmpfs /tmp --env PATH=/usr/bin:/bin \
    --record cells.jsonl --record-key record.key -- true
$ python3 -c 'import json, sys; [print(c["ended"], c["program"], "chained" if c["prev"] else "first", len(c["arguments"]), "digested") for c in map(json.loads, sys.stdin)]' < cells.jsonl
exit sh first 4 digested
exit true chained 0 digested
```

**What a record holds, and what it never holds.** Each line has the line of
`--result` in it, and more: the cell's id; the user and process that started
the cell; when it started and ended, on the wall clock and on the kernel's
own clock; the program as it was named; the grants as they were enforced;
and how it ended. **Not the arguments, and not the values of the
environment**: for each there is a keyed digest (HMAC-SHA-256), the same for
the same value and giving nothing back without the key. The record cannot be
read backwards into what ran, but a value that is already known can be looked
for:

```console
$ grep -c "$(rsandbox digest --key record.key SWORDFISH-7f3a | head -n 1 | cut -f1)" cells.jsonl
1
```

`rsandbox digest [--key FILE] VALUE...` prints the digests of values that are
known, one per line; with no value it reads them from the standard input, one
per line, where neither the process table nor a shell's history holds them.
The key is a file of this user's own, made the first time a record is asked
for (`$XDG_STATE_HOME/rsandbox/key`, else
`~/.local/state/rsandbox/key`, mode 0600); `--record-key FILE` names another.
The record, its key and the file of `--result` are files of the host, named
as the launcher finds them from where it stands; the command's `--cwd` plays
no part in them.
What a record does hold as plain text: the program, the paths of the grants,
the names of the variables, and the sentence of any refusal. They are the
policy, and without them the record would say nothing.

**The chain, and the witness.** `rsandbox verify FILE` reads a record back:

```console
$ rsandbox verify cells.jsonl --json | python3 -c 'import json, sys; a = json.loads(sys.stdin.read()); print(a["whole"], a["lines"])'
True 2
$ last=$(rsandbox verify cells.jsonl --json | python3 -c 'import json, sys; print(json.loads(sys.stdin.read())["last"])')
$ rsandbox verify cells.jsonl --expect-last "$last" | cut -c1-51; echo "exit ${PIPESTATUS[0]}"
whole: 2 lines, and it ends where its witness says,
exit 0
```

A line that was edited, moved or cut out from inside is found, and named by
its number. What a chain cannot show is that the newest lines are gone:
nothing follows them. For that, whoever keeps the record keeps the digest of
its last line somewhere else, and `--expect-last HASH` says whether the
record still ends there:

```console
$ head -n 1 cells.jsonl > short.jsonl
$ rsandbox verify short.jsonl --expect-last "$last" 2>&1 | sed 's/[0-9a-f]\{64\}/…/g'; echo "exit ${PIPESTATUS[0]}"
rsandbox verify: the record ends at …, not at the digest kept as its witness, …: the newest lines are missing
exit 1
```

`rsandbox verify` exits `0` for a record that is whole (and ends where its
witness says, where one is given), `1` for one that is not, and `2` for a
mistake in the options. A file that holds anything but lines of rSandBox's is
no record, and nothing is ever appended to it: `--record` on such a file is
refused before anything runs, with exit `125`.

**A copy to journald.** `--send-journal` sends each line to journald as one
datagram, as a copy held by another process with its own access rules, where
journald itself notes who sent it. It is a copy and not a store, and it has
three limits, all measured on systemd 260: journald keeps no datagram longer
than 4,096 bytes and says nothing when it drops one, so a line longer than
that is sent shortened, with the cell's id, how it ended and the digest of the
whole line; it drops what passes its rate limit (ten thousand messages in
thirty seconds by default); and it notes who sent a line from `/proc` when it
gets round to the datagram, so the launcher stays five milliseconds after
sending, and a journald slower than that notes the sender's id and name only.
Where there is no journald, `--send-journal` is refused before anything runs.

**What a record does not do yet.** A launcher that is killed writes nothing:
it never saw the cell end, and the record then holds no line for that cell.
Each line carries the digest of the one before it, and is not signed; the key
that would sign it is designed and not built. The record is a file of the
launcher's own, and whoever can write that file can change it: the chain
shows that, it does not prevent it. It costs less than 0.1 ms a cell
(measured, release build); `--send-journal` costs 5 ms more, for the stay.

## What a cell could do, before it runs

Confinement is one half of the question. The other is what the cell *could*
change if the command did everything it was allowed to: **`rsandbox plan`**
answers that from the grants, as JSON, and builds nothing.

```console
$ rsandbox plan --ro /usr --ro /etc --rw "$PWD=/work" -- sh -c 'echo hi > hi.txt' \
    | python3 -c 'import json, sys; a = json.loads(sys.stdin.read()); print(a["posture"], a["verdict"], [c["at"] for c in a["changes"]])'
file-reversible allow ['/work']
```

The posture is the most a cell could have changed, read from its grants:

| Posture | The cell's grants | What no copy puts back |
|---|---|---|
| `nothing-to-undo` | read-only grants, and tmpfs directories of its own | nothing: it could change nothing outside itself |
| `file-reversible` | and grants for writing | nothing, in principle: it could change exactly those places, and a copy taken before puts them back |
| `has-residue` | and a socket or a device granted by itself, a socket in a place it may write to, or the network | whatever those did: what was sent, what was read from a camera, what a daemon was asked |

A file granted for writing, a socket and a device are each read as what they
are on the host. `plan` also names what the cell could reach that looks like
a credential: the places a home directory keeps them in (`.ssh`, `.gnupg`,
`.aws`, `.kube`, `.config/gh`, the logins of the agent harnesses, and the
rest), and a session bus, where a grant covers one and the file is there; and
files named like `.env` at the top of a granted directory, or one directory
below one the cell may write to. It is a look, not a search: directories are
listed, and nothing is read from any file in them. The command is not needed (`rsandbox
plan --ro /usr` says the posture), and what could not be built is said too,
with exit `1` and an `error` in the JSON.

`plan` exits `3` when a profile's rules want a person to approve the cell and
nobody has (below). Reading it costs about 0.2 ms with `/usr` and `/etc`
granted, and is done only where a profile has rules.

## Profiles

Grants on a command line are complete, and long. A **profile** is a named set
of grants to start from: `--profile NAME` for a built-in one, or
`--profile FILE` for a JSON file of the same shape. Whatever else the cell
needs is said on the command line, and adds to the profile's grants.

| Profile | For | Bounds |
|---|---|---|
| `shell` | a shell with the system's programs, in a directory granted beside it | 256 processes |
| `build` | what compiles and tests, with room under `/tmp` and `/var/tmp` | 1,024 processes, one hour |
| `workspace` | an agent's turn of work in a directory granted for writing | 512 processes, ten minutes |
| `browser` | a browser without a display, or any program that draws text | 512 processes, ten minutes |
| `desktop` | a program that needs a display: Xvfb gives it one of the cell's own | 512 processes, an hour |
| `device` | a program that uses a device granted beside it, by name | 512 processes |

All six grant `/usr` and `/etc` to read, an empty `/tmp`, a `PATH`, and
`HOME=/tmp`: a directory of the cell's own, not any user's home. Where the
system keeps `/bin`, `/sbin`, `/lib` and `/lib64` as directories they are
granted too; where it keeps them as links into `/usr`, the cell has them as
links. `browser` and `desktop` grant as well the cache of the system's
fonts, where the system has it. **No profile grants a home directory, a
socket, the network, or a device:** a caller that needs one names it itself.

```console
$ rsandbox run --profile shell --rw "$PWD=/work" --cwd /work -- sh -c 'echo "home is $HOME"; pwd'
home is /tmp
/work
```

**Rules.** A profile may say what it asks of a cell's posture. Every built-in
profile has the same two rules: a cell with nothing to undo or with file
changes runs; one with residue (a socket, a device, the network) needs a
person. An agent harness has no dialog to show, so the launcher refuses
instead, with one sentence and exit code `3`, and nothing runs:

```console
$ rsandbox plan --profile build --net 443 | python3 -c 'import json, sys; a = json.loads(sys.stdin.read()); print(a["posture"], a["verdict"])'; echo "exit ${PIPESTATUS[0]}"
has-residue needs-a-person
exit 3
```

`--approve` says that a person did approve the cell; it then runs, and the
record says so. A rule with the effect `deny` is asked of no one: that cell
never runs. A profile file is JSON, so no parser was written for it:

```json
{
  "description": "Build in a workspace, with nothing that reaches the network",
  "ro": ["/usr", "/etc"],
  "tmpfs": ["/tmp"],
  "env": { "PATH": "/usr/bin:/bin", "HOME": "/tmp" },
  "pids": 1024,
  "time": 3600,
  "rules": [
    { "effect": "allow", "posture": ["nothing-to-undo", "file-reversible"] },
    { "effect": "deny", "posture": ["has-residue"],
      "reason": "Nothing leaves this machine from a build." }
  ]
}
```

The fields are `description`; `ro`, `rw` and `tmpfs` (absolute paths, with
`SRC=DEST` as on the command line, and nothing expanded: no `~`, no
variable); `ro_if_there` for directories a system may keep as links into
`/usr`, or not have, or keep somewhere of its own, as the cache of its fonts;
`env`; `pids`, `time` and `nodev`, which stand in for the
options of those names where the command line names none; and `rules`. A rule
has an `effect` (`allow`, `require_approval` or `deny`), the `posture` values
it is for (every one where left out), the kinds of `residue` it is for
(`socket`, `device`, `network`), and a `reason`, which a rule that needs a
person, or denies, must give. Of the rules that are for a cell, one that
denies is found first, wherever it stands; then one that needs a person,
unless a person approved. A field that is misspelt makes the file no profile,
rather than a profile that quietly grants nothing.

## The host's tools

An agent's tools are the host's, and [docs/tools.md](docs/tools.md) has a
recipe for each: a shell and a build; cargo, pip and npm with no network; a
browser without a display; a screen of the cell's own; a device by name.
Each recipe is a test of the suite, run where the host has the tool. What
the recipes found:

* **A browser that has the network needs `--listen` as well.** Chromium
  listens on a socket of its own at its start, and dies without a word when
  a cell refuses it. So a browser with the network carries the limit of
  `--listen` told under [Limits, stated plainly](#limits-stated-plainly).
* **Without the cache of the system's fonts, a browser reads every font
  again at each start:** 1,101 ms here, where 329 ms do with it. The
  `browser` and `desktop` profiles grant it.
* **npm cannot read a cache it cannot write.** None of the host's is shared
  with it; what it installs is a tarball of the workspace.
* **A tmpfs of a cell holds 64 MB.** A long session keeps its browser
  profile in the workspace.

```console
$ rsandbox run --profile build --rw "$PWD=/work" --cwd /work -- sh -c 'printf "pear\napple\n" | sort -u | tr a-z A-Z'
APPLE
PEAR
```

## Agent harnesses: a server and two hooks

Claude Code, Codex, Gemini CLI, the SDKs of OpenAI and Google and every
other harness run each tool call as a program, on a machine of yours. That
is where rSandBox goes, in two ways.

**`rsandbox mcp`** is a server on the harness's standard streams, by the
[Model Context Protocol](https://modelcontextprotocol.io/specification/2026-07-28),
with three tools: `run`, `plan` and `doctor`. The server's cell is its own
command line: the grants, the profile, the record. A tool call names a
command, and can make a limit smaller (`time`, at most the server's own, and
`cwd`, a directory of the cell); nothing a model writes can widen the cell.
The server builds no cell itself: every cell is `rsandbox run`, started as a
child of the server and tied to it, so that it ends however the server ends.

```console
$ ( printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"run","arguments":{"command":["sh","-c","echo \"in the cell: $(pwd), and /home is $(test -e /home && echo here || echo not here)\""]}}}'; sleep 1 ) \
    | rsandbox mcp --ro /usr --ro /etc --tmpfs /tmp --env PATH=/usr/bin:/bin \
    | python3 -c 'import json, sys; a = json.load(sys.stdin)["result"]; c = json.loads(a["content"][0]["text"]); print(c["ended"], c["code"], a["isError"]); print(c["stdout"], end="")'
exit 0 False
in the cell: /, and /home is not here
```

The input is held open for a second because the server ends every cell when
its input closes: a harness that goes away takes its cells with it. The
answer is the line about the cell
([above](#a-limit-on-time-and-a-line-about-the-cell)) with the end of what
the command wrote: the last 64 KiB of each stream, and how many bytes were
cut before it. A call whose command did not exit with `0` is an error to the
model, with the sentence where the cell could not be built.

**`rsandbox hook claude-code`** and **`rsandbox hook codex`** answer the
request a harness makes before each call of its shell tool, with the same
call, its command wrapped in `rsandbox run` with the hook's own grants:

```console
$ export SHELL=/bin/sh
$ printf '%s' '{"tool_name":"Bash","tool_input":{"command":"ls -A"}}' \
    | rsandbox hook claude-code --ro /usr --ro /etc --tmpfs /tmp --env PATH=/usr/bin:/bin \
    | python3 -c 'import json, sys; a = json.load(sys.stdin)["hookSpecificOutput"]; print(a["permissionDecision"]); print("rsandbox run " + a["updatedInput"]["command"].split(" run ", 1)[1])'
allow
rsandbox run '--ro' '/usr' '--ro' '/etc' '--tmpfs' '/tmp' '--env' 'PATH=/usr/bin:/bin' -- 'sh' -c 'ls -A'
```

The command runs in the shell the harness names in `SHELL` (`sh` here, as the
first line says). The hook is a convenience and **no boundary**: a hook that
does not run — a wrong path, a crash, a timeout — leaves the command bare,
as both vendors say of theirs. Where a command must never run outside a
cell, the harness's own shell tool is denied and the server is the only way
to run one. A profile's rule that needs a person goes to the person where the
harness can ask (Claude Code, which is shown the command as it would run)
and is refused where it cannot (Codex): no bare command goes through either
way.

[docs/integrations.md](docs/integrations.md) has each harness's configuration
as its vendor documents it, with the page and the day it was read: Claude
Code, Codex CLI, the OpenAI Agents SDK, Gemini CLI, Google ADK and
Qwen-Agent, and what was not verified.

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
* **Known by its own id.** Every cell has an id of 256 random bits from the
  kernel's own generator. It is the cell's hostname, `RSANDBOX_CELL` inside
  the cell, and the `cell` field of every line about it.
* **Found by its own PATH.** A program is looked up in the cell's PATH, never in
  the launcher's.
* **Ended by ending.** It ends when its command ends and when its launcher
  ends, taking everything the command started with it. With `--time` it ends
  when the limit runs out.
* **Reported, and kept where asked.** `--result` returns one line of JSON
  about the cell. `--record` appends it to a record, with what the cell was
  given in digests, and `rsandbox verify` reads that record back.
* **Not to be read from the process table.** Once the options are read, the
  launcher writes over its own command line, so `ps` shows `rsandbox run` and
  none of the arguments for as long as the cell lives. Where the kernel does
  not let it, the launcher says so and goes on.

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
| `--record FILE`, `--record-key FILE`, `--send-journal` | keep each cell's line in a record, under a key of this user's; send a copy to journald |
| `--profile NAME`, `--profile FILE` | a named set of grants to start from: `shell`, `build`, `workspace`, `browser`, `desktop`, `device`, or a JSON file |
| `--approve` | a person approved a cell that its profile's rules want a person for |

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

A port is not the only grant there is: `--reach` names destinations, and the
cell then keeps a network of its own ([below](#the-network-by-name-through-a-gate)).

### The network by name, through a gate

A port is a blunt grant: `--net 443` reaches port 443 on every address the
host can route to. **`--reach RULE`** names destinations instead, and the
cell never touches the host's network. It keeps a network namespace of its
own, with a loopback and nothing else, and asks a **gate** in the launcher
for every connection. The gate holds the cell to its rules, connects for it,
and carries the bytes.

```console
$ mkdir site && echo 'hello from the host' > site/hello.txt
$ python3 -m http.server 8000 --bind 127.0.0.1 --directory site >/dev/null 2>&1 &
$ until curl --silent --noproxy '*' --output /dev/null http://127.0.0.1:8000/hello.txt; do sleep 0.1; done
$ rsandbox run --reach 127.0.0.1:8000 --ro /usr --env PATH=/usr/bin:/bin \
    -- curl --silent http://127.0.0.1:8000/hello.txt
hello from the host
$ rsandbox run --reach 127.0.0.1:8000 --ro /usr --env PATH=/usr/bin:/bin \
    -- curl --silent http://127.0.0.1:9000/ 2>&1
rsandbox: the gate refused '127.0.0.1:9000' over http: no rule of the gate names 127.0.0.1:9000
rsandbox: no rule of the gate names 127.0.0.1:9000
```

A cell's programs find the gate as any program finds a proxy: `HTTP_PROXY`,
`HTTPS_PROXY` and `ALL_PROXY` name it. `curl`, Python's `urllib`, `pip` and
`npm` need no change of their own. What they need is what any program needs
in a cell: for TLS, the certificates of the host, which every profile grants
with `/etc` (a cell built grant by grant needs `--ro /etc/ssl/certs` or the
like); and somewhere to keep a cache, as `/tmp` of a profile is. Seen here:
`pip` and `npm` installing through the gate from their registries
([docs/tools.md](docs/tools.md)). Under TLS the gate carries bytes it does
not read: the connection is still between the program and its server. Over
plain HTTP it reads each request of a connection the program keeps, judges
it, and carries it with its address taken out, as it does the first. Of the
two lines of a refusal above, the first is the launcher's, on its error
stream; the second is what the gate answered, which `curl` prints as the
page it was given.

A rule is a domain, or a range of addresses, with a port or without:

| Rule | What it reaches |
|---|---|
| `example.com` | `example.com` and everything under it, on 80 and 443 |
| `api.example.com:8443` | that name, on that port |
| `10.0.0.0/8:5432` | a range of addresses, on that port |
| `192.0.2.10` | one address, on 80 and 443 |
| `[2001:db8::/32]:443` | a range of the sixth version: the prefix goes inside the brackets |

Four things are looked at before anything is connected:

* **A name is looked at before it is looked up.** A name no rule covers is
  refused without a lookup: no resolver hears that the cell asked for it.
* **An address needs a rule for its range.** A rule of a name grants no
  address.
* **What a granted name resolves to must be on the public internet**, unless
  its range is granted too: a public name cannot lead the cell to the host's
  loopback, to its private network, or to a metadata address.
* **`Host` has to be the place the request asks for.** Over plain HTTP the
  gate reads every request, and refuses one that asks by its address for one
  place and by its `Host` for another.

Every connection is a line in the record, and never what went across:

```console
$ rsandbox run --reach 127.0.0.1:8000 --ro /usr --env PATH=/usr/bin:/bin \
    --record reach.jsonl --record-key record.key \
    -- curl --silent http://127.0.0.1:8000/hello.txt
hello from the host
$ rsandbox run --reach 127.0.0.1:8000 --ro /usr --env PATH=/usr/bin:/bin \
    --record reach.jsonl --record-key record.key \
    -- curl --silent http://127.0.0.1:9000/ 2>&1
rsandbox: the gate refused '127.0.0.1:9000' over http: no rule of the gate names 127.0.0.1:9000
rsandbox: no rule of the gate names 127.0.0.1:9000
$ python3 -c 'import json; [print(*([c["via"], c["asked"], c["ended"], c["why"] or "-"] if c["schema"] == 2 else ["cell", c["ended"], *c["gate"]["rules"], c["gate"]["connections"], "refused", c["gate"]["refused"]])) for c in map(json.loads, open("reach.jsonl"))]'
http 127.0.0.1:8000 closed -
cell exit 127.0.0.1:8000 1 refused 0
http 127.0.0.1:9000 refused no rule of the gate names 127.0.0.1:9000
cell exit 127.0.0.1:8000 1 refused 1
$ rsandbox verify reach.jsonl --json | python3 -c 'import json, sys; a = json.loads(sys.stdin.read()); print(a["whole"], a["lines"])'
True 4
$ kill $!
```

The lines that begin with `cell` are the lines about the cells: how each
ended, its rules, how many connections the gate kept a line about, and how
many it refused. A line of a connection says how the program asked (`http`,
`connect` or `socks`), what it asked for, the address that was reached, how
it ended (`closed`, `refused`, `failed`; `cut` when the cell ended with it
open; `moved` when the program asked for another place on the same
connection), why where it was refused, how long it was open, how many
requests of the web were read on it, and how many bytes went each way. The
name is plain text: where a cell went is what the record is for. The line
about the cell carries the gate too: its port, its rules and the totals.

`--reach` needs Linux 6.12 or later (Landlock ABI 6), and cannot be given
with `--net`, `--listen` or `--udp`. Only TCP connections are carried.

### Stopping a cell

A request to stop the launcher (`TERM`, `INT`, `HUP`, `QUIT`) reaches the
command first. A second request, or ten seconds without an answer, ends the
command for good. Killing the launcher ends the cell at once. The time limit
(`--time`) does what a request does, and only ever once.

### Exit codes

| Code | Meaning |
|---|---|
| the command's own | it ran and ended |
| `125` | the cell could not be built, or the gate of the cell closed itself and the cell was ended; the reason is on stderr |
| `127` | the command could not start; the reason is on stderr |
| `128 + n` | the command was killed by signal `n`; the launcher dies by the same signal |
| `124` | the time limit ended the cell |
| `3` | the cell's profile needs a person to approve it, or denies it; the sentence is on stderr, and nothing ran |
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
$ rsandbox doctor | sed -n '/^CAPACITY/,/^The limit that binds/p'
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
```

That is one machine, a 7.9 GB virtual machine: about 2,400 cells at once by
its limits. The report ends with how much memory the kernel could give, and
computes no ceiling from it: what a cell costs depends on its command. A
million agents do not need a million cells at once, because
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
`rsandbox doctor`. A harness has one way to call all of it, whatever the
model: the server, `rsandbox mcp`, whose cell is fixed by its own command
line ([above](#agent-harnesses-a-server-and-two-hooks)).

[docs/agents.md](docs/agents.md) sets out the governance, security and logging
design on top of that: grants as authority, a cell record for a ledger,
reversibility read from the grants, and how it joins the author's
[agent-governance](https://github.com/rsh1k/agent-governance) tools. Three
things above are that design's first layer, built: `rsandbox plan` says what a
cell could change before anything runs; a profile makes a policy one word long,
and refuses with exit `3` the cell it wants a person for; and `--record` keeps
what ran, without what was given to it.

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
  port on the host's loopback as well as anywhere else. `--reach` is the
  grant by destination.
* **With `--listen`, the ports are exact only for sockets that were bound.** A
  socket that was never bound can still listen, on a port the kernel picks:
  Landlock has no rule for `listen`, and no filter can see whether a socket
  was bound. A browser that has the network needs `--listen`, and so has
  this.
* **A cell that shares the network can read its tables.** `/proc/net/tcp`,
  `/proc/net/unix` and the rest show the host's sockets: addresses, ports,
  the paths of its Unix sockets. No kernel lets a procfs hide `net` yet.
* **UDP is all or nothing.** `--udp` opens every port, in both directions:
  the kernel has no rule for UDP ports yet.
* **No names over TCP alone.** A cell with `--net` and no `--udp` resolves no
  name. Add `--udp`, or use addresses.
* **Through a gate (`--reach`), a rule names an address, not what a shared
  server serves.** On an address a rule grants, the cell may ask, over TLS,
  for any other name served there: the gate carries TLS and reads nothing in
  it. Over plain HTTP it reads, and refuses a request whose `Host` is not
  the place it asks for.
* **Through a gate, a request for another place moves the connection
  there.** A program that asks for another place before it has the answer
  to the request before loses that answer: the gate does not read answers.
  Programs ask one at a time.
* **Through a gate, a program that uses TLS needs the certificates of the
  host**, as it does in any cell: a profile grants them with `/etc`.
* **Through a gate, names resolve where the gate is.** The launcher asks the
  host's resolver for the names a rule covers, and for no others; a cell
  has no resolver of its own.
* **A gate carries TCP only, and holds 256 connections at once** for one
  cell. No UDP: no QUIC, and no datagram of a cell's own.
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
* **A record is chained, and not signed.** Whoever can write the file can
  change it, and the chain shows that without preventing it. A launcher that is
  killed writes no line. The digest of the newest line is known only to
  whoever keeps it elsewhere (`--expect-last`).
* **`rsandbox plan` is a look, not a proof.** It reads the grants and lists
  directories, and reads nothing from the files in them. A credential kept
  under a name it does not know, or deeper than it looks, is not named.
* **What a profile starts with is what its file says.** A profile is a set of
  grants like any other: its rules judge the posture of a cell, not what the
  command does inside it.
* **The hooks are no boundary.** A hook that does not run leaves the command
  bare: Claude Code and Codex both say so of their hooks. Claude Code can be
  told to block a call when its hook fails (`onFailure: "block"`); of Codex
  no such setting was read. What holds is the
  cell, once the command is in it. Where a command must never run outside a
  cell, the harness's shell tool is denied and the server is the way.
* **The server keeps the end of what a command writes**: the last 64 KiB of
  each stream, and a count of what was cut before it. The rest of a command's
  output is not kept anywhere.
* **No agent harness was run here.** The server was tested with a client of
  its own, speaking each revision of the protocol, and the hooks with
  requests shaped as their harnesses send them; what each harness does with
  an answer is as its documentation says
  ([docs/integrations.md](docs/integrations.md)).
* **The command line is hidden, not never written.** Until the launcher has
  read its options, a few milliseconds, its arguments are in the process table
  as those of any process. The environment the launcher itself was started
  with is the caller's, and is not touched.
* **`--send-journal` is a copy with journald's own rules.** It drops what
  passes its rate limit, keeps no datagram longer than 4,096 bytes, and a
  launcher that ends at once may be noted by its id and name only.
* **A tmpfs of a cell holds 64 MB**, and `/dev/shm` as much, with no option
  for more. A program that needs more room writes to the workspace.
* **The recipes for the host's tools ran on one machine**: x86-64, kernel
  6.18, in WSL2. What was not run there is said in
  [docs/tools.md](docs/tools.md).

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
crates/rsandbox        the launcher: cells, record, plan, profiles,    no unsafe
                       the MCP server, the hooks
crates/rsandbox-sys    one raw Linux call per function           the only unsafe
fuzz/                  the readers of the program, fuzzed         no unsafe
tools/syscalls.py      generates the tables from kernel headers
tools/release.sh       builds, tests on the binary, and packs a release
tools/licences.py      writes the notices of third-party code
tools/unsafe-count.py  counts the `unsafe` blocks and holds the count
docs/                  architecture, agents, integrations, tools, roadmap, research,
                       NIST, Rust, scale
CHANGELOG.md           what each release holds
```

About 19,700 lines of hand-written Rust, 6,300 of them the test-suite, and
600 more in the fuzzer; a 540-line generator, and one generated table of 1,400
lines. Four direct dependencies: `libc`, `serde`, `serde_json` and `sha2`. The
static binary each release ships is about 1.5 MB for the source as it stands
(0.9 MB for 0.1.1). [NOTICE](NOTICE) covers
licences.

## History

The project was called rBSD and was first planned as a phone operating system
derived from FreeBSD. That plan is kept under
[docs/history/](docs/history/2026-12-16-freebsd-phone/README.md); what came
right after the change of direction is in [docs/research.md](docs/research.md).
