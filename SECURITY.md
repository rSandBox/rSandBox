# Security policy

rSandBox is for Linux. It confines a command by what the Linux kernel lets an
ordinary user process do to itself; it does not defend the kernel.

## Reporting a vulnerability

Report privately through GitHub's advisory form:
**https://github.com/rSandBox/rSandBox/security/advisories/new**

Please do not open a public issue for anything exploitable. You will get an
acknowledgement within 72 hours and an assessment within seven days. If a fix
takes longer than that, you will be told why rather than left waiting.

There is no bug bounty. Credit in the advisory and the release notes is offered
unless you would rather stay anonymous.

Include the kernel version (`uname -a`), the output of `rsandbox doctor`, the
command line you ran, and what the command could do that its grants did not
allow. A program that shows the problem in one command is worth more than a
description of one.

## What is in scope

A cell promises that a command can touch what its grants say and nothing else.
The interesting failures are the ones that break the promise quietly:

- A command in a cell reading, changing, creating or removing anything outside
  the grants it was given, on any kernel rSandBox supports.
- A grant meaning something other than what the documents say: a read-only
  grant that can be written; a device, a socket or a named pipe reachable
  when the documents say it is closed or inert.
- A command changing the cell's view: mounting, unmounting, changing root,
  making a namespace, changing its own locks, or gaining privileges through
  `exec`.
- A command reaching another process, on the host or in another cell: seeing
  it, signalling it, looking at it through `/proc`, or reaching its abstract
  Unix sockets.
- A cell that does not end with its launcher, or that leaves a process, a
  mount or a directory behind on the host.
- A way for a release build to open one of the locks.
- A way to make the launcher build a different cell from the one its command
  line describes, by changing the host while the cell is being built.
- Another process of the same user reading what a cell was given: from the
  command line of the launcher, or of anything it started, in the process
  table or in the journal, after the launcher has read its options.
- A record that `rsandbox verify` calls whole after a line of it was edited,
  moved or cut out from inside; or a line of a record that holds an argument
  or the value of an environment variable as text.
- A profile's rule letting a cell run that it should have asked a person
  about, or denied.
- **The exposure guard letting an exposed cell run** without `--approve` and
  without a profile rule for `exposure`: a cell that could reach a place
  marked `--confidential`, or a credential store `rsandbox plan` names, while
  it holds the network or a socket it could reach. Also a grant that reaches
  a marked place without `plan` reporting it.
- A tool call making `rsandbox mcp` run a cell wider than the one its
  command line describes, or making it run anything at all where its
  profile's rules need a person or deny the cell.
- The server, or a hook, telling a model or a harness a value of the cell's
  environment: what they say of the cell names each grant and each variable
  by name, and no value.
- A hook answering a shell call with anything but the command the harness
  sent, wrapped in a cell with the hook's own grants; or answering a call
  whose cell its profile needs a person for, or denies, with anything but a
  question to a person or a refusal.
- A launcher, or a cell, of `rsandbox mcp` outliving the server.
- A cell that reaches through a gate (`--reach`) reaching what no rule names:
  by address, by name, by what a name resolves to, through any of the three
  ways a program asks a proxy, through a lookup of a name it was not
  granted, or without asking the gate at all. Or the gate carrying a byte of
  what went across into a record, a line of `--result`, or the journal.

## What is not in scope

[docs/threat-model.md](docs/threat-model.md) says the same for users: what a
cell contains, and when to put it inside a VM.

- **A gate that reads inside TLS.** The gate holds a tunnel opened by name
  to a TLS hello that names that server, but does not read what is inside
  the encryption, so a request there may ask a shared server for another
  name it serves ([README](README.md#known-limits)). A hello that gets past
  the check while naming another server is in scope.
- **An exploit of the Linux kernel itself.** The kernel is shared with the
  host. A cell was never meant to survive one.
- **What the launcher's caller hands over on purpose.** A writable grant is
  writable; a socket or a device granted by itself is reached; the standard
  streams are passed as they are.
- **Limits the documents state.** A named pipe in a read-only grant takes
  writes on a kernel without Landlock; a socket in a read-only grant is closed
  only if it is on the list, on kernels before Landlock ABI 9; a cell has no
  limit on processor time or memory unless it is given one. A record is signed
  with a key of the user's, so whoever has that key can write one; its newest
  lines can be gone where no witness says where it should end; and a launcher
  that is killed writes no line. The command line of the launcher is in the process table
  for the few milliseconds before its options are read. `rsandbox plan` is a
  look at names, not a search. The exposure guard reads grants, not data
  flows: data one cell writes and a later cell reads is not followed. These
  are in the README under [Known limits](README.md#known-limits). Improving
  them is a pull request, not a vulnerability.
- **A browser in a cell on the cell's sandbox alone.** Chromium is started
  there with `--no-sandbox`, because the cell refuses it a namespace of its
  own: the cell confines the browser and every renderer it forks as one, and
  does not separate them from each other, as Chromium's own sandbox would
  ([docs/tools.md](docs/tools.md)). A browser with the network has `--listen`
  with it, and the limit above. A renderer that stays inside the cell has done
  what every program in a cell may.
- **A cell using up the host's resources** when its caller gave it no
  `--time`, no `--pids` and a writable grant with no quota behind it. There
  are no limits on processor time or memory yet, as the README says; what a
  caller can bound, the README says how.
- **A harness running a command outside rSandBox.** The hooks (`rsandbox
  hook`) wrap a call of the harness's shell tool when they run. A hook that
  fails to start, crashes or times out leaves the command bare, as both
  Claude Code and Codex say of their hooks, and so do the calls a hook is not
  made for. Where a command must never run outside a cell, the harness's
  shell tool is denied and `rsandbox mcp` is the only way to run one. What a
  harness keeps of its tool calls is the harness's own
  ([docs/integrations.md](docs/integrations.md)).
- **Findings that need an attacker who already controls the launcher's own
  process, its binary, or the account that starts it.**
- **Docker, bubblewrap or another tool's behaviour** compared with rSandBox's.

## What is known and not yet proven

Stated here so that a report of it is welcome and a report *about* it is not
surprising:

- The suite has run on two kernels, both in virtual machines: 6.18 in WSL2, on
  x86-64, and 7.0 on GitHub's runners, on x86-64 and, since 0.3.0, on arm64.
  Other kernels and machines have been compiled for, not run. Continuous
  integration runs the whole suite on 7.0 for every push and pull request, and
  every release since 0.2.0 was made only after it passed there.
- **No agent harness was run against `rsandbox mcp` or the hooks.** They
  were tested with a client of rSandBox's own that speaks each revision of
  the Model Context Protocol, and with requests shaped as Claude Code and
  Codex send them. What each harness does with an answer is as its
  documentation says ([docs/integrations.md](docs/integrations.md) names the
  pages and the days they were read). A report from any harness is welcome.
- The network by grant rests on what each kernel's Landlock sees, which was
  measured on those two kernels only ([architecture](docs/architecture.md),
  section 11). A cell with a network grant that reaches a port it was not
  granted, or listens without `--listen`, on any kernel is a vulnerability.
- **The recipes for the host's tools ran on one machine**: x86-64 on kernel
  6.18, with the tools a Kali Linux has ([docs/tools.md](docs/tools.md)). The
  profiles `browser`, `desktop` and `device` carry what those tools needed
  there, and a browser is the largest program a cell has been tested with.
  What was not run is listed in that document; a report from a machine that
  has those tools is welcome, as is one of a tool that will not run in a cell.
- The path that lets the kernel itself close the sockets of a read-only grant
  needs Landlock ABI 9 (Linux 7.1). It is written from the kernel's
  documentation and has not been run on such a kernel. If you have one, please
  run `cargo test` there and report what you see.
- The hiding of the launcher's command line rests on what the kernel tells a
  process about itself: where in its own memory its arguments are
  ([architecture](docs/architecture.md), fact 22). It was run on kernel 6.18
  only.
- The copy of a record to journald rests on what was measured of one journald,
  that of systemd 260: the longest datagram it keeps, when it reads the
  sender's command line, and that it keeps that command line as plain text.
  Another version may behave differently, and a difference would show as a
  line missing its sender, or as arguments in the journal.
- **The gate has run on one machine**: x86-64 on kernel 6.18, in WSL2, with
  `curl`, `pip`, `npm`, Python's `urllib` and the suite's own programs as
  its clients. The
  table of what is not on the public internet is the IANA registries' as
  read on 19 December 2026: a name that resolves to an address outside it is
  reached, as any public address is. What a gate costs was measured with
  the machine loaded ([docs/scale.md](docs/scale.md)). A report from a
  program that will not reach through the gate is welcome.

## Supported versions

There is one line of development: `main`. A fix is committed to `main` first
and is in the next release cut from it. Nothing is backported to an older
release, and there are no branches per release.

| Version | A fix reaches it |
|---|---|
| `main` | when it is committed |
| the latest release (now 0.3.0) | with the next release |
| 0.2.0 and 0.2.1 | never: they are superseded, and 0.3.0 fixes the exposure guard, which missed credentials in them ([changelog](CHANGELOG.md)) |
| 0.1.0 and 0.1.1 | never: they are superseded, and 0.1.1 is yanked on crates.io |

Until that is cut, a fix is had by building `main`:

```console
$ git clone https://github.com/rSandBox/rSandBox
$ cd rSandBox && cargo build --release
```
