# rSandBox

**rSandBox runs programs and AI-agent tool calls directly on Linux, inside
"cells" that hold only what was explicitly granted.** There is no daemon, no
image and no virtual machine: the Linux kernel confines each cell, and a cell
starts in about three milliseconds. Everything is written in Rust.
Licence: AGPL-3.0-or-later.

**rSandBox is for Linux. It has no features for Windows or macOS, and no
graphical interface.**

```console
$ cargo install --locked rsandbox
$ rsandbox doctor                 # what this kernel allows
$ rsandbox run --ro /usr --ro /etc --ro /bin \
    --tmpfs /tmp --env PATH=/usr/bin:/bin --env HOME=/tmp \
    -- sh -c 'echo hello from a cell'
hello from a cell
```

A cell starts from an empty root and holds what was granted: files, read-only
or writable; a tmpfs; environment variables; and, by grant, the host's
network to named TCP ports or, through a gate, to named domains. Read-only is
held by two locks and a call filter, so that a bug in either would still
leave the other.

For agents, rSandBox also says before a call what it could change and
whether it could leak secrets (`rsandbox plan`), refuses a cell that could
reach confidential data while it holds a way out unless a person approves it
(the exposure guard), applies profiles with rules, keeps a hash-chained
record, and serves any agent harness as an MCP server (`rsandbox mcp`).

**Upgrading from 0.1.x:** a cell that could reach secrets (a path marked
`--confidential`, or a credential store such as `~/.ssh` or a `.env` file)
while it holds the network or a socket is now refused with exit code 3
unless `--approve` is given. Run your command lines through `rsandbox plan`
first.

* The manual: https://rsandbox.github.io
* The repository, and the README that says what a cell is, what it needs and
  where its limits are: https://github.com/rSandBox/rSandBox
* Static binaries for x86-64 Linux: https://github.com/rSandBox/rSandBox/releases
* Something exploitable goes to
  https://github.com/rSandBox/rSandBox/security/advisories/new, never to a
  public issue.
