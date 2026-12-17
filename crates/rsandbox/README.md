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
network to named TCP ports. Read-only is held by two locks and a call filter,
so that a bug in either would still leave the other.

* The repository, and the README that says what a cell is, what it needs and
  where its limits are: https://github.com/rsh1k/rSandBox
* Static binaries for x86-64 Linux: https://github.com/rsh1k/rSandBox/releases
* Something exploitable goes to
  https://github.com/rsh1k/rSandBox/security/advisories/new, never to a
  public issue.
