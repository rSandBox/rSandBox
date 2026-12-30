# Rust in rSandBox

How rSandBox is written in Rust, and what that buys. rSandBox is for Linux and
uses only what the Linux kernel and Rust's standard library provide.

## 1. Why Rust

rSandBox is a security boundary that ordinary users run thousands of times an
hour, so it has to be two things at once: correct about memory and fast to
start. Rust is the only mature language that gives both without a runtime:
no garbage collector to start, no interpreter to load, and whole classes of
bugs that do not compile.

The evidence that memory safety comes from the language and not from care is
now large. Android, with about five million lines of Rust, reports a rollback
rate about four times lower than for C++ and 0.2 memory-safety vulnerabilities
per million lines against about 1,000 ([Google, 2025-11-13](https://blog.google/security/rust-in-android-move-fast-fix-things/)).
The same programme found that what matters is the size and design of the
`unsafe` boundary: a study of early Rust drivers in Linux found 25 bugs, of
which 6 were soundness bugs in the safe-abstraction layer itself
([ATC '24](https://www.usenix.org/publications/loginonline/empirical-study-rust-linux-success-dissatisfaction-and-compromise)).
That is the lesson rSandBox is written by.

## 2. The safety architecture, as built

**Two crates.**

| Crate | Lines | `unsafe` |
|---|---|---|
| `rsandbox` | 27,762, with 178 unit tests | none: `#![forbid(unsafe_code)]` in every file |
| `rsandbox-sys` | 4,286 hand-written, with 29 unit tests, and 3,035 generated | 128 blocks, each with a `// SAFETY:` comment |
| `tests/cell.rs` | 4,826, 99 tests | none |
| `tests/gate.rs` | 1,915, 19 tests: the gate, from the outside | none |
| `tests/mcp.rs`, `tests/hook.rs` | 849 and 458, 17 and 10 tests | none |
| `tests/ready.rs` | 1,281, 21 tests: cells built before the call, through the server | none |
| `tests/client/` | 226: the client of the server that both use | none |
| `tests/tools.rs` | 1,604, 12 tests: the recipes of [tools.md](tools.md), each run in a cell | none |
| `tests/exposure.rs` | 718, 20 tests: the exposure guard, through the binary | none |
| `tests/engagement.rs` | 1,083, 11 tests: rules of engagement, through the binary | none |
| `tests/limits.rs` | 271, 8 tests: memory and processor limits, through the binary | none |
| `tests/sign.rs` | 1,172, 11 tests: the signatures of records and engagements, checked with other tools | none |
| `tests/walls.rs` | 384, 8 tests: `rsandbox plan --probe`, with each wall whole and with locks taken off | none |
| `fuzz/` | 1,443, ten targets | none |

`rsandbox-sys` is the only place a raw Linux call is made. Each public
function wraps one call (four do not, and are named below), says in its
documentation what the kernel does, and carries its justification on the
block:

```rust
/// Whether `name` under `dir` is a link.
pub fn link_at(dir: &impl AsFd, name: &CStr) -> io::Result<bool> {
    // SAFETY: a zeroed `stat` is a valid value for the kernel to overwrite.
    let mut info: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `dir` is an open descriptor, `name` a valid string and `info` a
    // valid, writable struct.
    if unsafe {
        libc::fstatat(
            dir.as_fd().as_raw_fd(),
            name.as_ptr(),
            &mut info,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } < 0
    {
        return Err(last_error());
    }
    Ok(info.st_mode & libc::S_IFMT == libc::S_IFLNK)
}
```

Everything that decides what a cell is — the order of the mounts, which
sockets are closed, when a stop request becomes final, what a record holds and
what a profile's rules say — is in `rsandbox`, where `unsafe` cannot be
written.

**The four blocks the record needed, and why each call is made.** Three are
calls the standard library does not make: `getrandom`, for the cell's id and
for the key of the record; `sethostname`, which names the cell; and `flock`,
which holds the record alone while a line is written. The fourth is the only
function in the crate that is not one call: `hide_command_line`, which makes
the process table and journald say no more of a cell than its title. The
kernel keeps the place of a process's argument strings in its own stack and
reports it to the process itself in `/proc/self/stat`. The function reads
that span, and compares what stands there with what the kernel reports as the
command line, `/proc/self/cmdline`, byte for byte; only when all of it is the
same does it write the title over the first string and null bytes over the
rest, and never a byte past the span. It is the one place a pointer is made
from a number, and the comparison is what makes that sound. It is done once
the options are read, before anything is forked, sent or written, so that
nothing a launcher starts shows more. A unit test runs it in a child process
and reads the child's command line back.

**The six blocks the server needed, and why each call is made.** `rsandbox
mcp` builds no cell in its own process — it has threads, and a cell is built
between `fork` and `exec` — but it starts every cell, and two things have to
be done for a launcher between the fork and its `exec`, where only a few
calls may safely be made:

* `give_descriptor` puts the pipe the cell's line will come on at descriptor
  3 of the launcher-to-be. One call is made, in one block: `dup2`, or, where
  the pipe already sits at that number, `fcntl` to clear the mark that would
  close it at the `exec`.
* `ends_with_this_thread` asks the kernel to end the launcher with `SIGKILL`
  the moment the thread that started it is gone, however that thread went
  (`prctl` with `PR_SET_PDEATHSIG`), and makes sure the thread did not go in
  the moment between the fork and that request: `getpid` is read before the
  fork, and if `getppid` answers another parent afterwards, the launcher
  starts no further. Three calls, three blocks.

Each of the two is registered with the standard library's `pre_exec`, which
is the sixth block: code that runs in the new process before `exec`, where
the other threads of this process are not and no lock may be taken, so each
closure makes its calls and touches nothing else. The standard library of
1.97 has no way to hand a child a descriptor at a number of its own
(`dupfd` is not stable), which is why both are written here and the count
moved with them. With them, a launcher ends with the server however the
server went, killed included, and its cell with it; a test kills the server
with `SIGKILL` and finds none of its cells left.

**The block a cell that waits needed.** A launcher that waits, and the cell it
built, may be gone at the moment they are called, and a write to nobody ends
the process that makes it: the program leaves `SIGPIPE` at its default, as a
command of a pipeline should. `say` writes to a socket with `MSG_NOSIGNAL`, so
that the answer is an error and the server or the launcher goes on, and with
`MSG_DONTWAIT` where the caller must not wait: `send`, one block. That is 127.

**The block the guard against exposure needed.** The guard asks where a path
leads and what is there, and compares that with where credentials are kept.
`open_place` opens the path with `O_PATH`: links are followed, nothing can be
read through the descriptor, and neither a socket nor a device is told of it.
The standard library opens nothing without asking to read or to write, and
some of these places refuse both: `open`, one block. That is 128.

**The fourteen blocks the gate needed, and why each call is made.** The gate
of a cell (`--reach`) listens in the cell's network namespace and connects
from the launcher's, and three things are done there that the standard
library does not. A stream pair of the Unix family whose ends close at
`exec` is the channel the listeners come over: `socketpair`, and the two
descriptors made owned (`pair`, three blocks). A listener is handed over
that pair in a message of its own, by the stage to the launcher, as `sendmsg`
with a control message (`hand_over`: a zeroed message header, the header of
the control message written in the buffer, and the call: three blocks), and
taken there (`take_over`: a zeroed header, `recvmsg`, and the descriptor read
out of the control message: three blocks). A connection is started without
waiting, on a socket made with `SOCK_NONBLOCK`, so that the launcher's one
wait sees to every connection at once (`start_connection`: `socket`,
`connect`, and `close` where it did not start: three blocks;
`why_not_connected`: `getsockopt` for `SO_ERROR`, one block). The address is
put in the form the calls take in three more blocks, which stood in `mod.rs`
before and are counted there no longer: a zeroed `sockaddr_storage`, and its
casting to the record of either version of the internet protocol. One block
more is in `signal.rs`: `poll`, in `wait_with`, which waits for every
descriptor the gate has at once. Fourteen more, then, and the table says
121. `start_connection` is the fourth function in the crate that is not one
call. A unit test hands two listeners over a pair and reads their ports at
the other end; the scenes drive the gate itself, which is where every one of
these calls is made from, with nothing unsafe in it.

**Three blocks for the tests of the locks.** `call_in_i386_getpid` makes
`getpid` by `int 0x80`, the instruction of the 32-bit table, in inline
assembly: no function of the C library makes a call through another table,
and the test that the filter kills such a call needs one made.
`set_attribute` is `setxattr`, which the standard library does not have: the
test that a read-only grant holds a file's extended attributes needs one
set. `truncate_to` is `truncate`, which cuts a file by its path with no
descriptor opened for writing, a change that Landlock has a right of its own
for: the standard library cuts a file only through a descriptor. The
launcher makes none of the three; `rsandbox __check` makes them in a cell.
The table says 125.

**The block that takes root's capabilities.** `drop_capability_bounds` empties
the set of capabilities that an `exec` may take from, one `prctl` with
`PR_CAPBSET_DROP` for each, in one block. Without it a command started by root,
as in a container, had every capability over the namespaces of its own cell.

**The lints that hold it.** Workspace-wide: `unsafe_code = "forbid"`,
`unsafe_op_in_unsafe_fn = "deny"`, `clippy::undocumented_unsafe_blocks = "deny"`,
`unwrap_used = "warn"`, `expect_used = "warn"`; in the crate of raw calls,
`clippy::missing_safety_doc = "deny"`. Continuous integration runs `clippy
-D warnings` in debug and in release, so no `unwrap` or `expect` is in the
launcher: every failure is an `io::Error` with a sentence in it.

**The count is held.** `tools/unsafe-count.py` counts the blocks from the
sources, two on one line as two, and fails continuous integration when the
number in the table above differs. One more block is a decision about where
the boundary is, and is made in the same commit as the number and the reason.
The ratchet found something on its first run: the table said 88 and the
sources had 89, two blocks on one line having been counted once by hand. On
2026-12-17, after the record was built, it found the table four short again,
and on 2026-12-18, after the server was built, six short. This is why the
table said 107. On 2026-12-19, after the gate was built, it said fourteen
more than that, each with its reason: the paragraph above says what they
are for, and the table says how many there are.

## 3. The playbook, as practised

1. **One sentence per failure.** Errors are `io::Error` values made with
   `io::Error::other`, each saying what was tried and why it did not work:
   `there is no '/usr/nothing' on the host, and it cannot be made inside a
   read-only grant`. A caller that is a program gets an exit code; a caller
   that is a model gets the sentence.
2. **Descriptors are owned.** Every open descriptor is an `OwnedFd`; every
   raw call that returns one hands it over at once. Nothing is closed by hand.
3. **The kernel is asked, not assumed.** What kind of file a grant is comes
   from `fstat` on the descriptor the stage holds, never from the path's
   spelling. What a kernel can do comes from `doctor`'s probes.
4. **Fail closed.** A cell that cannot be built is not built; nothing falls
   back to a weaker cell without saying so, and the one case where it does (a
   kernel without Landlock) prints a warning on start.
5. **Before the fork, nothing is left to chance.** The stage releases the
   host's descriptors before `init` exists; the command closes everything but
   the standard streams before it execs.
6. **Locks are tested off.** A debug build can take one lock off through an
   environment variable; a release build cannot, and does not read the
   variable. Each test that needs a lock removed skips itself in release.
7. **No dependency does a job the standard library can do.** Six direct
   dependencies: `libc`, `serde`, `serde_json`, `sha2`, `ed25519-dalek` and
   `zeroize`. A signature is not a page of code, and is not written here:
   `ed25519-dalek` is the library most Rust programs use, checked against the
   vectors of RFC 8032 in a unit test and against OpenSSL in a live one.
   `zeroize`, which it brings, wipes a private key. The keyed digest
   (HMAC) is the standard's construction, a few lines over `sha2`, checked
   against the test vectors of RFC 4231 in a unit test. No JSON-RPC library
   and no library for the Model Context Protocol: the server is one reader of
   lines and one writer over `serde_json`. No library for a profile format (a
   profile is JSON), and no asynchronous runtime: the launcher blocks, as
   `wait` does, and the server's threads are the standard library's, with a
   mutex and a condition variable.
8. **Generated code is generated from the kernel.** The table of system calls
   is not written by hand (section 4).
9. **Content is digested, never kept.** What is given to a cell (its
   arguments, the values of its environment) is never written anywhere by
   rSandBox: the record holds a keyed digest, the process table holds a title,
   and journald is sent nothing until the command line is hidden.
10. **A line is written whole, or not at all.** A record takes each line in
    one `write`, under `flock`, after the digest of the last line has been
    read; nothing is appended after a line that is not one of rSandBox's.
    And a place to write to is opened before anything is built, so that a
    line that cannot be written is known before anything runs.
11. **Fail closed where a person is owed a decision.** A rule that needs a
    person refuses the cell, with exit code 3, rather than asking a harness
    that has no one to ask. `--approve` is a word the caller gives, and the
    record says that it was given.
12. **No cell is built where there is more than one thread.** The server
    waits on cells and reads what they write, so it has threads, and it
    builds nothing itself: every cell is the program's own `run`, started as
    a child process with the grants the server was given, and `doctor` is
    started the same way. There is no path from a thread of the server to the
    code that builds a cell.
13. **What a tool call can change is a list, and it is short.** A call names
    `command`, `time` and `cwd`, and anything else is refused before any cell
    exists; `time` can only be made smaller. The cell is fixed by the
    command line the server was started with, and is read and judged once,
    before the first message: a cell that cannot be built, or that its
    profile does not let run, is refused at the start, with the sentence, and
    nothing is served.
14. **A value is for the cell, and is no message to a model.** What the
    server says of its cell — its instructions, and the description of each
    tool — names the variables of the environment by their keys and never
    their values, as the record digests them.
15. **The end of a stream is what is kept.** A command's output is the
    command's: the answer keeps the last 64 KiB of each stream, where a
    failure says why, and counts the bytes cut. The line about the cell comes
    to the server on a descriptor of its own, so the two never mix.
16. **A hook fails closed.** For a shell call, `rsandbox hook` has three ways
    out: the same call in a cell, a question to a person where the harness
    can be asked, or a sentence that ends the call. Whatever keeps it from
    answering is the third. And it is no boundary: a hook that does not run
    leaves the command bare, and the documents say so
    ([integrations.md](integrations.md)).
17. **A line says what happened, whatever did.** When a cell fails in the
    stage, in `init` or in the command — after the launcher has forked — the
    sentence goes back to the launcher on a pipe of the cell's own, and the
    line of `--result` says `failed`, with it. Until 2026-12-18 the launcher
    could only see the exit code, and wrote `exit` with 125 or 127 as if the
    command had run. Until 2026-12-22 it still did where the cell could not
    be built, for it read the sentence as the moment the command started:
    the two now come each behind a mark of its own.

## 4. The generated table

`tools/syscalls.py` reads the Linux kernel's own headers (6.19 today, from
Debian's `linux-libc-dev`) and holds the list of what a cell may call, by
name. It writes `crates/rsandbox-sys/src/linux/syscalls.rs`: the calls allowed,
as numbers in order, for each of seventeen machines; an enum with one variant
per call that has a rule of its own, and its answer; the machine codes for the
audit header; and the flags that differ by machine. From the same list it
writes [system-calls.md](system-calls.md), so that the document cannot say
another thing than the filter does. With `--check --libc` it compares every
name with the `libc` crate, machine by machine: every number libc has is the
one the kernel's headers have.

To move to a newer kernel: install its headers, run the script, sort the calls
it stops at, run the tests. Until then a cell answers a new call with
`ENOSYS`, as a kernel without it does.

## 5. Cross-compiling, and one lesson

The cell is built and tested on x86-64 and arm64. The rest is compile-checked, for every
Linux target the official Rust toolchain publishes a standard library for.
Rust 1.97.1 publishes 35 of them, Android and OpenHarmony left out, with
`arm-unknown-linux-gnueabihf`, both libcs for
x86-64, i686, aarch64, powerpc64le and riscv64, and no target at all for MIPS,
big-endian ARM, 32-bit RISC-V, m68k or AArch64 ILP32. Those machines have a
kernel table, generated from the kernel's headers, that could not be compiled
here.

The lesson: `cargo clippy` on one machine is not a portability check. The
first run over all 35 targets found one error that x86-64 glibc cannot show:
the request number passed to `ioctl` is an `int` with musl and an `unsigned
long` with glibc, so `libc::SIOCGIFFLAGS` had to be cast to `libc::Ioctl`.
The check is in continuous integration now, over the whole list.

It had to be learned twice. The gate came in a day of changes to the raw
calls, and each was checked on this machine alone; the static binary, which
is what a release ships, was built at the end of the day and did not
compile. The lengths of a message header and of the header of a control
message are of one width with glibc and of another with musl, and eight
lines of the gate's took them for one. Each is a cast to the width of the
place now, which is neither. Every target is checked after each change to a
raw call, and not only when a stage is done.

## 6. Toolchain

* Stable Rust, edition 2024, `rust-version = "1.85"`; built and measured with
  1.97.1 here. Continuous integration, and so every release, builds with the
  stable of that day, which the release notes name: 1.100.1 on 2026-12-17.
* **The oldest Rust the project builds with is checked, not only said.**
  `rust-version = "1.85"` was not true on 2026-12-19: since the record was
  built, four conditions of the kind Rust 1.88 added had been written, one
  in the tests before it and three in the program, and nothing had compiled
  the source with 1.85. They are written as they were before 1.88; the
  workspace and the fuzz crate are compiled with Rust 1.85.0, every target,
  before each stage is committed; and continuous integration installs
  1.85.0 and does the same, so that the next one is found by a machine and
  not by hand.
* `rustfmt`, and `clippy` with `-D warnings`, in both profiles.
* `cargo-deny` (`deny.toml`): licences compatible with AGPL-3.0-or-later only,
  no wildcard dependencies, no unknown sources.
* Release profile defaults. Built against glibc and stripped, the binary is
  1,420,072 bytes, dynamically linked (1,188,608 for 0.1.1); what each
  release ships is the static musl binary, its symbols stripped by
  `tools/release.sh`: 869,192 bytes for
  0.1.0, 877,240 for 0.1.1, 1,290,968 for the source of 2026-12-17, which
  reads JSON (profiles, records) and digests (SHA-256), none of which 0.1.1
  did, 1,524,480 for that of 2026-12-18, which adds the server, with its
  threads, and the hooks, 1,528,576 for that of 2026-12-19, which adds
  the three profiles of the host's tools, and 1,741,568 bytes for that of the
  same day with the gate in it. With thin LTO and one codegen unit
  the source of
  2026-12-17 builds 1,213,144 bytes; the profile was left at the toolchain's
  defaults, and the six per cent were not taken, as nothing was measured of
  what LTO does to the start of a cell. The release
  workflow builds it with the stable of that day, which the release notes
  name: 0.1.0 with 1.100.1. Two runs of the workflow, on two runners and
  from the commit of 0.1.0, built byte-identical tarballs.
* **The hardening of the binary is the toolchain's, and nothing is set by
  hand.** Read with `readelf` from the static musl binary on 2026-12-17,
  again on 2026-12-18, with the server in it, and on 2026-12-19, with the
  profiles of the host's tools in it and once more with the gate, the same: a
  position-independent executable (ELF type `DYN`), a stack that is not
  executable (`GNU_STACK` is `RW`), and a segment made read-only after
  relocation (`GNU_RELRO`). Not there: a stack protector and the checks of
  `_FORTIFY_SOURCE` in the C library that is compiled in, and the marking of
  Intel's control-flow enforcement (CET). The Rust code has the checks of
  its language; the C library is musl's, as the target builds it.

## 7. Fuzzing

The readers of what a caller gives are fuzzed from `fuzz/`, a workspace of
their own: cargo-fuzz needs a nightly compiler for its instrumentation, and
none of it belongs to the build of the program. The program has no library
target, on purpose: a cell is built between `fork` and `exec`, which is sound
only in a process with one thread, so nothing is offered for other programs
to call. The server changes none of that: it has threads, so it starts every
cell as a child process. Instead every module of the program but `main.rs` is
built a second time by path, so that nothing is copied and nothing can
drift; a test fails when a module of the program is missing there.

| Target | Reads | What must hold |
|---|---|---|
| `parse` | the options of `rsandbox run`, as the arguments with a NUL between them | no input panics the launcher; what is read is a cell that makes sense: a command, the paths that have to be absolute, a limit of at least a second, port lists in order |
| `capacity` | the limits of `rsandbox doctor`, eight bytes each | the tightest first, the one that binds is the first, none says it lets fewer cells through |
| `verify` | a record: any bytes, and records seeded with a whole one, a broken line and a cut-off end | no input panics the reader; a record it finds whole has as many lines as the text holds, each naming a cell and following the one before; the digest it says is last is the SHA-256 of the bytes of the last line, and as a witness it is satisfied; a witness that names another digest is never satisfied |
| `profile` | a profile: any bytes, and the eight built-in ones, one with a mistake, one with a rule that denies, one that asks for a person, and one with a mark and rules for exposure | whatever is read as a profile has rules a profile may hold; judged over every posture, every kind of residue and both exposures, its rules decide the same way every time: a cell is denied where a rule for it denies; allowed where a person approved; asked for a person where it is exposed and no rule names exposure, or where a rule asks; and allowed otherwise; every refusal is one sentence that starts with "nothing ran." and names the posture and the reason |
| `mcp` | one message of a client of the server, as any bytes, and lines seeded with a whole request of each revision | no input panics the server's reader; the answer is one message on one line: an error by one of five codes (a version not spoken says which ones are), or a result in the shape of its own revision and no other; a job is answered in the protocol its request was in, and never is `initialize` the newest one; what a launcher is told for a call is the client's command word for word, and none of it where it is cut short |
| `hook` | one request of a harness before a tool call, as any bytes, over four cells (a plain one, one that needs a person, one that denies) and both harnesses | no input panics the hook; the answer is one of three: nothing, where the call is not the shell tool's; the same command wrapped in the grants of the hook, with the shell and nothing else changed; or one sentence, with no line break in it, that ends the call. A cell its profile denies is never answered with a command, and one that needs a person is simply allowed by no harness, and asked of only one that can be asked |
| `gate` | what a caller says with `--reach` and what a cell says to the gate: any bytes, and 75 seeds. The first byte says which reader the rest is for | no input panics the gate's readers; a rule read whole is said as it was spelled and grants what it says and nothing else; an address is on the public internet exactly where tables of the target's own, the IANA registries', say it is, whatever way it is written; a reader that says a request is whole says so of it and of whatever is added after it, and waits for its beginnings, every one of a short head; a request carried as it is goes on with a first line in the form a server takes from one of its own, its fields as they came, and a body read past one way only; `Host` is the place the request asks for |
| `engagement` | rules of engagement: any bytes, and a whole file, the least one, and one of IPv6 | no input panics the reader; what is read is written again as an engagement; what a file puts out of scope is refused as a name, as a name under it, and as an address in each of its forms, and no name reaches it; a `--reach` of a name that it holds whole is allowed at the gate; an address is judged the same in each form; one that is not open allows nothing |
| `bus` | one message from the systemd user manager, as any bytes, and seeded with an answer to the launcher's call, an error, and the answer to `Hello` | no input panics the reader, which refuses a message over 1 MiB or nested deeper than 64 before it reads it; a message it reads has a kind, a serial and a body no longer than it said; the launcher's own call for a scope, read back, is the call that was written |
| `tls` | the first bytes of a tunnel opened by name, as any bytes, and seeded with a hello that names a server, one cut across records, one that names none, and one with many extensions | no input panics the reader, which holds at most 64 KiB; a name it reads is one the gate's rules could name, in lower case; once it has decided, more bytes after the same ones do not change its answer |

Each built-in profile is a seed of the `profile` target, as its file holds
it, and a test of the fuzz crate fails when a profile ships without its seed
or with one that is not its file.

On every pull request each target runs for half a minute, so that none can
rot. Every night each runs for fifteen minutes with the address sanitizer
(`.github/workflows/fuzz.yml`), and anything it finds is kept as an artifact
of the run.

    cd fuzz && cargo +nightly fuzz run parse -- -max_total_time=600

A first run by hand on 2026-12-17, with the address sanitizer and the
nightly compiler of the day (1.102.0-nightly), on one machine: `parse` took
312,082 inputs in four minutes and found nothing, and kept 769 inputs worth
keeping as a corpus; `capacity` took 8,832,779 inputs in three minutes and
found nothing. After the record and the profiles were built, with a corpus to
start from and ninety seconds a target, with the address sanitizer as
cargo-fuzz runs it by default, the two new targets took 3,195,625 inputs
(`profile`) and 2,649,540 (`verify`) and found nothing. Then `parse` found
something in its first 76 seconds and `profile` in its first 25, and both
were owed to that day's own changes. A result file that was not absolute
failed a check written when it had to be absolute (the option takes a path
from where the launcher stands now): the check was what was stale, and it
says what the option says. A rule's reason ending in a space did not stand
whole in the refusal, because the sentence trimmed it: the reason is trimmed
where the profile is read, and said as it stands. Each input is a seed now.
The run after, the same evening and the same way: `capacity` took 5,340,974
inputs, `profile` 3,252,134, `verify` 2,262,234 and `parse` 37,727, and none
found anything.

The first run of the two newest targets, on 2026-12-18, found something in
their first seconds, and each find is kept as a seed. One was the server's:
a `server/discover` request that carried none of the newest revision's
`_meta` was answered with `ttlMs` and `cacheScope`, fields of that revision
alone, where the server's rule is a result in the shape of the protocol the
message was in. The method is served to a client of the newest revision only
now, and a test says so. The other finds were the oracles' own, which is the
fuzzer at work on the check as much as on the code: the server's oracle read
the revision off the answer's text, which never holds it; the hook's asserted
that a harness which can be asked is always asked, which is false of a cell
that needs no person; it allowed for no `--time`, which a call's own timeout
adds; and it took the word "allows" in Codex's sentence of refusal for an
allowance. A target is run over its seeds before it is let loose now
(`-runs=0`). The run after, the same way, took 1,512,656 inputs on `mcp`
and 2,615,368 on `hook`, in ninety seconds each, and none of the six found
anything.

The seventh target, `gate`, came with the gate on 2026-12-19. Its tables of
what is not on the public internet are written again in the target, from the
IANA registries, and not shared with the gate. A first run by hand took
77,859 inputs in six minutes and found nothing in the gate, and two faults
in the oracle's own tables, where a prefix had been typed wrong twice. When
the head of a request came to be read whole, with its fields, the fuzzer
stopped three times in its first seconds, each time on a claim of the
oracle's that was not true: that the head it reads is the tail of the bytes
it was given, where its first line is shorter by the address taken out; and
that a first line ends within 128 bytes, where a path may be as long as the
head. A fourth went down sixty thousand inputs into a later run: that no
`://` is in the first line carried to the server, where a query is the
program's own and may hold an address. A fifth was the gate's own, found in
a corpus of the first runs of the day: a rule written as an address of the
fourth version with a full stop at the end was read as a name, since an
address is read without the stop and a name with one; said as the record
says it, it read back as an address. Such an address is that address now,
in a rule as in a request. Each is a seed now. One input was
called slow: the oracle looked at every beginning of a head that is read
whole, to see that the gate waits for it, and under the sanitizer that
grows with the square of the head (a head of 8 KiB takes a second). It is
the oracle's own doing, and not the gate's: it looks at every beginning of
a short head now, one in sixty-five of a long one, and the last four.
The last run before the stage was committed took 371,182 inputs in seven minutes under the sanitizer, 881 a second on a machine that was carrying the work of another, with no input slower than a second, and found nothing; the corpus it grew, 3,279 units, is kept from run to run.
That a fuzzer finds nothing in minutes says little; the nightly run is where
it is meant to add up.

Not fuzzed yet: the kernel's answers, which come from `/proc` and the calls
themselves. The readers of those are small, and are unit-tested against the
shapes the kernel writes.

## 8. What is not done yet

* No formal verification of anything. The filter's generated program is
  checked by interpreting it instruction by instruction in a unit test.
* No sanitiser run of the launcher itself: it forks and changes namespaces
  before most of its work, which is outside what Miri runs.
* `cargo-deny` is run by hand before a release, not in continuous
  integration, and nothing checks the dependencies against a database of
  known vulnerabilities.
* The gate reads requests and not answers: a request sent for another place
  before the answer to the one before it came moves the connection there,
  and that answer is lost. Nothing sound can come of the two
  ([architecture](architecture.md), section 6).

## 9. Sources

* [Google: Rust in Android](https://blog.google/security/rust-in-android-move-fast-fix-things/);
  [the ATC '24 study of Rust in Linux](https://www.usenix.org/publications/loginonline/empirical-study-rust-linux-success-dissatisfaction-and-compromise);
  [the Rustonomicon on `Send` and `Sync`](https://doc.rust-lang.org/nomicon/send-and-sync.html).
* [Rust platform support](https://doc.rust-lang.org/rustc/platform-support.html);
  [the libc crate](https://crates.io/crates/libc);
  [musl's differences from glibc](https://wiki.musl-libc.org/functional-differences-from-glibc.html).
* [cargo-deny](https://github.com/EmbarkStudios/cargo-deny);
  [cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz);
  [Rust-for-Linux coding guidelines](https://docs.kernel.org/rust/coding-guidelines.html),
  for the rule of one abstraction crate.
