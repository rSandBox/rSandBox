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
| `rsandbox` | 10,556, with 50 unit tests | none: `#![forbid(unsafe_code)]` in every file |
| `rsandbox-sys` | 2,908 hand-written, with 21 unit tests, and 1,377 generated | 107 blocks, each with a `// SAFETY:` comment |
| `tests/cell.rs` | 3,764, 81 tests | none |
| `tests/mcp.rs`, `tests/hook.rs` | 901 and 458, 15 and 10 tests | none |
| `tests/tools.rs` | 1,149, 10 tests: the recipes of [tools.md](tools.md), each run in a cell | none |
| `fuzz/` | 624, six targets | none |

`rsandbox-sys` is the only place a raw Linux call is made. Each public
function wraps one call (three do not, and are named below), says in its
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
table says 107, and the two paragraphs above say what the ten are for.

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
7. **No dependency does a job the standard library can do.** Four direct
   dependencies: `libc`, `serde`, `serde_json` and `sha2`. The keyed digest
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
    command had run.

## 4. The generated table

`tools/syscalls.py` reads the Linux kernel's own header for a tag (6.18 today)
and writes `crates/rsandbox-sys/src/linux/syscalls.rs`: an enum with one
variant per call, the table of numbers for each of thirteen machines,
twenty-three machine codes for the audit header, the numbers the kernel gives
to no call, the highest call, and the flags that differ by machine. A unit
test cross-checks the table against the `libc` crate on the machine it runs
on; they agree except for one known difference on m68k.

To move to a newer kernel: change the tag in the script, run it, run the tests.
A kernel newer than the table has calls the filter does not know; it answers
them `ENOSYS`, so a cell cannot make them.

## 5. Cross-compiling, and one lesson

The cell is built and tested on x86-64. The rest is compile-checked, for every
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

## 6. Toolchain

* Stable Rust, edition 2024, `rust-version = "1.85"`; built and measured with
  1.97.1 here. Continuous integration, and so every release, builds with the
  stable of that day, which the release notes name: 1.100.1 on 2026-12-17.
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
  threads, and the hooks, and 1,528,576 for that of 2026-12-19, which adds
  the three profiles of the host's tools. With thin LTO and one codegen unit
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
  profiles of the host's tools in it, the same: a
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
| `profile` | a profile: any bytes, and the six built-in ones, one with a mistake, one with a rule that denies and one that asks for a person | whatever is read as a profile has rules a profile may hold; judged over every posture and every kind of residue, its rules decide the same way every time: a cell is denied where a rule for it denies, asked for a person where one asks and nobody approved, and allowed otherwise; every refusal is one sentence that starts with "nothing ran." and names the posture and the reason |
| `mcp` | one message of a client of the server, as any bytes, and lines seeded with a whole request of each revision | no input panics the server's reader; the answer is one message on one line: an error by one of five codes (a version not spoken says which ones are), or a result in the shape of its own revision and no other; a job is answered in the protocol its request was in, and never is `initialize` the newest one |
| `hook` | one request of a harness before a tool call, as any bytes, over four cells (a plain one, one that needs a person, one that denies) and both harnesses | no input panics the hook; the answer is one of three: nothing, where the call is not the shell tool's; the same command wrapped in the grants of the hook, with the shell and nothing else changed; or one sentence, with no line break in it, that ends the call. A cell its profile denies is never answered with a command, and one that needs a person is simply allowed by no harness, and asked of only one that can be asked |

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
