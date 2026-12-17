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
| `rsandbox` | 5,610, with 22 unit tests | none: `#![forbid(unsafe_code)]` in every file |
| `rsandbox-sys` | 2,670 hand-written, with 20 unit tests, and 1,380 generated | 97 blocks, each with a `// SAFETY:` comment |
| `tests/cell.rs` | 2,550, 69 tests | none |
| `fuzz/` | 200, two targets | none |

`rsandbox-sys` is the only place a raw Linux call is made. Each public
function wraps exactly one call, says in its documentation what the kernel
does, and carries its justification on the block:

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
sockets are closed, when a stop request becomes final — is in `rsandbox`, where
`unsafe` cannot be written.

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
sources had 89, two blocks on one line having been counted once by hand.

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
7. **No dependency does a job the standard library can do.** Three direct
   dependencies: `libc`, `serde`, `serde_json`. No asynchronous runtime: the
   launcher blocks, as `wait` does.
8. **Generated code is generated from the kernel.** The table of system calls
   is not written by hand (section 4).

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
* Release profile defaults. Built against glibc the binary is 0.9 MB,
  dynamically linked; what each release ships is the static musl binary, its
  symbols stripped by `tools/release.sh`, 869,192 bytes. The release
  workflow builds it with the stable of that day, which the release notes
  name: 0.1.0 with 1.100.1. Two runs of the workflow, on two runners and
  from the commit of 0.1.0, built byte-identical tarballs.
* **The hardening of the binary is the toolchain's, and nothing is set by
  hand.** Read with `readelf` from the static musl binary on 2026-12-17: a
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
to call. Instead every module of the program but `main.rs` is built a second
time by path, so that nothing is copied and nothing can drift; a test fails
when a module of the program is missing there.

| Target | Reads | What must hold |
|---|---|---|
| `parse` | the options of `rsandbox run`, as the arguments with a NUL between them | no input panics the launcher; what is read is a cell that makes sense: a command, the paths that have to be absolute, a limit of at least a second, port lists in order |
| `capacity` | the limits of `rsandbox doctor`, eight bytes each | the tightest first, the one that binds is the first, none says it lets fewer cells through |

On every pull request each target runs for half a minute, so that none can
rot. Every night each runs for fifteen minutes with the address sanitizer
(`.github/workflows/fuzz.yml`), and anything it finds is kept as an artifact
of the run.

    cd fuzz && cargo +nightly fuzz run parse -- -max_total_time=600

A first run by hand on 2026-12-17, with the address sanitizer and the
nightly compiler of the day (1.102.0-nightly), on one machine: `parse` took
312,082 inputs in four minutes and found nothing, and kept 769 inputs worth
keeping as a corpus; `capacity` took 8,832,779 inputs in three minutes and
found nothing. That a fuzzer finds nothing in minutes says little; the
nightly run is where it is meant to add up.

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
