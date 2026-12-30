# Contributing to rSandBox

rSandBox is a security boundary that people run thousands of times an hour,
and it is for Linux: it has no features for Windows or macOS, and no graphical
interface, and neither is wanted. A cell that allows one thing more than its
grants said is worse than a cell that refuses to start. That shapes what review
here cares about.

## Setup

You need Linux, Rust on the stable channel (see `rust-toolchain.toml`), and
Python 3 if you want to regenerate the table of system calls or pack a
release. The cell tests
need a kernel that lets an ordinary user create a user namespace; where the
host does not, they say so and skip, and `rsandbox doctor` says why. The tests
of the network by grant need Landlock ABI version 6 as well, and say why they
return where there is none. The tests of the host's tools (`tests/tools.rs`)
run each recipe where the tool is on the host and say why they return where
it is not; with `RSANDBOX_REQUIRE_TOOLS=1` a tool that is missing fails the
run, so set it on a machine known to have them.

```console
$ cargo build
$ cargo test                      # the same suite CI runs, in debug
$ cargo test --release
$ cargo fmt --all --check
$ cargo clippy --locked --all-targets -- -D warnings
$ cargo clippy --locked --release --all-targets -- -D warnings
$ rustup toolchain install 1.85.0 --profile minimal --no-self-update
$ cargo +1.85.0 check --locked --all-targets             # the oldest Rust the project builds with
$ cargo +1.85.0 check --locked --manifest-path fuzz/Cargo.toml --all-targets
$ cargo test --locked --manifest-path fuzz/Cargo.toml   # the fuzz crate builds the program by path
$ python3 -I tools/unsafe-count.py                      # the count of `unsafe` blocks is held
```

Those are the commands CI runs, so a green run on your machine means a green
one there. To be sure the suite passes one test at a time as well as all at
once, as CI also checks: `cargo test -- --test-threads=1`. With
`RSANDBOX_REQUIRE_CELLS=1` in the environment, as in CI, a host that cannot
run cells fails the run instead of the tests returning.

To fuzz by hand, the nightly toolchain and cargo-fuzz are needed, and only
for that ([rust.md](docs/rust.md), section 7):

```console
$ cd fuzz && cargo +nightly fuzz run parse -- -max_total_time=600
```

On Windows, run all of this in WSL2; that is how the first cells were built.

## Invariants that are load-bearing

A few things here look like ordinary code and are not. Changing one without
noticing is the main way to break a cell quietly. Each one was learned from a
bug, and most have a test that fails if it is broken; [architecture.md](docs/architecture.md#11-kernel-facts-the-design-relies-on)
says what the kernel does in each case.

**Two locks, and they have to agree.** Read-only is held by the mounts and by
Landlock, independently. A new kind of grant has to say how each lock holds it,
and the test has to take each lock off in turn. Where the kernel lets only one
of them do the job, the grant says so, as a device granted `--ro` does, and is
refused where that one lock is missing.

**The network is held by two together, and by neither alone.** Landlock holds
a port in `bind` and in `connect`; the filter closes what goes around that:
a send with the flag of Fast Open (which starts a connection without
`connect`), `listen` on a socket that was never bound, and every socket family
but four, netlink included. Each of those was measured to be a way past the
other lock. So a cell shares the host's network only where both are on, and a
change to either has to be measured against the gap in the other:
[architecture.md](docs/architecture.md#11-kernel-facts-the-design-relies-on),
facts 11 to 15. A filter cannot read a port or the header of a message; keep
to what it can see, which is the arguments of the call.

**A right the Landlock ruleset does not name is restricted nowhere.** Adding a
right to "what a writable place may do" means adding it to the ruleset, or it
becomes allowed in read-only places too. This is why making a socket file or a
named pipe is in the ruleset.

**Grants are pinned, after the mount namespace is entered.** Name by name, no
link followed, and held by descriptor until they are attached. A path opened
before the namespace belongs to the old one, and the kernel refuses to mount
from it. Anything that moves this ordering breaks every cell.

**Mounts go parents first, and nothing is stacked over a closing mount.** One
place holds one mount. The kernel will not let a file go that a mount sits on:
a mount over a socket rSandBox has just closed makes the helper file busy and
the cell unbuildable.

**Landlock rules follow the file, not its name.** A device or a socket the
cell already holds under one path is held under every path to it. Anything that
grants one by itself has to check what the cell already has.

**The kernel does not apply a read-only mount to a device file or a named
pipe.** If a change lets one of those be granted in a new way, measure it
before you trust it, in a cell, with the mount lock alone taken off.

**`init` stays hidden, and the command does not.** The cell's first process is
marked not dumpable so that nothing in the cell can look at it; the mark is
inherited, so the command sets it back before it execs.

**A lock can be taken off only in a debug build.** `RSANDBOX_TEST_UNLOCK` is
read under `cfg(debug_assertions)` and nowhere else. A release binary must have
no way to open a lock.

**`unsafe` lives in one crate.** `rsandbox-sys` is the only place a raw Linux
call is made: one call per function, with the three exceptions that
[docs/rust.md](docs/rust.md) names, and a `// SAFETY:` line on every block.
Every other file carries `#![forbid(unsafe_code)]`; CI refuses an `unwrap` or
an `expect`.

**It fails closed, and says why.** A cell that cannot be built is not built,
and the error is one sentence a person or a model can act on. No silent
fallback to a weaker cell; the one warning there is (a kernel without Landlock)
is printed where the caller reads it. A profile's rule that needs a person
refuses the cell with exit code 3 the same way: the launcher never asks,
because a harness has no one to ask.

**What is given to a cell is never kept as text.** The arguments and the
values of the environment go into the record as keyed digests and nowhere
else, and the launcher writes over its own command line once it has read its
options, before anything is forked, written or sent to journald. Anything
new that prints, writes or sends something of the command line comes after
that, or does not exist. `--send-journal` refuses the cell where the command
line could not be hidden, and that is on purpose: journald keeps a sender's
command line for good.

**A record takes a line whole, under its lock, or not at all.** The digest of
the line before is read under `flock` when the line is written, so that
launchers that end together chain one after the other; the file is looked at
before anything is built, so that a file that is no record is refused before
anything runs; and nothing is ever appended after a line that is not one of
rSandBox's. The place a line goes to is opened before the cell is built, and
whatever goes wrong after that is written into the line: a caller that asked
for a line must get one, whatever happened.

**The posture is read from the grants, as the cell will see them.**
`rsandbox plan` and a profile's rules read what `Plan::resolve` resolved, the
same grants the cell is built from, and look at no link. A new kind of grant,
or a new way for a cell to leave something behind, has to be read there too;
otherwise `plan` says less than the cell can do, and a rule lets through what
it should have asked a person about.

**A profile is what its file says.** Each built-in profile is a JSON file in
`crates/rsandbox/profiles/`, read as any file of a profile is; a unit test
reads each back and holds it to what a profile may hold
(`every_built_in_profile_reads_and_grants_no_more_than_it_says`). A copy of
each is a seed of the `profile` target in `fuzz/corpus/profile/`, and a test
of the fuzz crate fails when a profile ships without its seed, or with one
that is not its file. What a tool of the host was found to need goes into the
file, where a reader of the profile sees it
([docs/tools.md](docs/tools.md)).

**The server's cell is its command line.** `rsandbox mcp` reads its grants
once, before the first message, and starts every cell from them:
`rsandbox run <the server's grants> [--time t] [--cwd d] --result 3 --
<the command>`. A tool call names `command`, `time` and `cwd`, and nothing
else (`run_args`); `time` can only be made smaller. Anything else that a
call can change is a widening of the cell: it does not go in, and a test
says so (`nothing_a_call_names_widens_the_cell`).

**No cell is built where there is more than one thread.** A cell is built
between `fork` and `exec`, which is sound only in a process with one thread.
The server has threads, so it builds nothing itself: it starts each cell as
a child process, tied to the thread that started it
(`sys::ends_with_this_thread`) and given the pipe its line comes on
(`sys::give_descriptor`). Both run code between the fork and the `exec`,
where no lock may be taken and nothing may be allocated; anything new there
makes its calls and touches nothing else.

**The server says no value.** Its instructions and its tool descriptions
name each grant, and each variable of the environment, by key. Anything new
that describes the cell to a client comes after that rule, and a test reads
what it says (`the_tools_and_the_instructions_say_the_cell_and_no_more`).

**Each revision of the protocol gets its own shape, and no other.** A
request that carries the newest revision's version in `params._meta` is
answered with `resultType` and the rest that revision adds; any other
request is answered as the earlier revisions are, where `server/discover`
is no method and none of those fields stand. A change to either is a change
to a test (`two_protocols_are_served` in `mcp.rs`), and the `mcp` fuzz target
checks the shape of every answer against the revision of its request.

**A hook is no boundary, and fails closed.** For a call of the shell tool,
`rsandbox hook` has three ways out: the same call in a cell, a question to a
person where the harness can be asked, or a sentence that ends the call
(exit 2). Whatever keeps it from answering is the third. Never add a path
that exits 0 without an answer for such a call, and never one that lets a
cell its profile needs a person for run where nobody can be asked. A harness
that does not run the hook runs the command bare, which is why the server is
the boundary and the hook is not; say so wherever the hook is documented.

**A failure after the fork is news.** The launcher cannot see why a cell
failed in the stage, in `init` or at the exec of the command. The sentence
goes back over the pipe the launcher made (`fail(news, code, message)`), and
the line of `--result` says `failed` with it. A new failure point after the
fork calls `fail`: an `eprintln!` and an exit code alone report a command
that never ran as one that did.

**The list of system calls is generated.** Do not edit
`crates/rsandbox-sys/src/linux/syscalls.rs` or `docs/system-calls.md` by
hand; the header of `tools/syscalls.py` says how to write both from the
kernel's headers, and how to compare them with the `libc` crate. A call that
is moved onto the list needs a reason, a program that fails without it, and a
test that runs that program.

**Every document says it is for Linux.** A change that adds something for
another system, or a graphical interface, is not a change to rSandBox.

## Testing a change

* **A test should fail if the change is reverted.** Several bugs here were
  found by tests that passed without exercising anything. Check yours by
  reverting.
* **A test that returns early is a test that passed without testing.** The
  tests of the network by grant asked the doctor's report whether the kernel
  could hold a network grant, by looking for one spelling of the text while
  another was printed; the answer was always no, and for two releases they
  returned without running, on every kernel. Read the report as JSON
  (`doctor_report()` in `tests/cell.rs`), make the reason for returning a
  sentence that is printed, and run with `RSANDBOX_REQUIRE_CELLS=1` so that
  what cannot run fails.
* **To break a cell at one step, or kill its launcher there**: in a debug
  build, `RSANDBOX_TEST_FAIL=<step>` stops the cell before that step, and
  `RSANDBOX_TEST_HOLD=<step>` with `RSANDBOX_TEST_HOLD_FILE=PATH` holds it
  there until the file exists. `rsandbox __points` lists the steps. The
  matrices in `tests/cell.rs` cover every step; a new step belongs in them.
* **To look at a cell from within**, add a check to `rsandbox __check` in
  `crates/rsandbox/src/check.rs` and call it from a test in
  `crates/rsandbox/tests/cell.rs`. A check prints what it saw and fails when a
  refusal came only because a path was missing.
* **If your change touches what a cell may do**, take each lock off in a test:
  `.unlocking(&[MOUNTS])`, `[LANDLOCK]`, `[SECCOMP]`. Those tests skip
  themselves in a release build. Not with a network grant: neither lock holds
  the network on its own, so the cell is then not built, and a test shows
  that instead.
* **If your change touches a raw call**, `cargo clippy` on one machine is not
  a portability check. The request number of `ioctl`, for one, is an `int`
  with musl and an `unsigned long` with glibc. CI compiles every Linux target
  the Rust toolchain publishes for desktops and servers; run
  `cargo check --locked --all-targets --target <target>` yourself for any
  you suspect.
* **The server and the hooks** are tested from `tests/mcp.rs` and
  `tests/hook.rs`: a `Client` that drives the server over pipes, in either
  revision of the protocol, and `hooked()`, which feeds a hook one request
  and reads its exit, its output and its error. A change to what the server
  answers is a change to a test there. A change to the protocol, or to what
  a harness sends, is read in the specification or on the vendor's page
  first, and the page and the day go into
  [docs/integrations.md](docs/integrations.md).
* **The host's tools** are tested from `tests/tools.rs`: each recipe of
  [docs/tools.md](docs/tools.md) is run in a cell as that document writes it,
  through `Cell::profile(name, dir)`, and `tool(what, names)` finds a tool by
  any of its names or says that it is missing. A change to a recipe is a
  change to its test and to the document, whose console blocks are run as
  written before a release. A tool that will not run in a cell is a finding
  for that document, not a reason to widen a profile.
* **If your change could cost time**, measure it. A cell starts in about
  three milliseconds and the documents say so with numbers; a change that
  makes that slower needs a reason, and a new number.
* **If your change reads what a caller gives** — the options, a message of
  a client of the server, a request of a harness, or the text of a file —
  fuzz it: a target in `fuzz/fuzz_targets/` that feeds it bytes and
  asserts what must hold of the result. A new module of the program is added
  to `fuzz/src/lib.rs` in the same commit; a test fails there if it is not.
  The seeds of a target go in `fuzz/corpus/<target>/`, and a new target is
  run over its seeds before it is let loose:

  ```console
  $ cd fuzz && cargo +nightly fuzz run NAME /var/tmp/corpus/NAME corpus/NAME -- -runs=0
  ```

  An oracle is code too, and the fuzzer checks it: the first run of the
  server's target found its oracle reading the revision off the answer's
  text, which never holds it. Whatever a run finds is kept as a seed.
* **If your change adds an `unsafe` block**, `tools/unsafe-count.py` fails
  until the number in [docs/rust.md](docs/rust.md) moves with it. That is on
  purpose: the number is where the boundary is, and the reason belongs next
  to it.

## What is welcome

The [roadmap](docs/roadmap.md) has the order of work. Beyond it, the most
valuable things right now:

* **The suite run on other kernels and machines.** It has run on two kernels,
  both in virtual machines: 6.18 in WSL2, on x86-64, and 7.0 on GitHub's
  runners, on x86-64 and arm64. A report of what passed and what did not, with `rsandbox doctor`
  output and `uname -a`, is worth a great deal, and so is a fix that comes
  with it.
* **A report from a kernel with Landlock ABI 9 or later** (Linux 7.1 and
  later), where the kernel closes sockets by itself. That path is written from
  the kernel's documentation and has not been run on such a kernel.
* **A cell with a network grant reaching past its ports**, on any kernel: that
  is a security issue and belongs in [SECURITY.md](SECURITY.md). The network
  is held against what was measured on two kernels; another kernel may let
  something else past Landlock, as Fast Open does on 6.18.
* **A report from an agent harness** that ran against `rsandbox mcp` or a
  hook: Claude Code, Codex, Gemini CLI, or any other with a client of the
  Model Context Protocol. None was run here, and [docs/integrations.md](docs/integrations.md)
  says, for each, what its page promises and what was not tried.
* **A report from a machine that has the tools this one had not**: xdotool
  and scrot, a GPU's render node, a camera, an ALSA control, Playwright or
  Puppeteer, or an npm the system's places keep.
  [docs/tools.md](docs/tools.md) lists what was not run; run
  `RSANDBOX_REQUIRE_TOOLS=1 cargo test --test tools` there and report what
  passed, with `rsandbox doctor` output and `uname -a`.
* **Packaging**, and an AppArmor profile for the systems that want one before
  they let a program create a user namespace.

Not welcome, because the owner has ruled them out: features for Windows or
macOS; a graphical interface; telemetry, tracking or advertising of any kind;
a daemon, an image or a virtual machine; a dependency where the standard
library will do; anything that makes a cell slower without a measured reason.

## Pull requests

- One concern per pull request. Tests with the change, not after it.
- Prose in this codebase carries reasoning, not decoration. If you change
  behaviour a comment explains, change the comment.
- Say what you did not do and why. A stated gap is worth more than a silent one.
- Update the document that made a claim your change alters. The README and
  `docs/architecture.md` state what a cell does; a pull request that changes
  what a cell does and not the sentence describing it is incomplete.

The template for pull requests asks for these.

## Reporting a bug

Open an issue with the template: the command line you ran, `rsandbox doctor`
output, `uname -a`, what happened and what you expected. If a cell let a
command do what its grants did not allow, that is a security issue and belongs
in [SECURITY.md](SECURITY.md), not in a public issue.

## Releases

A release is a tag on a commit of `main` that CI has passed. The release
workflow ([`.github/workflows/release.yml`](.github/workflows/release.yml))
builds the binary from that tag, never on a developer's machine, and
publishes both crates to crates.io from the same tag. A GitHub release and a
crates.io version are therefore always the same code.

1. Set the version in `Cargo.toml`: one line, which both crates take, and
   `rsandbox --version` prints. The dependency of `rsandbox` on
   `rsandbox-sys` names the same version beside its path. Write the section
   of [CHANGELOG.md](CHANGELOG.md) under the heading `## X.Y.Z`. The workflow
   takes the release notes from under that heading, and refuses a tag that
   names another version. Commit, push, and let CI pass.
2. Tag the commit and push the tag:

   ```console
   $ git tag -a vX.Y.Z -m "rSandBox X.Y.Z"
   $ git push origin vX.Y.Z
   ```

   The workflow builds the static x86-64 binary against musl, runs the whole
   suite on the file it packs, packs it with the README, the licence and the
   notices of third-party code (`tools/release.sh`, `tools/licences.py`),
   attests it, and publishes the GitHub release. A second job then packs
   both crates, builds what it packed, and publishes `rsandbox-sys` and then
   `rsandbox` to crates.io. A crate whose version is on crates.io already is
   passed over, so a run that failed halfway can be run again ("Re-run
   failed jobs").
3. Check what was published: the tarball and `SHA256SUMS` are on the release
   page, the notes read right, the attestation verifies, both crates are on
   crates.io, and the crate installs:

   ```console
   $ gh attestation verify rsandbox-X.Y.Z-x86_64-unknown-linux-musl.tar.gz -R rSandBox/rSandBox
   $ cargo install --locked rsandbox
   ```

**No token for crates.io is kept anywhere.** Publishing uses crates.io
Trusted Publishing. On crates.io, each crate's settings trust the repository
`rSandBox/rSandBox`, the workflow `release.yml` and the GitHub environment
`crates-io`. The job proves which run it is with the run's OpenID Connect
token, gets a crates.io token for that job only, and the token is revoked
when the job ends. A crate added to the workspace needs the same trusted
publisher set on crates.io, by an owner of the crate, before its first
release.

A version on crates.io can be yanked, never removed or replaced. Yanking
stops new projects from resolving to it; a project whose `Cargo.lock`
already names it keeps it. An owner of the crate yanks from a machine logged
in with `cargo login`, and `--undo` reverses it:

```console
$ cargo yank --version X.Y.Z rsandbox
$ cargo yank --version X.Y.Z rsandbox-sys
```

To rehearse without publishing, start the workflow by hand (Actions, "Run
workflow"). The same run does everything but publish: it builds, tests,
packs and attests the binary and leaves the tarball as an artifact of the
run, and it packs both crates and builds what it packed.

Both workflows name each action by the commit its version was at when it was
written, never by a tag, which can be moved to other code. To update one,
change the commit and the version beside it together, and let CI and a
rehearsal say it works.

Two runs of the workflow, on two runners and from one commit (the rehearsal
and the release of 0.1.0), built byte-identical tarballs. The workflow fixes
what it can: the stripping, and a tarball with no time, owner or order of the
machine. The compiler is the stable of the day, which the release notes name;
the same commit, built while the same stable is current, gives the same
bytes.

## Licence

rSandBox is AGPL-3.0-or-later. By contributing you agree that your
contribution is under the same terms, as [NOTICE](NOTICE) says. Every source
file carries the SPDX lines; add them to a new one.
