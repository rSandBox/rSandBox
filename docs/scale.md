# Scale: how many cells, how fast, at what cost

The owner asked for a tool that can hold millions of agents at once. This
document says what was measured, on one machine, and what follows from it.
rSandBox is for Linux; the kernel's limits are the subject.

Everything here was measured on 2026-12-17, with a release build, on one
machine: WSL2, kernel 6.18.33.2, four processors of a 12th-generation Core
i5-1235U, 7.9 GB of memory. It is a virtual machine on a laptop, and it is
one machine: the numbers say what is possible and what to measure elsewhere,
not what yours will do. `rsandbox doctor` gives yours.

## 1. What one cell costs

A cell is four tasks and one namespace of each kind, and nothing that stays:

| | |
|---|---|
| tasks | 4: the launcher, the stage, the cell's `init`, the command |
| namespaces | one each of user, mount, PID, IPC, UTS, cgroup and time; and of network, where the cell has a network of its own |
| time to build, alone | 2 to 3 ms (median of 40 runs: 2 ms; [architecture](architecture.md#9-what-was-measured): 2.82 ms over 300) |
| processor time, a cell that runs `sleep` | about 7 ms, over its four processes from start to end |
| memory, a cell that runs `sleep` | about 0.8 MiB: 0.25 MiB the four processes, the rest the kernel's (namespaces, mounts, kernel stacks, page tables) |

The memory was read as the drop in the kernel's available memory while
1,024 cells that ran `sleep` were up, three times: 787 to 846 KiB a cell. The
proportional set size of their 4,096 processes was 252 KiB a cell. A real
command costs what the command costs; nothing above depends on it.

What a cell adds to the host's own tools — a compiler, a package manager, a
browser, a screen of Xvfb's — is measured in [tools.md](tools.md), under
"What a cell costs them": no more than the few milliseconds of the building.

**What a gate adds**, measured on 2026-12-19 with a release build on the same
machine, nine rounds interleaved so that the differences are what
count: a cell of `true` takes 4.4 to 4.9 ms to build, with a gate and without one: the gate adds at most 0.35 ms, within what two rounds differ; one fetch of 64 MiB runs at 1.5 to 1.7 GiB/s through the gate, where a cell sharing the network does 2.8 to 3.1 and the host itself 3.6 to 4.1; 300 small requests one after another take 0.45 ms each through the gate and 0.23 to 0.25 ms in a cell sharing the network: the gate adds a fifth of a millisecond. A gate holds two
descriptors of the launcher for each connection open and at most 256
connections at once, with two for its listeners: a cell that reaches through
one can cost its launcher 514 descriptors beyond its own.

## 2. How many cells a machine holds

The kernel publishes a limit for each thing a cell takes, and `rsandbox doctor`
reads them and does the arithmetic. On this machine:

| Limit | Value | One cell takes | Cells it lets exist |
|---|---|---|---|
| `cgroup pids.max` | 9,518 | 4 tasks | **2,379** |
| `RLIMIT_NPROC` | 31,727 | 4 tasks | 7,931 |
| `kernel.threads-max` | 63,455 | 4 tasks | 15,863 |
| `user.max_user_namespaces`, and each of the other seven | 31,727 | 1 namespace | 31,727 |
| `kernel.pid_max` | 4,194,304 | 4 tasks | 1,048,576 |

The limit that binds is the first: about 2,400 cells at once.

Three things in that table are worth knowing before planning with it.

* **The kernel's own default is generous, and is never what binds.** Every
  namespace quota is set to half the task limit (`kernel/fork.c`,
  `fork_init`), and a cell takes four tasks against one namespace, so tasks
  run out about eight times before namespaces do. The first estimate made
  here, from `threads-max` alone, was 15,800 cells. It was wrong by six.
* **A cgroup's limit is usually what binds, and it is not the kernel's.** The
  task limit of a cgroup counts every task below it, so the smallest
  `pids.max` from the root of the hierarchy down to the process is the
  ceiling. Here it is the scope of PID 1, at 15 per cent of `threads-max`.
  On a machine with systemd the ceiling is usually in the cgroup of the
  user's session or of the user's service, and it is the administrator's to
  raise (`TasksMax=`). `rsandbox doctor` reads whichever is smallest along
  the way, and names it.
* **A million cells on one machine is not a thing to plan for.** `pid_max`
  stops at 4,194,304, four tasks a cell makes a million, and the memory for
  a million sleeping cells would be 800 GB. Agents do not need it (section 4).

A cell refused because a limit is reached says which kind, in a sentence, and
points at `rsandbox doctor`: the task limit when the kernel answers `EAGAIN`
to a fork, the namespace quota when it answers `ENOSPC` to `unshare`. The
second was read in the kernel's source and not reached for real here: the
quota of this machine is 31,727 namespaces.

**Where rSandBox runs in a user namespace another program made** (a harness's
own sandbox, section 5), the limits of the namespaces around it apply as well
and cannot be read from inside. `rsandbox doctor` says so, and what it can
read it still reports.

## 3. Many cells at once

Method: one process starts the cells back to back with `posix_spawn`, each
running `sleep 1` with `--result` on its own file; the lines give when each
cell was up and how long it waited. Two rounds, on a quiet machine.

| Cells asked for | Launchers started in | The last cell was up | Cells built a second | A cell waited to be built: p50, p99 | Processor a cell | Ended well |
|---|---|---|---|---|---|---|
| 64 | 0.09 to 0.15 s | 0.13 to 0.21 s after the first | 310 to 480 | 37 to 40 ms, 100 to 140 ms | 8 to 13 ms | 64 |
| 256 | 0.41 to 0.59 s | 0.51 to 0.77 s | 330 to 500 | 100 to 190 ms, 250 to 440 ms | 8 to 11 ms | 256 |
| 1,024 | 2.35 to 2.68 s | 2.93 to 3.40 s | 300 to 350 | 670 to 845 ms, 1.35 to 1.48 s | 10 to 12 ms | 1,024 |

How to read it:

* **One thread asking is the harness's own limit.** It started about 400 to
  500 launchers a second, and the machine kept up: at 64 and 256 the last
  cell was up within 0.2 s of the last launcher; at 1,024 the last cell
  waited 0.6 s more. So four processors here build at least 350 to 500 cells
  a second, and the figure is a floor, not a ceiling.
* **A cell in a burst waits its turn.** Alone it is built in 2 ms; in a burst
  of 1,024 the median waits 0.7 s. The wait is the queue for the processors,
  and it is what `build_ms` in the line about the cell reports, so a
  scheduler can see it.
* **Nothing is left behind.** After 1,344 cells in the suite's own run of
  this, no directory of an anchor, no mount in the caller's table and no
  process of a cell remains.
* **The same day, on the same machine, other runs came out several times
  worse**: once with the virtual machine busy just after a restart, and once
  with the cells asked for by a shell loop, which starts them faster than it
  can count. The released 0.1.1 binary and the new build were then no
  different from each other, run back to back. A number here is from the run
  described; measure the machine that will do the work, when it is doing it.

The suite runs the same burst on every kernel it runs on, with fewer cells
where the machine allows fewer (`many_cells_run_at_once`).

## 4. What a fleet of agents needs

Agents think between tool calls. Take a million agents, each making one tool
call every 30 seconds, each call running two seconds in a cell:

* cells alive at once: 1,000,000 × 2 s ÷ 30 s = **about 67,000**;
* cells started a second: 1,000,000 ÷ 30 s = **about 33,000**.

On machines like the one measured, which hold 2,400 cells and build 400 a
second:

* to hold the cells alive: 67,000 ÷ 2,400 = **28 machines**;
* to build them: 33,000 ÷ 400 = **82 machines**;
* and then whatever the commands themselves compute.

So about a hundred ordinary machines for a million agents at that pace, and
the building is what costs, not the holding. Two things follow.

* **A machine's number for cells a second is not in `rsandbox doctor`**, and
  cannot be: it is the processors. What the doctor gives is the ceiling on
  cells alive; `--result` gives the rest, per call, and a scheduler should
  read `build_ms` to see whether its machines are queueing.
* **Every call should carry `--time`.** A call that hangs holds its cell,
  its four tasks and its memory for good; with a limit it holds them for the
  limit, and the line says `time-limit`.

rSandBox does not pool cells. A cell is one call, with the grants of that
call; a cell shared between calls would share its grants. There is no daemon
to keep warm, and nothing to start up: the launcher is the cell.

## 5. Inside another sandbox

An agent harness often runs its tools inside a sandbox of its own, or would
like to turn that sandbox off and let rSandBox do the confining. Measured
with bubblewrap, which takes every namespace a cell takes and more:

| | on the host | inside bubblewrap, every namespace |
|---|---|---|
| a cell built, alone (median of 40) | 2 ms | 2 ms |
| 64 cells at once, all ended | 147 ms after the first | 158 ms after the first |
| `--time 1` against `sleep 30` | `124` | `124` |
| the command's exit code | passed on | passed on |
| `rsandbox doctor` | the limit that binds is `cgroup pids.max`, 2,379 cells | says it runs in a user namespace another program made; the limit it can read is `RLIMIT_NPROC`, 7,931 cells |

So a cell costs the same to build inside another sandbox, and works the same.
The difference is in the capacity: from inside, the limits of the outer
sandbox cannot be read (bubblewrap did not mount `/sys/fs/cgroup`), and the
number given is the kernel's, not the outer sandbox's. The outer limit
applies all the same.

The same inside a plain `unshare -Ur` shell: a user namespace and nothing
else, the cgroup limit still in view, and a cell that runs.

**Not measured here: a harness with its own sandbox switched off.** No agent
harness is installed on this machine (Codex, Claude Code and Gemini CLI were
looked for). What the vendors say of their own hooks and sandboxes is in
[the roadmap](roadmap.md) and in [integrations.md](integrations.md); what a
call through `rsandbox mcp` costs is in
[architecture](architecture.md#9-what-was-measured); a browser or another
tool of the host in a cell is the plan's fourth step, done as far as this
machine's tools go in [tools.md](tools.md). A harness running in one is to be
measured with the harness.

## 6. What was not measured

* Bare metal, other processors, other kernels than 6.18 and 7.0 in virtual
  machines.
* A machine where systemd's limits, and not the kernel's, decide the
  ceiling: the cgroup fact was read from the hierarchy of WSL2.
* The memory of cells that do work.
* Cells started by many threads at once: one thread asked here.
* The namespace quota reached for real.
* The gate on an idle machine, with names that resolve somewhere beyond
  the loopback, and with many cells reaching at once.
* Many cells asked through the server at once: its cost was measured one
  call at a time.
* The host's tools on another machine, and those this one has not
  ([tools.md](tools.md) says which): what a browser costs in a cell was
  measured on one browser of each of two, here.
