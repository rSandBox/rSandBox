# Threat model: what a cell contains, and when to use a VM

This page is for anyone deciding whether an rSandBox cell is enough for a
piece of work: an agent's tool calls, a scanner, a proof of concept, a
package from a registry, a hostile file, a malware sample. It says what a
cell holds against, what it does not, and when to put the cell inside a
virtual machine or use a VM instead.

The short version: **a cell stops scope mistakes and records what happened.
It does not stop an exploit of the Linux kernel.** Code that may carry a
kernel exploit needs a VM around the cell.

## What a cell is made of

A cell is a process tree that runs on the host's own kernel, in its own
user, mount, PID, IPC and UTS namespaces, a network namespace of its own
unless it shares the host's network, and cgroup and time namespaces where
the kernel has them. It starts
from an empty root and holds only what was granted. Three locks enforce the
grants, each on its own: read-only mounts, Landlock, and a seccomp filter.
The command runs with no capabilities, with `no_new_privs` set, and in a
session of its own. Network access is off unless granted, by port or, through
the gate, by name. Memory and processor time can be limited with cgroup v2.
Every cell can leave a line in a hash-chained record, written by the
launcher from outside the cell.
[architecture.md](architecture.md) describes each step.

## What a cell holds against

These are the failures a cell is built to stop. Each is tested from the
outside, by running a real cell (`crates/rsandbox/tests/`).

| What the code in the cell tries | What stops it |
|---|---|
| Read a file it was not granted (an SSH key, a cloud credential, another project) | It is not in the cell's root; Landlock refuses it as well |
| Change a file it may only read | The read-only mount, and Landlock. The mount alone holds a file's mode, owner, times and extended attributes, for which Landlock has no rule, and a read-only grant inside a writable one, which Landlock cannot make stricter than the one it is in |
| Reach a host or port it was not granted | A network namespace of its own; with `--reach`, the gate allows only the names and ranges its rules give |
| Reach a private address, the loopback or a cloud metadata service through a granted public name | The gate refuses an address in those ranges unless the range itself is granted |
| Reach the host's loopback or a cloud metadata service by writing its IPv4 address as IPv6 (`::ffff:169.254.169.254`, `64:ff9b::a9fe:a9fe`) under a grant of IPv6, as `[::/0]` | Such an address is judged as the IPv4 address it carries, and needs a rule for that |
| Test what nobody authorized: a target out of scope, after the end, or a stranger's machine that a name in scope now points at | With `--engagement`, the launcher before the cell runs, and the gate at each connection |
| Change the engagement it is held to | A cell with a writable grant that reaches the file, or a link on the way to it, is refused |
| Open a tunnel to a granted name, then ask the same server for another service | The gate checks that the TLS hello names the server the tunnel was opened to |
| Learn a hidden name, or leak data, by looking up a name no rule covers | The gate refuses such a name without looking it up |
| See or signal the host's processes | A PID namespace of its own |
| Live on after its command, or leave processes behind | Every process ends when the cell's `init` or its launcher ends |
| Use all of the host's memory or processor time | `--memory` and `--cpus`; `--time` for wall-clock time |
| Type a command into the shell that started it (`TIOCSTI`, `TIOCLINUX`) | The filter refuses both requests on any descriptor |
| Mount, change root, make a namespace, load kernel code, use `io_uring`, `bpf`, `userfaultfd`, `perf_event_open` or the keyring | These calls are not on the list of the filter; the command has no capabilities to use them anyway |
| Use a system call that rSandBox does not know, because the kernel is newer | The filter lets only the calls on [its list](system-calls.md) through; any other answers as if the kernel had none |
| Read or change another process of its cell as a debugger does | The filter refuses it unless `--calls debug` or the profile `build` opens it; processes outside the cell are out of reach either way |
| Gain privileges through a setuid program | `no_new_privs` |
| Change what the record says about it | The record is written by the launcher, outside the cell, and `rsandbox verify` finds a line that was changed |
| Have a cell run what was allowed before and is not now, because the server had it ready | What a call may do is decided when it is made, of what is on the host then; a cell that was built of anything else is ended with nothing run in it |
| Find what an earlier call left in its cell | A cell runs one command and ends with it, whenever it was built |
| Widen its own grants through an agent harness | The grants come from the command line or a profile; a tool call may only narrow them |

## What a cell does not hold against

* **An exploit of the Linux kernel.** The cell shares the host's kernel. A
  memory-safety bug in kernel code the cell can reach is a full escape, and
  user namespaces make more kernel code reachable: one vendor measured 8 of
  40 kernel operations reachable from an unprivileged container without a
  user namespace and 27 of 40 with one
  ([Edera](https://edera.dev/stories/user-namespaces-are-not-a-security-boundary)).
  rSandBox shrinks that surface (no capability for the command, no new
  namespaces, and only the system calls on a list, without `io_uring` or
  `bpf`), but it cannot remove it.
* **Hardware side channels.** Cache timing and similar attacks work across
  every software boundary, and across VMs too.
* **Evasion.** Code in a cell can tell that it is in one: it sees the host's
  kernel version and processor, the seccomp field in `/proc/self/status`,
  and the user namespace's ID maps. A sample that hides its behaviour when
  watched will hide it in a cell.
* **What is inside TLS.** The gate reads the server name in the TLS hello,
  not the encrypted request after it. A server that serves several names
  can be asked for another one inside the encryption (domain fronting).
* **Small leaks through what was granted.** A label under a granted domain
  goes into a DNS lookup: a channel of some tens of bytes per lookup to
  whoever answers for that domain. Timing channels are out of scope.
* **What you grant on purpose.** A writable grant can be written. A port
  granted with `--net` is reachable. A socket or device granted by itself
  works.

## When a cell is enough, and when to use a VM

| Workload | Use | Why |
|---|---|---|
| Agent tool calls, builds and tests, scanners, userland proofs of concept against a lab target, installing and importing a package, reproducing a crash, static analysis of hostile files | A cell alone | The realistic failures are scope and egress mistakes. The cell and the gate stop them, and the record shows what happened |
| Native programs of unknown origin, proofs of concept with compiled dependencies, offensive agents on a workstation that holds sensitive data | A cell inside a VM | Defence in depth: the VM stops a kernel escape; the cell stops scope mistakes and keeps the record |
| Live Linux malware, kernel privilege-escalation exploits, kernel fuzzing, evasive or self-spreading samples | A VM with an isolated network, with rSandBox inside it for policy and the record | A kernel exploit is plausible. A guest kernel and clock also make evasion harder |
| Windows or macOS samples | A Windows or macOS analysis VM (for example CAPE or Joe Sandbox) | A different operating system |
| The most capable offensive agents, probing their own boundaries | A VM, a network firewall and live monitoring, with rSandBox as the inner layer | Current models break container boundaries in benchmarks ([SandboxEscapeBench](https://arxiv.org/html/2603.02277)); evaluators layer their controls ([AISI](https://www.aisi.gov.uk/blog/building-a-more-secure-environment-for-evaluating-dangerous-capabilities)) |

rSandBox builds no VM of its own ([roadmap](roadmap.md#set-aside)): run it
inside one you have.

## Trying the walls first

What this page says of a cell rests on what the kernel of the machine does,
and kernels differ. Before you run something hostile, let the cell you mean to
use be built and tried, with nothing hostile in it yet:

```sh
rsandbox plan --probe --ro /usr --ro /etc
```

It exits `1` and names the wall if one does not hold. Run it again after a
kernel update. It tries known ways out; it cannot show that the kernel has no
bug ([what is tried](architecture.md#the-walls-tried)).

## Running rSandBox inside a VM

Any Linux VM works: QEMU or KVM, Firecracker, a cloud instance, or WSL2.
rSandBox needs the same things inside the guest as on a host: Linux 5.13 or
later (6.12 for `--reach`) and unprivileged user namespaces
(`rsandbox doctor` checks both).

1. Start from a snapshot you can roll back to, and roll back after each
   sample.
2. Give the VM no network, or a network that reaches only your lab. The
   cell's grants then decide what each command reaches inside that.
3. Write the record (`--record`) to a place you copy out of the VM after
   each run, and keep the digest of its last line and the public key
   (`rsandbox public-key`) outside the VM. `rsandbox verify FILE --public-key
   KEY --expect-last DIGEST` then shows that the copy is whole, and that it is
   what that launcher wrote. What takes over the VM has the private key too:
   the digest is what it cannot take back.

Each line of the record says how the cell was held, so a reader can tell a
run in a VM from one on bare metal without taking anyone's word for it:

* `isolation`: `cell`, this program's namespaces, locks and filter on the
  machine's own kernel;
* `host.kernel` and `host.architecture`: the kernel the cell shared;
* `host.hypervisor`: the hypervisor the machine runs under, where the
  processor or the firmware says so (`kvm`, `qemu`, `vmware`, `microsoft`,
  `xen`, `wsl` and others); empty on bare metal;
* `host.container`: `docker` or `podman`, where the launcher ran in one;
* `host.filter`: the SHA-256 of the seccomp filter the command ran under.

A hypervisor that hides itself is not detected, so a missing `hypervisor`
does not prove bare metal.

## The AppArmor profile

On Ubuntu 24.04 and later, only programs with an AppArmor profile may
create user namespaces. Ubuntu added this restriction to keep the kernel
code that user namespaces reach away from programs without privileges.
`rsandbox apparmor` prints a profile that lets rSandBox create them, so
loading it reopens that kernel surface for rSandBox. That is acceptable
because the command a cell runs has no capabilities, cannot create another
namespace, and runs with `no_new_privs`. A build with debug assertions can
take its locks off for tests, so it prints no profile.

## Responsible use

rSandBox runs code; it does not decide whether running it is allowed. Test
only systems you own or are authorized to test, and keep the evidence that
you were. `--engagement FILE` holds every cell to a file that says who
authorized the work, until when, and what is in scope and out of it
([rules of engagement](architecture.md#rules-of-engagement)), and the record
shows what each cell reached and under which file. What that does not do:

* **It cannot tell that the file is true.** Whoever writes it can name
  anyone. The record's digest shows which file a cell was held to. Where the
  one who authorizes the work signs the file (`rsandbox engagement sign`) and
  gives you their public key by a way you trust, `--engagement-key` refuses
  every cell under a file that is not the one they signed.
* **It holds only cells that are given it.** Whoever starts cells can start
  one without. Put it in the configuration of the harness, where the agent
  cannot change it.
* **It names machines, not what is on them.** An address in scope may serve
  other people's sites too, and a request inside TLS may ask for one of them
  (domain fronting, above).
* **It trusts the clock of the machine.** Whoever can set that can move the
  end.

To report a weakness in rSandBox itself, see [SECURITY.md](../SECURITY.md).
