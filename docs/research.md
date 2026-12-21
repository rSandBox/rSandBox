# Research notes

What was read and measured before and while rSandBox was built. Each
statement is labelled:

* **measured**: our own count or timing, with its method.
* **verified**: a primary source was opened and read (16 December 2026).
* **reported**: found in a secondary source; a lead.

rSandBox is for Linux. Section 5 records what other systems offer only to
explain why a cell is a Linux design; no feature for them is planned.

The first plan of the project was an operating system derived from FreeBSD. It
is kept, superseded, under [history/2026-12-16-freebsd-phone/](history/2026-12-16-freebsd-phone/README.md).

## 1. The problem with containers for agents

An agent harness that runs a thousand tool calls an hour needs each call to be
confined, and needs to start ten times a second. A container runtime gives it:

* a daemon that holds root on the host and manages every container;
* an image to build, pull and keep up to date;
* a start-up that its own users measure in the tens to hundreds of
  milliseconds.

**reported** [Sandlock](https://arxiv.org/html/2605.26298v1) (May 2026) measured
about 6 ms to start its own sandbox against about 300 ms for rootless Docker,
200 ms for gVisor, 100 ms for Firecracker and 30 ms for firejail and bubblewrap.
The authors call their evaluation preliminary: one workstation, the median of
20 runs. We did not measure Docker.

**measured** here, on one machine (WSL2, kernel 6.18, release build, median of
300 runs): a cell starts in 2.82 ms with one grant and 3.15 ms with a system, a
writable directory, a tmpfs and a process limit; bubblewrap in 3.06 to 3.44 ms;
`unshare -U -r` in 0.90 ms; a program directly in 0.28 ms.

## 2. What Linux gives an unprivileged process

All **verified** against the kernel's documentation or source, or measured.

| Mechanism | What it gives | Since |
|---|---|---|
| User namespaces | Everything below, without privileges; a map of one user | 3.8 |
| Mount namespaces, bind mounts, `pivot_root` | An empty root with chosen paths in it | long ago |
| `mount_setattr` | Locking a whole tree read-only in one call | 5.12 |
| Landlock | Filesystem rights a process can add to itself and never lift: 1 (5.13), `REFER` (5.19), `TRUNCATE` (6.2), TCP (6.7), `IOCTL_DEV` (6.10), abstract sockets and signals scoped (6.12), pathname Unix sockets (7.1, ABI 9), more in 7.2 to 7.4 | 5.13 |
| seccomp filters | Refusing system calls by number, irreversible with `no_new_privs` | 3.5 |
| `RLIMIT_NPROC` per user namespace | A process limit that is the cell's own | 5.14 |
| cgroup v2 delegation | Processor time and memory, where the user has a delegated subtree | — |

What they cannot do, which shaped the design (each measured here or read in
the source; [architecture](architecture.md#11-kernel-facts-the-design-relies-on)):
a read-only mount does not apply to device files and named pipes; pathname
Unix sockets can be reached from a read-only directory until ABI 9; Landlock
rules follow the inode; the kernel's audit log cannot be written from a user
namespace.

## 3. Sandboxing tools that exist

| Tool | How it confines | What rSandBox adds |
|---|---|---|
| **[bubblewrap](https://github.com/containers/bubblewrap)** (**verified**: LGPL-2.1; "low-level unprivileged sandboxing tool used by Flatpak"; user namespaces, seccomp, `PR_SET_NO_NEW_PRIVS`; its setuid fallback "has been removed") | Namespaces and bind mounts, by a long argument list | A second lock by default (Landlock) and a call filter; one rule each for devices and sockets; a cell that ends with its launcher and leaves nothing behind; a table of calls generated from the kernel's headers for every machine |
| **systemd** (**verified**: `PrivateUsers=`, `NoNewPrivileges=`, `ProtectSystem=strict`, `SystemCallFilter=`, `RestrictNamespaces=`) | The same mechanisms, per service | No service manager: any process can start a cell for one command |
| **[Flatpak](https://docs.flatpak.org/en/latest/sandbox-permissions.html)** (**verified**: default deny, `--socket`, `--device`, `--share`, `--filesystem`) | bubblewrap, with permissions for desktop applications | Nothing for the desktop: no graphical interface, no session |
| **[MXC](https://github.com/microsoft/mxc)** (**verified**: MIT licence; on Linux its process container uses bubblewrap; on Windows an AppContainer, on macOS Seatbelt) | Policy-driven containment for AI agents, as a library with one interface across systems | Linux only, and deliberately so: mechanisms that exist on one system only, used to the full |
| **[Anthropic sandbox-runtime](https://github.com/anthropic-experimental/sandbox-runtime)** (**verified**: bubblewrap with network-namespace isolation and seccomp on Linux; "by default, write access is denied everywhere"; violations on stderr) | A sandbox for one agent's commands | Governance by construction (section 6): the grant list as the policy, the blast radius and the record |
| **[NVIDIA OpenShell](https://github.com/NVIDIA/OpenShell)** (**verified**: "each agent runs in an isolated sandbox"; telemetry limited to counts) | Agents in sandboxes | The same, and no telemetry at all |
| **[Sandlock](https://arxiv.org/html/2605.26298v1)** (**reported**: static kernel-enforced policy, a narrow supervisor, reversible filesystem effects) | Research prototype, closest in spirit | The reversibility read from the grants without a supervisor; devices and sockets governed |
| **NIST SP 800-190** (**verified**: recommends host mandatory access control; says seccomp profiles "constrain the system-level capabilities containers are allocated at runtime"; does not mention Landlock) | Guidance for containers | Unprivileged, per command, with Landlock |

Not examined in detail here, and so not characterised: nsjail, Firejail,
Docker's own sandboxes for agents, and the sandboxes of individual agent
products other than those named.

## 4. Prior art on agent-oriented systems

Kept from the first research pass; labels as marked there.

* **[AgentsOS](https://arxiv.org/abs/2612.15688)** (2026-12-09), "A Bare-Metal Rust OS Kernel for Multi-Agent Systems". **verified** Agents are first-class kernel objects; long-lived agents and transient activities coordinate through a kernel-wide subscription index; runtime-composed environments bind a task's memory regions and callable interfaces without a restart. It reports 10,000 agents in 643 MB with 9.5 to 10.6 times less CPU than a Linux asyncio VM. rSandBox takes from it the idea that an agent is a subject with declared bounds. It rejects splicing agent-generated code into natively trusted execution: agent-written code runs in a cell or not at all.
* **[AIOS](https://arxiv.org/abs/2403.16971)** (Rutgers, COLM 2025) separates an LLM kernel into scheduling, context, memory, storage and access management. It is a Python library.
* **[AgentKernel](https://arxiv.org/abs/2609.29647)** (2026-08-29): in-process governance can be bypassed, so agents need "mandatory, non-bypassable services for identity, input mediation, memory governance, and execution control". **reported**
* **[Red Hat](https://developers.redhat.com/articles/2026/07/23/why-your-ai-agent-needs-two-sandboxes-benchmark-data)** (2026-07-23): only a microVM together with an egress filter stopped both data exfiltration and container escape in their benchmark. **reported** A cell has no network unless it is granted, and a grant is a port, not an address: an egress filter by address or by name is designed, not built.
* **[Kernel-level evidence](https://arxiv.org/abs/2609.28915)** (2026-09-24): system-call traces identify agents and are best combined with agent logs. **reported** This is the cell record of [agents.md](agents.md#5-the-cell-record).
* **[SandboxEscapeBench](https://arxiv.org/abs/2603.02277v3)** (2026-03-01): "when vulnerabilities are added, LLMs are able to identify and exploit them". **reported**

What these ask for, and what rSandBox has or plans:

1. Irreversible restriction for every helper an agent spawns: every process of a cell inherits the locks.
2. Capability-scoped access: the grants.
3. A disposable context: the cell.
4. Network control per context: by port (`--net`, `--listen`, `--udp`); by
   address and by name is designed (roadmap, phase 2).
5. Limits on time and memory: on wall-clock time, `--time`, built; on memory
   and processor time, not yet (roadmap, phase 5).
6. A kernel-level record correlated with agent logs: the record is built
   (roadmap, phase 1), with keyed digests in place of content, and a program's
   own log lines are joined to it by the cell's id, `RSANDBOX_CELL`.
7. Snapshot and rollback: what a cell could change is read from its grants
   (`rsandbox plan`, built); undo from a copy is designed (roadmap, phase 1).
8. Identity below the agent's own process: the cell is the leaf of the delegation; the check is designed (roadmap, phase 3).
9. A small memory-safe trusted base: one crate of raw calls, about 2,900
   hand-written lines, every `unsafe` justified in place.
10. One way in for every harness, whatever the model: a server of the Model
    Context Protocol on the standard streams, and a hook where a harness has
    one (`rsandbox mcp`, `rsandbox hook`; built,
    [integrations](integrations.md)). The page of each vendor was opened and
    read on 2026-12-17 and 2026-12-18, and what it says of its own hooks is
    that they are no enforcement boundary; none of the harnesses was run.

## 5. Other systems

rSandBox has no features for Windows or macOS. The mechanisms there were read
only to see whether a cell could be the same design on them, and it could not;
that is recorded so that nobody expects it.

* **Windows** (**verified**): the Chromium sandbox is user-mode only and uses a
  restricted token, a job object, the desktop object and integrity levels, with
  AppContainer and LPAC; AppContainer needs `PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES`
  (Windows 8 and later); nested jobs arrived in Windows 8; Windows Sandbox is
  hypervisor-based and ships with Pro, Enterprise and Education editions only.
* **macOS** (**verified**): `sandbox-exec` is marked deprecated (its manual
  page dates from 2017) and is what Anthropic's sandbox-runtime and Codex use
  on macOS; an application distributed through the App Store must enable App
  Sandbox; notarization needs the Hardened Runtime; Endpoint Security is a
  system-extension framework.

None of them offers an unprivileged process the three independent enforcements
a cell uses, with nothing installed.

## 6. The idea that is rSandBox's own

**Governance by construction.** A cell's grant list is enforced by the kernel
and is, at once, the policy, the blast radius and the record of what was
allowed.

* Sandboxing tools (bubblewrap, Flatpak, systemd, MXC) confine; they do not
  govern. Their configuration is the policy, but nothing reads it back as
  "what could this have changed" or "what was it allowed".
* Governance tools, the author's among them, record and decide; they must
  trust that the executor did what the verdict said. veritrail's README says
  so of itself: execution sandboxing belongs at "a different layer than
  provenance".
* rSandBox makes the two the same object. Because the kernel enforces the
  list, the posture of a cell (nothing to undo, file-reversible, has residue)
  follows from the list before the command runs, and the record of the cell is
  the list itself. [agents.md](agents.md) sets out the design; only the
  enforcement is built.

We found no tool that derives governance facts from kernel-enforced grants in
this way. That is a statement about what we read, not a proof that none exists.

## 7. Lessons from the author's agent-governance tools

Read on 16 December 2026 in the READMEs of
[agent-governance](https://github.com/rsh1k/agent-governance) and its tools (all Apache-2.0).

| Tool | What it does | What rSandBox takes |
|---|---|---|
| revoco | Plans the rollback before an action, proves the rollback works, and undoes a compromised grant's whole subtree; 91 inverse specifications across 8 surfaces | Reversibility as an input to authorization, computed here from the grants |
| retie | A terminal coding agent that gates on consequence: "a sandboxed, network-cut shell is reversible so it runs without prompting" | The sandbox whose two locks that sentence can rest on |
| mcp-gate | A policy firewall for MCP tool calls: allow, deny, require approval, redact on the wire; a hash-chained audit log | Each call run in the cell the verdict describes |
| veritrail | Ed25519 attenuating delegation chains back to a named human; a hash-chained ledger; detectors for eight of the ten OWASP ASI risks | The signed delegation whose leaf is a cell; the model for the cell record |
| mnemosyne | A firewall for what an agent remembers: provenance gives a trust tier | Not rSandBox's half; an agent's memory is outside its cells |
| irredux | Routes actions by how hard they are to undo, not by how hard they look | The posture, as a routing input |

One statement of theirs is quoted in [agents.md](agents.md) because it bounds
the design: a hash chain does not detect the truncation of the newest entries;
anchor the latest hash elsewhere.

From the first research pass, the author's earlier notes on an agent platform
of theirs (not re-examined on 16 December): an agent is a declaration, not a
prompt; every interface passes through one gate; refuse rather than warn;
delegation is the intersection of the declarations above it. Each is a rule of
[agents.md](agents.md).

## 8. Sources

* [Sandlock](https://arxiv.org/html/2605.26298v1);
  [bubblewrap](https://github.com/containers/bubblewrap);
  [Flatpak sandbox permissions](https://docs.flatpak.org/en/latest/sandbox-permissions.html);
  [MXC](https://github.com/microsoft/mxc) and
  [its announcement](https://blogs.windows.com/windowsdeveloper/2026/10/07/microsoft-execution-containers-policy-driven-containment-for-ai-agents/);
  [Anthropic sandbox-runtime](https://github.com/anthropic-experimental/sandbox-runtime);
  [NVIDIA OpenShell](https://github.com/NVIDIA/OpenShell);
  [systemd.exec](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html);
  [SP 800-190](https://csrc.nist.gov/pubs/sp/800/190/final).
* [Landlock](https://docs.kernel.org/userspace-api/landlock.html) and its
  [ABI history](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/log/include/uapi/linux/landlock.h);
  [seccomp filter](https://www.kernel.org/doc/Documentation/prctl/seccomp_filter.txt);
  [user_namespaces(7)](https://man7.org/linux/man-pages/man7/user_namespaces.7.html);
  [mount_namespaces(7)](https://man7.org/linux/man-pages/man7/mount_namespaces.7.html);
  [mount(2)](https://man7.org/linux/man-pages/man2/mount.2.html);
  [mount_setattr(2)](https://man7.org/linux/man-pages/man2/mount_setattr.2.html);
  [cgroup v2](https://docs.kernel.org/admin-guide/cgroup-v2.html);
  [the per-namespace process limit](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/commit/?id=9b624988221b7cb259da77dd67ef0ee4d6b56d12).
* Ubuntu's restriction: [the announcement](https://ubuntu.com/blog/ubuntu-23-10-restricted-unprivileged-user-namespaces),
  [the specification](https://discourse.ubuntu.com/t/spec-unprivileged-user-namespace-restrictions-via-apparmor-in-ubuntu-23-10/37626),
  [Qualys on bypasses](https://www.qualys.com/2025/three-bypasses-of-Ubuntu-unprivileged-user-namespace-restrictions.txt),
  [LWN](https://lwn.net/Articles/1015649/).
* Other systems: [Chromium sandbox](https://chromium.googlesource.com/chromium/src/+/HEAD/docs/design/sandbox.md);
  [AppContainer attribute](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-updateprocthreadattribute);
  [job objects](https://learn.microsoft.com/en-us/windows/win32/procthread/job-objects);
  [Windows Sandbox](https://learn.microsoft.com/en-us/windows/security/application-security/application-isolation/windows-sandbox/);
  [`sandbox-exec`](https://keith.github.io/xcode-man-pages/sandbox-exec.1.html);
  [App Sandbox](https://developer.apple.com/documentation/security/app-sandbox);
  [Hardened Runtime](https://developer.apple.com/documentation/xcode/configuring-the-hardened-runtime);
  [Endpoint Security](https://developer.apple.com/documentation/endpointsecurity).
* AgentsOS, AIOS, AgentKernel, Red Hat, kernel-level evidence, SandboxEscapeBench:
  linked in section 4.
* [agent-governance](https://github.com/rsh1k/agent-governance), [revoco](https://github.com/rsh1k/revoco),
  [veritrail](https://github.com/rsh1k/veritrail), [mcp-gate](https://github.com/rsh1k/mcp-gate),
  [retie](https://github.com/rsh1k/retie), [mnemosyne](https://github.com/rsh1k/mnemosyne),
  [irredux](https://github.com/rsh1k/irredux).
