# Direction: does rSandBox need BSD?

Decision record, 2026-12-20. Written after an independent review of the
code, the plan and the experiments in this workspace. It answers three
questions the owner asked:

1. Does the project need a BSD, or should the sandbox work *like* a BSD?
2. Should the architecture or the plan change?
3. What would make it excellent, fast and secure for AI agents, and
   different from what exists?

The [roadmap](roadmap.md) has narrowed since: on 30 December 2026 the project
took one speciality, and the microVM tier, Cedar and the rest of phases 3 to 6
of this page were set aside. This page stays as the record of the decision.

Every number below is labelled **measured** (run here, method given),
**verified** (read in a primary source) or **reported** (secondary source).

---

## 1. The answer in one page

**No literal BSD. Build BSD's ideas in Rust, on top of the cell.**

A real BSD kernel is C, so it breaks "everything in Rust". It would also need
KVM, so it is a virtual machine either way. And the agents' world is Linux.
Models write GNU flags. The binaries they install (manylinux wheels,
Playwright's browsers, npm's prebuilt modules) are built for Linux. A BSD
guest would make agents fail more often. The security gain people expect from
"BSD on top" comes from the virtual-machine boundary, not from BSD. A Linux
guest gets the same boundary and runs every tool unchanged.

What BSD gets right is its design: jails, unveil, pledge, Capsicum, ZFS
snapshots, DTrace and a small coherent base system. Each of those maps onto
something rSandBox has or can build (section 4). That is the recommendation:
**rSandBox becomes an agent OS that works like a BSD, built in Rust on Linux.**

**The architecture keeps the cell and adds three layers above it:**

- an **effects plane** where every call's writes are a transaction (diff,
  commit, roll back, fork), and the network edge holds the secrets;
- **isolation tiers** chosen per call by risk: Landlock only, the cell, or a
  microVM run *inside* a cell for untrusted code;
- a **policy and evidence plane** that decides before a call runs and signs
  what happened after it.

**The plan changes in order.** First close the two gaps the review found
(no memory limit, a seccomp filter that allows by default). Then build what
no product I found combines (section 5).

---

## 2. What the review found in the current code

| Check | Result | How |
|---|---|---|
| Builds and tests | **Pass**: 262 tests, 0 failures, release build in 19 s | **measured**: `cargo test --locked` on kernel 6.18.33 (WSL2, Kali) |
| Host home directory hidden | Pass | **measured**: a canary file in `$HOME` was not visible in a cell |
| Read-only grants | Pass | **measured**: `touch /usr/x` → read-only file system |
| New user namespace from inside | Pass (refused) | **measured**: `unshare -U` → EPERM |
| Host processes hidden | Pass | **measured**: 4 PIDs visible, all the cell's own |
| Network without a grant | Pass (unreachable) | **measured**: TCP to 1.1.1.1 → network unreachable |
| `io_uring`, `/dev/kmsg`, `/sys` | Pass (refused or absent) | **measured** |
| Fork bomb with `--pids 64` | Pass | **measured**: `sh: Cannot fork` |
| **Memory limit** | **Gap: none** | **measured**: a cell allocated 1 GiB with nothing to stop it. One cell can exhaust the host |
| **seccomp filter** | **Allows by default** | read: `seccomp.rs` refuses about 40 calls and passes every other one to the host kernel. Unknown numbers get `ENOSYS`, which is good. The rest of the kernel's surface stays exposed |
| Cell start | 2.82 ms median (GLM, 300 runs); 5.06 ms mean here including process spawn | **measured**: 50 sequential runs of `true` |
| BSD experiments (`scratch/`) | Installer ISOs booted through UEFI firmware: OpenBSD 8.0 reached its installer in about 9.2 s; FreeBSD 15.2 failed at `mountroot` after 8.5 s | read: GLM's own logs, 2026-12-20 |
| Plan versus work | The roadmap lists "a virtual machine" under *Not planned*, yet the last day of work was booting BSD VMs. That experiment was not written into any plan | read: `docs/roadmap.md`, `scratch/` |
| Documentation | Accurate in the main, but long and hard to read. The README's line counts are stale: about 31,000 lines of Rust in `crates/`, not 19,700 | **measured**: `wc -l` |
| Licence | AGPL-3.0-or-later | read. Many companies forbid AGPL code. This is the largest non-technical blocker for enterprise use (section 8) |

**Verdict on GLM's work:** the base layer is competent and worth keeping.
It is in the same class as Codex's Linux sandbox and Anthropic's
sandbox-runtime (namespaces, Landlock, seccomp), with a better record and
egress gate. It is not yet enterprise-grade: no memory or CPU limits, a
filter that allows by default, and a kernel shared with the host for every
call. The BSD-in-VM direction GLM was exploring was the right shape (a
sandbox underneath, an OS on top) but used the slowest possible boot path.

---

## 3. Do we need BSD? Four options, judged

| | A. Real FreeBSD or OpenBSD guest in a microVM | B. Rewrite a BSD kernel in Rust | C. A Rust user-space kernel that runs FreeBSD binaries on Linux | **D. BSD's design in Rust on top of cells, with a microVM tier** |
|---|---|---|---|---|
| Everything in Rust | No: kernel and userland are C | Yes | Our code yes; the programs it runs are C | Our code yes. The guest kernel in the VM tier is Linux (C) today, Asterinas (Rust) when it is ready |
| No Docker or VMware | Yes, but needs `/dev/kvm` | Needs KVM or bare metal | Yes | Yes. Only the VM tier needs KVM |
| Runs the tools agents use | **Poor.** See below | Poor unless it also implements the Linux ABI | Poor: FreeBSD binaries only | **Full**: unmodified Linux binaries |
| Isolation | Hardware, from KVM, not from BSD | Hardware | Host kernel behind interception | Cell: shared kernel. VM tier: hardware |
| Start time | 7–9 s as GLM ran it. About 20–25 ms **reported** for a tuned FreeBSD kernel on Firecracker | Unknown | Milliseconds | Cell about 3 ms **measured**. VM tier 0.68 s to `init` **measured** with a generic kernel. Targets below |
| Effort | Medium | **Decades.** FreeBSD's `sys/` is 10.6 million lines; its core alone, without drivers, is 1.6 million (**measured** by GLM's census) | Years | One shippable phase at a time |

**Why a BSD guest hurts agents (option A).** This is the deciding argument.

- **Model habits.** Models are trained mostly on GNU/Linux usage.
  `sed -i 's/a/b/' f`, `date -d`, `stat -c`, `find -printf` and `grep -P` are
  GNU forms that BSD tools reject or read differently. Every such mismatch is a
  failed tool call, a retry and wasted tokens.
- **Binaries.** Python wheels are published as `manylinux`. Playwright
  ships Linux browsers. npm packages ship prebuilt Linux modules. CUDA is
  Linux. FreeBSD's Linux emulation is partial. OpenBSD removed its Linux
  emulation in 6.0, in 2016 (**verified**: release coverage and the source
  history).
- **The security gain is the VM's, not BSD's.** A hypervisor boundary isolates
  a Linux guest exactly as well as a BSD guest.

**Decision: option D.** Option A can return later as an optional guest
"personality" for people who must test BSD software. Nothing in the design
depends on it.

---

## 4. Making the sandbox work like a BSD

| BSD idea | What it gives | rSandBox mechanism | Status |
|---|---|---|---|
| **jail** | A contained process tree | The cell: user, mount, PID, network, IPC and UTS namespaces | Built |
| **unveil** | Only named paths are visible | Grants: an empty root with mounts, plus Landlock path rules | Built |
| **securelevel** | Policy cannot be loosened after start | `no_new_privs`, seccomp and Landlock are irreversible | Built |
| **pf** | A firewall per jail | The gate: egress by name and by address range | Built at the connection level; rules on HTTP methods and paths to come |
| **pledge** | Promises that can only shrink | Profiles in pledge's vocabulary (`stdio rpath wpath inet dns proc exec`). A running session narrows by stacking another Landlock and seccomp layer, for example "network for `npm install`, then none for the tests" | To build |
| **Capsicum** | No ambient authority; rights travel on handles | Grants are capabilities. Add secret *handles* the gate resolves, descriptors passed in by the launcher, and attenuable tokens that sub-agents carry | Partly built |
| **ZFS snapshots, clones, boot environments** | Instant rollback and branching | The transactional workspace (Phase 2) | To build |
| **DTrace, ktrace, audit(4)** | Evidence of what ran | The record, turned into signed *receipts* that list each call's effects | Partly built: a hash chain |
| **bhyve** | Virtual machines | The microVM tier, a Rust VMM on KVM, run inside a cell | To build |
| **The base system** | A small, coherent, audited userland | A read-only, content-addressed base layer shared by every cell. Rust tools where they are mature (uutils coreutils, which Ubuntu ships by default since 25.10; uutils findutils and diffutils; ripgrep; fd), keeping GNU-compatible flags. bash, git and language runtimes come from the host until Rust replacements pass the agent benchmark | To build |
| **The BSD licence** | Companies can adopt it | The project is AGPL-3.0 today | **Owner's decision** (section 8) |

---

## 5. What makes it excellent and different

### 5.1 Table stakes, not differentiators

These are already shipped by others, so having them only makes rSandBox
eligible:

- **MicroVM isolation**: e2b, Docker Sandboxes, microsandbox (Rust, libkrun),
  Edera (**reported**).
- **Credentials injected at the edge**, so the secret never enters the sandbox:
  Docker Sandboxes, NVIDIA OpenShell, Lens Agents and Vercel all document it
  (**reported**).
- **Default-deny egress** with an allowlist: OpenShell, Docker Sandboxes.
- **Snapshots**: agentkernel; VM forking at Morph Cloud and CodeSandbox
  (**reported**).
- **A Rust user-space "application kernel"**: Syd (GPL-3.0) (**reported**).

rSandBox needs all of these and is built to have them. None of them alone
would make it unique.

### 5.2 Five pillars I did not find combined anywhere

I found no product that does these together. That is a statement about what
I read, not a proof.

1. **Consequence-aware execution.** The posture (nothing to undo,
   file-reversible, has residue) is computed from grants the kernel enforces,
   before the call runs. Policy auto-approves what is reversible and stops only
   for what is not. That cuts the approval fatigue that makes people
   rubber-stamp prompts. It also turns reversibility from a hope into a
   property the kernel holds. It builds on `posture.rs`.
2. **A breaker for the "lethal trifecta".** Prompt injection does damage when
   one context holds private data, untrusted input and a way out. rSandBox can
   enforce that **no single cell can both read data marked confidential and
   reach the outside world.** The check is static from the grants first,
   then followed across cells through the record: a file written by a cell that
   read confidential data becomes confidential itself. CaMeL and FIDES do
   information-flow control inside the model's interpreter. This does it at the
   kernel boundary, for any tool. **The static part is built in 0.2.0**: the
   exposure guard (`--confidential`, the `exposure` rule, the `exposed` field
   in the record) refuses a cell that holds both unless a person approves it.
   Following data from cell to cell through the record is next.
3. **Transactional effects.** Every call's writes land in a copy-on-write
   layer. The harness gets a diff, then commits or rolls back. `fork` runs N
   attempts in parallel from the same state and keeps one (best-of-N on a real
   environment), in milliseconds and without a VM.
4. **Isolation chosen per call by risk, under one policy.** Reading files runs
   in a 3 ms cell. Running a binary the agent just downloaded runs in a microVM.
   Inside an unprivileged Kubernetes pod with no user namespaces and no KVM,
   the Landlock-only tier still holds. It is the same policy, the same receipts
   and the same exit codes. No daemon is needed: one static binary.
5. **Receipts.** Each call yields signed evidence linking the human principal,
   the agent, the session, the tool call, the grants and the effects (files
   changed with content hashes, connections made, secret handles used). The
   records sit in a Merkle log that can prove inclusion and is anchored outside
   the machine. That is what auditors ask for under the EU AI Act's
   record-keeping article, ISO/IEC 42001 and SOC 2.

---

## 6. Architecture

```
        Agent harnesses: Claude Code, Codex, Gemini CLI, OpenAI Agents SDK,
        Google ADK, LangGraph, your own code
                       |   one contract: MCP server, CLI, hooks
+----------------------v-----------------------------------------------+
| POLICY AND EVIDENCE   (in the launcher; no daemon)                    |
|  plan -> posture + exposure (reversibility, trifecta) -> verdict      |
|  capabilities: grants, secret handles, egress rules, sub-agent tokens |
|  receipts: signed, Merkle-logged, one per call                        |
+-----------------------------------------------------------------------+
| EFFECTS                                                               |
|  transactional workspace: copy-on-write -> diff -> commit / undo /    |
|    fork                                                               |
|  gate: egress by name, HTTP rules, secrets injected, registry guard   |
+-----------------------------------------------------------------------+
| ISOLATION TIERS   (chosen per call)                                   |
|  T0  Landlock + seccomp only     works in unprivileged pods           |
|  T1  cell: namespaces + Landlock + seccomp     built, about 3 ms      |
|  T2  microVM inside a cell: KVM via rust-vmm   hardware boundary      |
+-----------------------------------------------------------------------+
| BASE SYSTEM   read-only, content-addressed, shared page cache         |
|  Rust tools where mature, with GNU-compatible flags                   |
+-----------------------------------------------------------------------+
                 Linux (the host's kernel; a guest kernel in T2)
```

The user's original shape, "the sandbox underneath, an OS on top", survives
in T2. The cell becomes the VMM's jailer, as Firecracker's jailer is to
Firecracker. The guest boots directly from a minimal kernel image, with no
firmware and no ISO.

---

## 7. Speed: measured today, and targets

| Path | Today | Target | Notes |
|---|---|---|---|
| T1 cell start | 2.82 ms median | p50 < 3 ms, p99 < 10 ms | Already there; keep it |
| T2 direct boot, generic kernel | **0.68 s** to `init` on the guest's clock; 0.75–0.86 s wall per run | — | **measured** here: Alpine 7.3.9 `virt` kernel (13.5 MB) with a 9.5 MB initramfs, 1 vCPU, 256 MiB, cloud-hypervisor v55 (checksum matched the release), **nested KVM in WSL2**. Unpacking the initramfs alone took 0.31 s |
| T2 cold boot, minimal kernel | — | < 150 ms bare metal | No initramfs, no unused drivers. FreeBSD reaches about 20–25 ms on Firecracker with tuning (**reported**), which shows the floor is low |
| T2 restore from snapshot | — | < 20 ms p50 | Lazy memory loading through userfaultfd, as Firecracker documents |
| A call into a running T2 session | — | < 1 ms | Over vsock to an agent in the guest |

The same machine took 7–9 s with GLM's installer-plus-firmware path. The
boot method alone was worth a factor of ten.

---

## 8. Security, reliability and adoption work

**Security**

- **seccomp allowlist** on x86-64 and aarch64: deny by default, with a list
  proven by the tool recipes (bash, Python, cargo, npm, Chromium) and an
  agent benchmark. Other architectures keep today's denylist.
- **Memory and CPU limits** through cgroup v2. Use a delegated subtree where
  there is one; otherwise ask the systemd user manager for a delegated scope,
  as rootless Podman does. **measured**: this WSL shell runs in root's
  `init.scope` with no delegation, so the fallback is needed even here. Report
  `ended: oom` in the result.
- **The gate's HTTP parsing** (6,600 lines, hand-written) should move to a
  widely fuzzed parser such as `httparse`, or carry a much larger fuzz budget.
- **An external security audit** before any "enterprise" claim.

**Reliability**

- Keep: no daemon, cells end with their launcher, leak tests and fuzzing.
- Add: chaos tests (kill at every step, out-of-memory, full disks) and p99
  latency under load in CI.
- Add: **the agent success benchmark.** Run agent tasks (Terminal-Bench style)
  inside and outside the sandbox. The sandbox must not lower the success rate.
  This is the number that decides every compatibility trade-off.

**Adoption**

- **Licence.** AGPL-3.0 blocks adoption at many companies. Options: Apache-2.0
  (widest adoption), or AGPL plus a commercial licence (keeps a business
  model). This is the owner's call. It should be decided before outside
  contributions arrive, because relicensing later needs every contributor's
  consent.
- **Test breadth.** Only kernel 6.18 under WSL2 and 7.0 on GitHub's runners
  have run the suite. Enterprises run RHEL 9 (5.14 kernel), Ubuntu 22.04 and
  24.04 (with the AppArmor user-namespace restriction), and Kubernetes pods
  where user namespaces are often blocked. Tier T0 exists for that last case.

---

## 9. Roadmap

Each phase is a release with an exit test.

| Phase | What | Exit test |
|---|---|---|
| **1. Harden the base** | Memory and CPU limits; seccomp allowlist on two architectures; the static trifecta guard in `plan` and in profiles (**built in 0.2.0**: the exposure guard); licence decision | A 1 GiB allocation fails under `--memory 256M`; the tool recipes pass under the allowlist; `plan` refuses confidential reads together with outside egress |
| **2. Transactional workspace** | `--rw-tx`: an overlay upper layer on a host-local filesystem; `rsandbox diff`, `commit`, `rollback`, `fork` | Rollback restores byte-identical trees; commit is atomic per file; links, whiteouts and device nodes are fuzzed |
| **3. MicroVM tier** | A rust-vmm VMM inside a cell; direct boot of a minimal guest kernel; virtio-fs for the base and workspace; vsock agent; snapshots | Cold boot < 150 ms and restore < 20 ms on bare metal; same receipts and policy as T1 |
| **4. Policy and identity** | Per-call tier routing; Cedar policies (Rust, analysable); Biscuit tokens for sub-agents; Ed25519-signed receipts in a Merkle log; OpenTelemetry export | A policy can be proven unable to reach a named destination; a receipt verifies offline |
| **5. The network edge** | Secret handles injected by the gate (per-cell CA, TLS terminated only for configured hosts); HTTP method and path rules; a package-registry guard (allowlist, minimum package age, internal mirror, names a model invented) | No secret value is readable inside any cell; a newly published package is refused |
| **6. Base system and T0** | The content-addressed base layer; the Landlock-only tier; Kubernetes guidance | The agent benchmark passes on the Rust base; T0 runs in a default pod |

The guest kernel for T2 is a minimal Linux build first. **Asterinas**, a Rust
kernel with the Linux ABI (over 210 system calls at USENIX ATC 2025,
**reported**; its stated 2026 goal is production readiness for virtual
machines), becomes the all-Rust guest once it passes the agent benchmark.

---

## 10. Risks and what I am not sure of

- **The T2 numbers are from nested virtualization** inside WSL2 on a
  laptop. Bare-metal numbers will differ. Targets are stated for bare metal and
  must be measured there.
- **Asterinas** has no named production deployments (**reported**). It is an
  option to track, not a dependency.
- **overlayfs in user namespaces** has had privilege-escalation bugs (for
  example CVE-2023-0386). Phase 2 must handle the upper layer defensively, and
  set a kernel floor.
- **The trifecta guard is coarse** at first. It is static per cell and covers
  explicit flows only. Covert channels such as timing are out of scope. Flows
  across cells need the record (Phase 4).
- **"Nobody has built this"** is not provable. Section 5.2 says what I did not
  find. The five pillars are distinctive in combination; each has partial prior
  art.

---

## 11. Sources

- Asterinas: [USENIX ATC 2025 paper](https://www.usenix.org/conference/atc25/presentation/peng-yuke),
  [arXiv](https://arxiv.org/abs/2506.03876), [Phoronix on 0.18](https://phoronix.com/news/asterinas-0.18).
- FreeBSD boot on Firecracker: [FreeBSD status report](https://www.freebsd.org/status/report-2023-04-2023-06/boot-performance/),
  [The Register](https://www.theregister.com/2023/08/29/freebsd_boots_in_25ms/).
- MicroVM sandboxes: [microsandbox](https://github.com/superradcompany/microsandbox),
  [Docker on microVMs](https://www.docker.com/blog/why-microvms-the-architecture-behind-docker-sandboxes/),
  [agentkernel](https://docs.rs/crate/agentkernel/latest).
- Credentials at the edge: [Docker Sandboxes](https://docs.docker.com/ai/sandboxes/security/credentials/),
  [Lens](https://docs.k8slens.dev/lens-agents/platform-admin/credential-bindings/),
  [NVIDIA OpenShell](https://perspectives.nvidia.com/nvidia-openshell/sandbox-runtime-prevents-stealing-api-keys-outbound/),
  [Vercel](https://vercel.com/blog/security-boundaries-in-agentic-architectures).
- Snapshots: [Firecracker page faults on resume](https://github.com/firecracker-microvm/firecracker/blob/main/docs/snapshotting/handling-page-faults-on-snapshot-resume.md),
  [REAP, ASPLOS 2021](https://infoscience.epfl.ch/record/283308/files/asplos21-reap.pdf).
- User-space kernels: [gVisor systrap](https://gvisor.dev/blog/2023/04/28/systrap-release/),
  [Syd](https://docs.rs/crate/syd/latest), [Edera vs gVisor](https://docs.edera.dev/technical-overview/concepts/edera-vs-gvisor/).
- OpenBSD's Linux emulation: [InfoWorld on 6.0](https://www.infoworld.com/article/3099038/openbsd-60-tightens-security-by-losing-linux-compatibility.html),
  [The Register](https://www.theregister.com/2016/09/02/openbsd_60_lands/).
- FreeBSD's size: GLM's census, [history/2026-12-16-freebsd-phone/freebsd-research.md](history/2026-12-16-freebsd-phone/freebsd-research.md).
