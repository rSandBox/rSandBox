# Research notes

Evidence gathered on 2026-12-16. Each statement is labelled:

* **measured**: our own count, method given in section 3.
* **verified**: a primary source was opened and read on that date.
* **reported**: found in secondary sources; treat as a lead.

## 1. Which BSD

| BSD | Minimal install | Latest release | CPU-arch ports | Rust tier (x86_64) |
|---|---|---|---|---|
| FreeBSD 15.2 | 834 MiB base + kernel (212 MB compressed) | 15.2, 2026-12-15 | 6: amd64 and aarch64 are Tier 1 | Tier 2, host tools |
| OpenBSD 8.0 | 785 MB (`base80` set) | 8.0, 2026-10-20 | 13 platforms | Tier 3 |
| NetBSD 11.1 | 52.5 MB compressed (base + etc + GENERIC) | 11.1, 2026-11-02 | 58 ports, 16 CPU types | Tier 2, host tools |
| DragonFly 6.4.2 | no reduced set; ISO 748 MB | 6.4.2, 2025-05-09 | 1 (x86_64) | Tier 3 |

Sizes are the research pass's own measurements of the official tarballs, except
OpenBSD's uncompressed figure, which comes from its `INSTALL.amd64`.

### FreeBSD is the best substrate for agents

An independent research pass ranked the four BSDs for hosting agents and put
FreeBSD first. It is the only BSD with every needed layer at once:

| Primitive | What it gives rBSD | Source |
|---|---|---|
| Capsicum | File descriptors become unforgeable capabilities. Capability mode cannot be cleared and is inherited; the sysctl surface shrinks from about 15,000 knobs to about 60. | [capsicum(4)](https://cgit.freebsd.org/src/plain/share/man/man4/capsicum.4?h=releng/15.2) |
| Jails | Virtualised filesystem, users and network (VIMAGE). Thin jails, service jails since 15.0. | [Handbook, jails](https://docs.freebsd.org/en/books/handbook/jails/index.html) |
| rctl | Per-process, user, login class or jail limits on CPU time, memory, processes, wall clock and I/O. | [rctl(8)](https://man.freebsd.org/cgi/man.cgi?query=rctl&sektion=8) |
| MAC framework | Mandatory access control with labels; about 9.7k lines in `sys/security/mac`. | measured |
| audit(8), OpenBSM | Kernel audit records with selectable event classes. | measured, 12.3k lines |
| pf | Packet filter for per-jail egress policy. | measured, 39.6k lines |
| bhyve | Hypervisor for the hard-isolation tier. | [Handbook, virtualization](https://docs.freebsd.org/en/books/handbook/virtualization/index.html) |

FreeBSD is also the only BSD with a packaged AI stack: Ollama 0.40.22
(2026-12-11, amd64, Vulkan), llama.cpp and ONNX Runtime are in ports. PyTorch is
packaged but CPU-only, and Podman is "experimental".

OpenBSD has the strongest per-process confinement (pledge, unveil) but a weak
host layer: vmm is x86-only with no snapshots. NetBSD has kauth, an interesting
hook framework, but no Capsicum or pledge equivalent. DragonFly has the
thinnest sandboxing of the four.

## 2. FreeBSD facts the design relies on

### Releases and platforms

* 15.0 on 2025-12-02, 15.1 on 2026-06-16, 15.2 on 2026-12-15; each release is
  supported for roughly nine to ten months. Source: [FreeBSD releases](https://www.freebsd.org/releases/). 10,390 commits landed in `src` in the last 52 weeks.
* Tier 1 platforms: amd64 and aarch64. Source: [FreeBSD platforms](https://www.freebsd.org/platforms/). 15.0 retired i386, armv6 and 32-bit powerpc.
* Rust targets. Source: [platform support](https://doc.rust-lang.org/rustc/platform-support.html), [FreeBSD targets](https://doc.rust-lang.org/rustc/platform-support/freebsd.html). **verified**

  | Target | Tier | Meaning for rBSD |
  |---|---|---|
  | `aarch64-unknown-freebsd` | 2, with host tools | `rustc` and `cargo` run natively; full `std` |
  | `aarch64-unknown-uefi` | 2 | The Rust loader |
  | `aarch64-unknown-none` | 2 | Freestanding kernel objects (`no_std`) |

  No BSD target is Tier 1, so "guaranteed to build" is the promise, not "tested".

### NanoBSD

Source: the [NanoBSD article](https://docs.freebsd.org/en/articles/nanobsd/), plus **measured** from the 15.2 tree.

* It is small: `tools/tools/nanobsd/nanobsd.sh` is 227 lines, `defaults.sh` is 981 lines, with 45 `NANO_*` knobs in total.
* Knobs the design uses: `NANO_KERNEL` (default `GENERIC`), `NANO_ARCH`, `CONF_BUILD`, `CONF_WORLD`, `CONF_INSTALL` (`src.conf` options), `NANO_MEDIASIZE`, `NANO_IMAGES` (default 2), `NANO_RAM_ETCSIZE`, `NANO_RAM_TMPVARSIZE`.
* Hooks: `NANO_EARLY_CUSTOMIZE`, `NANO_CUSTOMIZE` (after world, kernel and `/etc` are installed), `NANO_LATE_CUSTOMIZE`.
* Layout: two code partitions plus a config partition mounted at `/cfg`; `/etc` and `/var` are md(4) memory disks; "Everything is read-only at run-time".
* Updates are A/B: `_.disk.image` is written to the inactive partition; to roll back, boot the other one.
* The options "can cut the system down, so it will fit on as little as 64MB".

### Build, interfaces, tests

* Dropping ZFS is a supported configuration: `WITHOUT_CDDL`, `WITHOUT_ZFS` and `WITHOUT_LOADER_ZFS`. Source: `src.conf(5)`.
* Each syscall is one line of `sys/kern/syscalls.master`; this is where rBSD's mandatory mediation hook can be generated from.
* The kernel interface is not frozen inside a release branch. Module versioning gates only the major version, and struct layouts change inside `stable/15`. Source: [Release Engineering article](https://docs.freebsd.org/en/articles/freebsd-releng/), [BSDCan 2025 talk](https://www.bsdcan.org/2025/timetable/timetable-ABI-stability-in.html). rBSD avoids this by not promising module compatibility.
* libc symbols are versioned `FBSD_1.0` to `FBSD_1.9`; the dynamic linker `ld-elf.so.1` is in-tree (`libexec/rtld-elf`, 18.4k lines, **measured**).
* Tests: `tests/` run by Kyua and ATF, plus the imported NetBSD test suite (`contrib/netbsd-tests`, 149k lines). Source: [tests(7)](https://man.freebsd.org/cgi/man.cgi?query=tests&sektion=7).
* syzkaller supports FreeBSD only on amd64, and its syscall descriptions are "a copy-and-paste of Linux's". Source: [syzkaller FreeBSD docs](https://github.com/google/syzkaller/blob/master/docs/freebsd/README.md). **rBSD on ARM64 has no upstream fuzzing coverage and must build its own.**
* Rust is not in FreeBSD's base system. The 2024 discussion ended without resolution, mainly over self-hosting. Source: [LWN, 2024-08-19](https://lwn.net/Articles/985210). An out-of-tree Rust kernel interface exists but is "under development and not very stable": [freebsd-kpi-rs](https://github.com/ayrtonm/freebsd-kpi-rs).

### Licence mix of the FreeBSD tree

A heuristic scan of the 15.2 tree by licence text:

| Licence | Share of lines | Consequence for rBSD |
|---|---|---|
| Apache-2.0 with LLVM exception | 29.9% | Mostly LLVM; build-time only, replaced by rustc |
| BSD-2-Clause | 26.9% | Usable under AGPL-3.0 with notices |
| No in-file licence text | 18.5% | Covered by the top-level `COPYRIGHT` |
| BSD-3-Clause | 11.0% | Usable under AGPL-3.0 with notices |
| CDDL | 2.6% | OpenZFS; **excluded** |
| ISC, MIT | 2.8%, 1.2% | Compatible |
| GPL family | 1.5% | **Excluded** unless dual-licensed under BSD |
| BSD-4-clause | 1.7% (873 files) | Keep notices; exclude files not covered by the 1999 waiver |

## 3. The codebase, measured

### Method

The official FreeBSD 15.2 `src.txz` (229,020,428 bytes) was checked against
the release `MANIFEST` (SHA-256 `721bdb69…84ad1d`, match) and every `*.c`,
`*.h` and `*.S` file was counted in physical lines with `wc -l`. Other file
types (shell, assembly of the bootloader's tables, Python, man pages) are not
included. DragonFly 6.x was counted the same way for scale: 13,050,522 lines.

### The whole tree

| Part | Lines | Share |
|---|---|---|
| `sys/` (kernel) | 10,563,070 | 47.7% |
| `contrib/` | 6,503,410 | 29.4% |
| `crypto/` | 2,797,117 | 12.6% |
| First-party userland (`bin`, `sbin`, `usr.bin`, `usr.sbin`, `lib`, `libexec`, `include`) | 1,794,992 | 8.1% |
| `tools/`, `stand/`, `tests/`, `cddl/`, others | 477,145 | 2.2% |
| **Total** | **22,135,734** (45,005 files) | |

The largest single items (some overlap with the rows above):

| Item | Lines | Needed by rBSD? |
|---|---|---|
| Device drivers, `sys/dev` | 4,497,455 | A small subset |
| Vendored code, `sys/contrib` | 2,855,602 | Mostly not |
| clang/LLVM, `contrib/llvm-project` | 1,971,780 | No; build host only |
| Kerberos and Heimdal | 733,666 | No |
| ZFS with its dependencies | 865,848 | No |
| wpa, ntp, ofed, sendmail, tcpdump, libpcap, unbound, byacc, elftoolchain | 1,978,002 | No |
| Non-ARM CPU architectures (`arm`, `powerpc`, `i386`, `amd64`, `x86`, `riscv`) | 544,327 | No |
| x86-64 and other CPU architectures' crypto assembly | 349,029 | No |
| Linux compatibility, RDMA, Xen, netgraph, NFS | 366,557 | No |
| libecc | 950,625 | No |

### What rBSD keeps

**A. Kernel core, independent of CPU and display (measured: 1,603,571 lines)**

| Subsystem | Lines |
|---|---|
| `kern`, `vm`, headers, `libkern`, `ddb`, `gdb` | 448,759 |
| Network stack (`net`, `netinet`, `netinet6`, `netlink`) | 390,369 |
| Storage: UFS, CAM, GEOM core, partitions, encryption, labels | 195,117 |
| Security: jail, Capsicum, rctl, MAC, audit, veriexec | 59,688 |
| Devices: pseudo-devices, virtio, NVMe, AHCI, PCI, UART, entropy, TPM, WireGuard, filemon | 116,100 |
| pf | 39,581 |
| Pseudo-filesystems: devfs, tmpfs, nullfs, procfs, fdescfs | 18,968 |
| ACPICA (the C ACPI implementation) | 263,691 |

**B. ARM64 architecture layer (measured: 66,340 lines)**, against 166,478 for x86-64. The arm64 kernel needs only seven shared files from the old 32-bit ARM directory (timer, GIC, PMU). Upstream already has a VM-first profile, `VIRT`, which includes virtio, the PL011 serial port, ACPI and device tree.

**C. What a phone adds (measured)**

| Subsystem | FreeBSD's lines | State in FreeBSD |
|---|---|---|
| Kernel console (`vt`, `fb`) | 25,400 | Present |
| Touch input: HID, evdev, I2C-HID | 24,588 | Present |
| SoC buses and frameworks: I2C, SPI, GPIO, clocks, regulators, MMC/SDHCI, device tree | 123,551 | Present; per-phone drivers incomplete |
| Audio: pcm framework | 18,421 | Present; phone codecs are not |
| USB: core, xHCI and DesignWare, storage, tethering, device mode | about 52,000 of 200,087 | Present |
| 802.11 layer plus one native driver (`net80211`, `rtwn`) | 96,477 | Present; the reference for a Rust driver |
| Bluetooth kernel | 32,902 | Present, dated |
| Flash-storage controllers (UFS) | 0 | **Absent** |
| Cellular modems and telephony | 0 | **Absent** |
| Cameras, sensors, GPU drivers | almost none | **Absent**: 40,843 lines of GPU code in base, all C on a Linux-compatibility layer |
| Display server, compositor, toolkit, browser | 0 | **Absent** |

Dropped because rBSD has no laptop variant: laptop HD-audio drivers
(66,535 lines), NVMe and AHCI storage (15,726 lines), laptop keyboards and
trackpads, and the modern Wi-Fi drivers (604,640 lines on a 101,032-line
Linux-compatibility layer), which are C and cannot be ported.

**D. Userland (measured: upper bound 1,023,416 lines)** after removing
printing, PPP, Bluetooth tools, NIS, RPC, Kerberos, hardware-RAID tools and
similar. This includes libc and its math library (310,204 lines). The exact
list is fixed in Phase 0 by inventorying a NanoBSD image.

**E. Boot**: the UEFI loader path is 73,388 lines plus a 17,471-line Forth
interpreter. BIOS, U-Boot and PowerPC boot add 36,144 lines and are dropped.

**F. Replaced by Rust crates instead of being ported**

| FreeBSD code | Lines | Rust replacement |
|---|---|---|
| OpenSSL | 641,529 | rustls, RustCrypto |
| OpenSSH | 187,311 | russh |
| libarchive | 247,798 | tar, zip and compression crates |
| sqlite3 and libucl (used by pkg) | 379,011 | a new package manager on redb and TOML |
| libevent and ncurses | 174,461 | tokio, ratatui |
| kernel crypto (about 112k of it ARM64 or generic) | 531,417 | RustCrypto with ARMv8 intrinsics |
| jemalloc, mandoc, libfido2, libcbor, openpam, openbsm, less, expat, tzcode | 297,145 | Rust crates or new code |
| ACPICA (ACPI implementation) | 263,691 | Not used: phones boot from a device tree |

### The port target

| | Lines |
|---|---|
| Kernel: core without ACPICA, NVMe and AHCI, plus ARM64 | about 1,370,000 |
| Kernel: phone device support that exists in FreeBSD | about 370,000 |
| Kernel: GPU, modem, camera, sensor and flash-storage drivers | new; FreeBSD has none |
| Userland upper bound | 1,023,416 |
| **C to port** | **about 2.8 million, 12% of the FreeBSD tree** |
| Replaced by existing Rust projects | about 2.5 million |
| New Rust: agent layer, GUI, web runtime, package manager, loader | new |

## 4. Prior art on agent-oriented operating systems

* **[AgentsOS](https://arxiv.org/abs/2612.15688)** (2026-12-09), "A Bare-Metal Rust OS Kernel for Multi-Agent Systems", is the closest work. **verified** Agents are first-class kernel objects; long-lived agents and transient activities coordinate through a kernel-wide subscription index; runtime-composed environments bind a task's memory regions and callable interfaces without a restart. It reports 10,000 agents in 643 MB with 9.5 to 10.6 times less CPU than a Linux asyncio VM. rBSD adopts agents as first-class objects and runtime-composed environments. It **rejects** their second mechanism, splicing agent-generated assembly into native execution: agent-written code must never run as native kernel-trusted code.
* **[AIOS](https://arxiv.org/abs/2403.16971)** (Rutgers, COLM 2025) separates an LLM kernel into scheduling, context, memory, storage and access management. It is a Python userspace library, about 6.6k stars, Apache-2.0.
* **[AgentKernel](https://arxiv.org/abs/2609.29647)** (2026-08-29): in-process governance can be bypassed, so agents need "mandatory, non-bypassable services for identity, input mediation, memory governance, and execution control".
* **[Sandlock](https://arxiv.org/abs/2605.26298)** (2026-05-25): static kernel-enforced policy, a narrow supervisor, reversible filesystem effects.
* **[Red Hat](https://developers.redhat.com/articles/2026/07/23/why-your-ai-agent-needs-two-sandboxes-benchmark-data)** (2026-07-23): only a microVM plus an egress filter together stopped both data exfiltration and container escape.
* **[Kernel-level evidence](https://arxiv.org/abs/2609.28915)** (2026-09-24): syscall traces identify agents and are best combined with agent logs.
* **[SandboxEscapeBench](https://arxiv.org/abs/2603.02277v3)** (2026-03-01): "when vulnerabilities are added, LLMs are able to identify and exploit them".
* **[Asterinas](https://arxiv.org/abs/2506.03876)** (USENIX ATC 2025): a Linux-ABI kernel with all `unsafe` in one framework, about 14% of the code.

Must-have primitives, drawn from these sources:

1. Irreversible per-process syscall and path restriction for every helper an agent spawns.
2. Capability-scoped tool and file access through handles with explicit rights.
3. Disposable contexts with their own network stack and filesystem.
4. Mandatory network egress control per context.
5. Per-agent limits on CPU, memory, wall-clock time and I/O.
6. Kernel-level audit correlated with agent action logs.
7. Snapshot and rollback of filesystem state.
8. Agent and tool identity enforced below the agent's own process.
9. Mediation of untrusted input before it reaches the agent.
10. A small memory-safe trusted computing base.
11. Standard interfaces (MCP, A2A) as the agent-facing syscall table.

## 5. Lessons from Quilzo and the author's agent-governance tools

[Quilzo](https://github.com/Quilzo/Quilzo) is the owner's self-hosted agent
platform (Go, Apache-2.0): a control plane that governs every agent action.
What transfers to rBSD:

| Quilzo idea | Becomes in rBSD |
|---|---|
| An agent is a declaration (purpose, capabilities, tools, budget), not a prompt; the model is an untrusted oracle | Per-agent manifests enforced at the kernel capability boundary |
| Three interfaces, one code path: admin, CLI and MCP hit the same gate | CLI, GUI and agents all pass through one policy gate; no surface bypasses a rule |
| Taint plus exfiltration breaker: a run holding private data that read untrusted input cannot send outward without a person | MAC integrity labels and per-jail egress policy |
| Delegation is the intersection of both declarations, with the smaller budget | Attenuating credentials derived from a human login |
| "Begun / In-doubt / Repeat-of" keys | Idempotent side effects for actions retried after a crash |
| Signed hash-chained log, separate writer, fail-closed when unwritable | Kernel audit plus a Merkle-chained action log |
| Refuse rather than warn | The default for every base-system daemon |
| Autonomy is earned by adversarial evaluation | Privilege tiers an agent gains through testing |

What does not transfer: content-publishing gates, single-host assumptions (a
directory store, `flock`, two triggered runs at a time), and its isolation
layer, which is Linux-only (namespaces, Landlock, seccomp). FreeBSD has none of
these; rBSD re-founds them on jails, Capsicum and MAC.

| Tool | Principle | rBSD primitive |
|---|---|---|
| revoco | Plan the undo before the action; 91 inverse specifications; revoking a grant rolls back its sub-delegations newest first | Transactional action layer with a kernel action journal |
| retie | Gate on consequence: a reversible sandboxed shell runs unprompted, an unsandboxed one asks | Reversibility as a scheduling and approval input |
| mcp-gate | Default-deny policy firewall; Ed25519 agent identity; fsync'd hash-chained log | One policy module shared by every interface |
| veritrail | Signed attenuating delegations; the chain is reconstructed to a human root | Credential chains the kernel refuses to exceed |
| mnemosyne | Memory firewall: provenance gives a trust tier; untrusted content never reaches an instruction surface | Integrity labels on agent-written files |
| irredux | Route by reversibility; unknown outranks irreversible | Scheduler and approval routing |

None of these projects models large-scale concurrent agents; that part is new
work in rBSD.

## 6. Sources

* [FreeBSD platforms](https://www.freebsd.org/platforms/), [releases](https://www.freebsd.org/releases/), [15.2 release notes](https://www.freebsd.org/releases/15.2R/relnotes/)
* [NanoBSD article](https://docs.freebsd.org/en/articles/nanobsd/), [nanobsd(8)](https://man.freebsd.org/cgi/man.cgi?query=nanobsd&sektion=8)
* [FreeBSD Handbook: jails](https://docs.freebsd.org/en/books/handbook/jails/index.html), [virtualization](https://docs.freebsd.org/en/books/handbook/virtualization/index.html)
* [Rust platform support](https://doc.rust-lang.org/rustc/platform-support.html), [Rust on FreeBSD](https://doc.rust-lang.org/rustc/platform-support/freebsd.html)
* [syzkaller on FreeBSD](https://github.com/google/syzkaller/blob/master/docs/freebsd/README.md)
* [Rust in FreeBSD base, LWN](https://lwn.net/Articles/985210), [freebsd-kpi-rs](https://github.com/ayrtonm/freebsd-kpi-rs)
* [Ollama on FreeBSD](https://www.freshports.org/misc/ollama), [PyTorch on FreeBSD](https://www.freshports.org/misc/pytorch)
* AgentsOS, AIOS, AgentKernel, Sandlock: linked in section 4
* [Quilzo](https://github.com/Quilzo/Quilzo), [agent-governance](https://github.com/rsh1k/agent-governance)
