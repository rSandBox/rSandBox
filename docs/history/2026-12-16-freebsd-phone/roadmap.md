> **Superseded on 2026-12-16.** This is the first plan for rBSD, kept for
> reference only. The current design is in [../../architecture.md](../../architecture.md).

# Roadmap

Every phase ends with something that runs and is measured. Phases 1 to 3
happen in a virtual machine shaped like a phone, so the agent system, the GUI
and the web runtime are all working before any phone hardware is involved.
There are no dates here: the unknowns are large (hardware documentation, the
GPU driver, web compatibility), and a made-up schedule would be worse than
none. Sizes are relative: S, M, L, XL.

| Phase | Result | Size |
|---|---|---|
| 0. Baseline | A minimal FreeBSD 15.2 image for ARM64, built reproducibly, with its contents inventoried | S |
| 1. Agent plane | Agents, policy, audit and transactions running on the C base | M |
| 2. Rust in the kernel | Rust kernel code, the mediation hook, and phone device frameworks | L |
| 3. Shell and web | The agentic GUI and web apps as native apps, in a VM | L |
| 4. First phone | rBSD boots and works on physical hardware | XL |
| 5. All Rust | The C is gone; telephony and cameras arrive | XL |

## Development environment

The owner's PC is x86-64 Windows and rBSD is ARM64-only, so builds and tests
need an ARM64 environment. Three options, in order of speed:

1. **An ARM64 cloud machine** running FreeBSD (Ampere or Graviton instances):
   near-native builds, can host CI.
2. **An ARM64 single-board computer** as a build host.
3. **QEMU on the PC**: emulated, slow, but enough for boot tests and quick
   checks in Phases 0 to 2. Rust cross-compiling to FreeBSD needs a FreeBSD
   sysroot, so compilation itself happens on FreeBSD.

## Phase 0: Baseline

**Goal**: know exactly what "only what is required" means, as a list.

* Import FreeBSD 15.2 (`releng/15.2`) and strip it by the keep-list in
  research.md. Build with `WITHOUT_CDDL`, `WITHOUT_ZFS`, for `aarch64`.
* Write `rbsd-image`, the first Rust program in the tree: a TOML profile in,
  a phone-shaped image out. It replaces NanoBSD's 1,649 lines of shell and
  keeps its two ideas, a declarative profile and A/B partitions.
* Boot the image in QEMU (`virt` machine, UEFI). Inventory every binary,
  library and kernel module it contains. That inventory replaces the
  1.02-million-line upper bound with a real port list.
* CI on ARM64: build, run FreeBSD's Kyua tests, check reproducibility,
  generate an SBOM. Add cargo-deny, cargo-vet and the cargo-geiger gate.

**Exit criteria**: the image boots in QEMU; two builds are byte-identical;
the inventory is published; no CDDL or GPL-only file is present; CI is green.

## Phase 1: Agent plane

**Goal**: agents working on a phone-shaped system, with every action mediated
and reversible. The kernel is still C.

* Rust services, each jailed and confined with Capsicum: `agentd` (agents and
  activities), `policyd` (one gate for every caller), `auditd` (kernel audit
  plus the signed hash chain), `commitd` (transactions), `busd` (messaging),
  `leased` (resource leases), `llmd` (one inference service).
* Agent identity and the attenuation chain. Cells as thin jails from a
  read-only base with a writable tmpfs, bounded by rctl, with per-cell egress
  policy.
* The tool registry and the tool standard (architecture.md section 9):
  every capability exists once, as a tool, published through an MCP server
  ([rmcp](https://github.com/modelcontextprotocol/rust-sdk)).
* The built-in agents of architecture.md section 6, starting with Keeper and
  Guardian.
* A multi-agent benchmark in the VM: one thousand concurrent agents
  exchanging messages, with throughput, latency and memory published.
* The traffic test: an idle system emits no packets beyond the connectivity
  that was enabled.
* An agent card per agent, per nist-alignment.md.

**Exit criteria**: Keeper and Guardian complete real maintenance tasks in
the VM; every action is in the audit chain; the containment drill (kill,
revert, revoke) passes; the traffic test passes; the benchmark numbers are
published.

## Phase 2: Rust in the kernel

**Goal**: Rust code inside the kernel, with the mediation hook that cannot be
bypassed, and the device frameworks a phone needs.

* The kernel Rust setup: a custom target with `build-std`, `core` only,
  bindings generated from the C headers, and the single crate that holds
  `unsafe`.
* First components, chosen to be small and testable: the syscall table
  generated from `syscalls.master` with a mandatory mediation entry; audit
  hooks for Capsicum and rctl; then GPIO, PWM, I2C and SPI drivers for QEMU's
  PL061, PL022 and PL011 devices.
* The frameworks phones need, in Rust: pin control, clocks, regulators, MMC.
* A kernel fuzzing harness for rBSD's own syscalls on ARM64, since upstream
  syzkaller does not cover it.

**Exit criteria**: a test proves no syscall reaches its handler without the
mediation hook; kernel tests and fuzzing run in CI; the `unsafe` count is
tracked and does not rise.

## Phase 3: Shell and web

**Goal**: the product, in a VM: the agentic GUI with web apps as native apps.

* The compositor on virtio-gpu with CPU rendering, the touch pipeline on
  virtio-input, then the system UI: home, shade, quick settings, settings,
  activity, lock screen, and the agent sheet.
* The UI-for-agents interface: `ui.tree`, `ui.act`, `ui.observe`, `ui.speak`.
* Servo on rBSD: build it, confine each app in a jail in capability mode,
  implement install, lifecycle and the Tier 1 parity list in architecture.md.
* System apps (Settings, Clock, Gallery) as web apps on the same runtime.
* Privacy (architecture.md section 8): the network permission, sensor-use
  indicators, the Privacy view, partitioned storage and the Global Privacy
  Control signal in the engine.
* A design pass with mockups for the visual language, before the system UI
  is written.

**Exit criteria**: in the VM, boot to home; install a web app over the
network; twenty widely used web apps work; the agent operates apps through
the semantic tree; cold launch and frame-time targets are measured and
published; the traffic test passes with an app installed and idle; each app's
privacy summary is computed from the capabilities it used.

## Phase 4: First phone

**Goal**: rBSD on physical hardware. This phase starts by settling open
decision O1.

* The loader, eMMC storage, the display panel, touch, USB, Wi-Fi through a
  Rust driver for one chip whose firmware runs the MAC, Bluetooth, audio
  codecs, power management (PSCI suspend, battery, charging, thermal) and
  sensors.
* A GPU driver in Rust for that phone's GPU, or a decision to ship with CPU
  rendering.

**Exit criteria**: rBSD boots on the phone; touch works; Wi-Fi connects;
suspend and resume work; a day of use without a crash.

## Phase 5: All Rust

**Goal**: no C in the image.

* The userland ported through the pipeline in rust.md section 5, tool by tool.
* A libc in Rust for rBSD's own kernel interface (O6).
* The remaining kernel subsystems moved to Rust: scheduler, virtual memory,
  VFS, the network stack.
* Telephony (O5): data connectivity through a USB modem first, then voice and
  SMS. Cameras last.
* The C toolchain leaves the build.

**Exit criteria**: the image contains no C (measured); the Android comparison
in architecture.md sections 10 and 11 is published.

## Risks

| Risk | Why it matters | How it is handled |
|---|---|---|
| No documented phone SoC | Drivers cannot be written without documentation. Flagship phones are out of reach. | Phases 1 to 3 run in a VM; O1 is decided with evidence in hand. |
| The GPU driver | Without it the GUI renders on the CPU. | CPU rendering is the baseline; the GUI is designed to be fast without a GPU. |
| Web compatibility | Servo does not implement everything Chromium does. | Measured by a compatibility dashboard; top-100 web app list. |
| Bluetooth and telephony | New work in Rust; neither exists in FreeBSD in a usable form. | Late phases; data connectivity before voice. |
| Many agents at once | Unproven at scale anywhere. | Benchmarked in Phase 1, before anything depends on it. |
| A small team | The scope is large. | Each phase ships something that runs; nothing starts before its predecessor's exit criteria pass. |
| No upstream fuzzing on ARM64 | Unknown kernel bugs. | rBSD's own harness from Phase 2. |
| Patents and validation | Media codecs; FIPS. | Open decisions O3 and O4. |
