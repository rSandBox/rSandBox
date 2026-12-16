> **Superseded on 2026-12-16.** This is the first plan for rBSD, kept for
> reference only. The current design is in [../../architecture.md](../../architecture.md).

# rBSD architecture

Status: design, 2026-12-16. Nothing described here is built yet. Targets in
sections 10, 11 and 8 are goals with stated measurements, not results.

## 1. Goals and non-goals

| # | Goal | What "done" means |
|---|---|---|
| G1 | Lightweight | Only required features. Every component justifies its lines, memory and boot time. |
| G2 | Extremely fast | Faster than Android on the same hardware by the measurements in section 11. |
| G3 | Secure | Stronger than Android by the measurements in section 10. |
| G4 | Fully agentic by default | Agents are present on first boot; every system capability is a tool; system maintenance itself runs through the agent path. |
| G5 | Web apps are native apps | Full native parity for installed web apps; nobody builds apps for rBSD. |
| G6 | Everything in Rust | Kernel, userland, agents, GUI, loader. |
| G7 | ARM64 phones, new systems only | No laptop, no legacy hardware paths. |
| G8 | Reliable | Memory-safe code, crash-only services, atomic updates, rollback. |
| G9 | NIST-aligned | The mapping in nist-alignment.md. |
| G10 | Private by architecture | No ads, no tracking, no telemetry, no bloatware. Data stays on the device by default; anything that leaves is shown and consented. Section 8. |
| G11 | Every tool is a tool | Each capability exists once, as a tool behind the gate. GUI, command line and agents are front-ends. Section 9. |

Non-goals: laptops, desktops and servers as product targets; x86 and RISC-V;
Android package compatibility; ZFS and DTrace; a legacy BIOS and old I/O.

**One consequence to accept explicitly.** Web apps are the only app model, so
an app that does not exist as a web app does not run on rBSD. rBSD does not
run Android packages: that would require Android's C++ runtime and Linux
compatibility, which breaks G6.

## 2. Platform baseline

| Kept | Dropped |
|---|---|
| AArch64 (ARMv8-A), GICv3, ARM generic timer, PSCI firmware calls | x86-64, 32-bit ARM, RISC-V and their crypto assembly |
| UEFI boot or U-Boot with a signed device tree | BIOS, MBR, 32-bit ABI compatibility, Linux compatibility |
| Device tree; ACPI only where firmware provides it | PS/2, VGA text modes, IDE, SATA, NVMe, PCI as a core feature |
| eMMC and UFS storage, I2C, SPI, GPIO, clocks, regulators | Floppy, ISA, LPC, TPM 1.2 |
| Touch (HID over I2C, USB), power and volume keys | Laptop keyboards, trackpads, docking, external displays |
| xHCI and DesignWare USB, including device mode | EHCI, UHCI and OHCI |
| Wi-Fi through a chip whose firmware runs the MAC | The Linux Wi-Fi drivers (C, 605k lines on a 101k-line compatibility layer) |
| Bluetooth, audio codecs, sensors, battery and charging | Printing, PPP, NIS, RPC, Kerberos |

FreeBSD has no drivers for flash-storage controllers, cellular modems,
cameras or phone sensors, and almost none for phone GPUs. Those are written in
Rust. This is the largest and riskiest part of the project; see roadmap.md,
open decision O1.

## 3. Layers

```
  rbsd-shell   the agentic GUI: compositor, system UI, agent surface
  ---------------------------------------------------------------------------
  rbsd-web     web apps as native apps: one engine, one sandbox, app runtime
  ---------------------------------------------------------------------------
  agent plane  agentd · policyd · commitd · auditd · busd · leased · llmd
  ---------------------------------------------------------------------------
  base userland (Rust)  supervisor and init · shell · networking · packages
                          · keystore · settings · telephony · sensors
  ---------------------------------------------------------------------------
  kernel (FreeBSD-derived, moving to Rust)
      sched · vm · vfs · net · device frameworks
      jail · Capsicum · MAC · rctl · audit · pf · keystore hooks
  ---------------------------------------------------------------------------
  Rust UEFI loader · signed read-only root · encrypted data · A/B partitions
```

Each layer only talks to the layer below through a capability-checked
interface. There is no shared all-powerful "system server".

## 4. Web apps are native apps

### One engine instead of three runtimes

Android runs apps on ART (Java and Kotlin), the NDK (native code) and a
WebView, and every app may ship its own native libraries. rBSD has one
application runtime: a web engine. Apps cannot ship native code. They ship
HTML, CSS, JavaScript and WebAssembly, executed inside one hardened engine.

The engine is [Servo](https://github.com/servo/servo), the browser engine
written in Rust and stewarded by Linux Foundation Europe (MPL-2.0). Writing a
browser engine is out of scope; evaluating and hardening Servo on rBSD is
Phase 3 of the roadmap.

### An app is an installed web app

* **Installed web app.** Any site with a [Web App Manifest](https://www.w3.org/TR/appmanifest/) and a service worker can be installed from its page or through the catalog. This is how the existing web becomes the app ecosystem without anyone writing for rBSD.
* **Packaged web app.** For offline-first or catalog-distributed apps: a signed archive holding manifest, resources and service worker, served from its own `app://` origin. Updates are signed.
* **System apps are web apps.** Settings, Phone, Messages, Camera, Gallery and Clock are built on the same runtime, with access to the rBSD extension API. rBSD proves its runtime is good enough for its own apps.

### What "full support" means

The definition of done for G5. Tier 1 blocks the first release.

| Tier 1: launch-blocking | Tier 2: next |
|---|---|
| Install with icon, name, theme and splash | Web Push through rBSD's relay or a self-hosted one |
| Standalone display with no browser chrome; safe areas and cutouts | Background sync, limited by policy |
| Launch, resume, suspend, and restore after a kill | Web Bluetooth, USB, serial and HID, capability-gated |
| Back gesture and system navigation | Contacts, calendar and photo pickers |
| Runtime permissions: camera, microphone, location, notifications, storage | WebGPU and WebRTC, when the engine supports them |
| System notifications | Payment Request, app shortcuts, autofill |
| Web Share and Share Target: apps exchange content | Virtual keyboard, audio session priority |
| File pickers and File System Access | Accessibility tree for assistive technology and for agents |
| Keyboard, input methods, text selection, clipboard | |
| Offline through service workers; persistent per-app storage | |
| `fetch`, WebSockets, WebAssembly, IndexedDB, fullscreen, orientation, wake lock, badge | |
| Deep links: an app is the handler for URLs and schemes | |

Compatibility is measured, not assumed: a dashboard tracks the engine's
web-platform-tests pass rate and a list of the 100 most-used web apps.

### How an app is confined

| Android | rBSD |
|---|---|
| One UID per app; SELinux domain; seccomp-BPF filter | One jail per app: its own UID, read-only base mounted with nullfs, its own encrypted storage, an MAC label naming the app |
| The renderer and GPU processes are sandboxed | The engine's content processes run in the app's jail **in Capsicum capability mode**: no ambient authority, only the file descriptors they were handed |
| App permissions checked by the framework | The same policy gate that agents use (`policyd`), so no interface bypasses a rule |
| Apps ship native libraries | Apps cannot ship native code |
| Google Play services hold broad system privileges | No component has privileges beyond its declared capabilities |

Known limitations, stated plainly: DRM-protected streaming video (for example
Netflix in HD) depends on content-decryption modules rBSD will not have. H.264
and AAC have patent-licensing costs (open decision O4). Some sites degrade or
block unfamiliar engines.

## 5. The GUI: rbsd-shell

### Principles

1. **One thing on screen.** One foreground app, edge to edge. The system UI is a thin layer: status bar, gesture area, notification shade, quick settings, agent surface.
2. **The agent is a surface, not an app.** An edge swipe opens it as a sheet over whatever is on screen. It understands the screen semantically and can act on it. Touching the screen hands control back instantly.
3. **Navigate without chrome.** Back: edge swipe. Home: swipe up. Recents: swipe up and hold. Shade: swipe down. Agent: swipe in from a bottom corner. Everything also works by keyboard and switch access.
4. **Only what is required.** No desktop, no free-form windows, no theming engine beyond light, dark and one accent colour.
5. **A visible trail.** The Activity view lists what agents did, with what was approved, and what can be reverted.

### Information architecture

| Surface | Contents |
|---|---|
| Home | App grid; agent cards showing running activities with approve and revert |
| Agent sheet | Conversation, the plan the agent is proposing, what it can see and do |
| Shade | Notifications; agent results awaiting a decision |
| Quick settings | Connectivity, brightness, battery, do-not-disturb, agent pause |
| Activity | Chronological record of agent actions; each entry is revertible if its transaction allows |
| Settings | Connections, display, sound, apps and permissions, agents and autonomy, privacy, accounts, system update |
| Lock screen | Time, notifications, agent-at-a-glance; agent actions need unlock |

"Unique" comes from the agent being the thread through every screen: anything
visible can be asked about, and anything an agent changes is shown and
reversible. The visual language (typography, spacing, motion, icon set) is a
separate design task with mockups, before any system UI is written.

### Built in Rust

| Part | Candidate | Why |
|---|---|---|
| Compositor | [Smithay](https://github.com/Smithay/smithay), a Wayland compositor library in Rust | Standard Wayland clients work; no X11 |
| Rendering | vello or tiny-skia for CPU; wgpu once a GPU driver exists | Runs on any display before the GPU driver is written |
| Text | cosmic-text or parley | Pure Rust shaping and layout |
| System UI toolkit | iced or a small retained-mode engine | Pure Rust |
| Input pipeline | New: touch to gestures over the kernel's evdev-compatible interface | libinput is C |

### The UI-for-agents interface

Agents do not click pixels. The compositor exposes the accessibility tree of
whatever is on screen, including web apps through the engine's accessibility
tree, with stable node identifiers. Four calls cover it: `ui.tree()`,
`ui.act(node, action)`, `ui.observe(filter)` and `ui.speak(text)`. Every
`ui.act` passes the policy gate and is audited like any other tool call. While
an agent acts, a visible indicator shows it; a touch suspends it. Apps that
draw only to a canvas fall back to a screenshot plus a vision model.

## 6. The agent model

Four abstractions, enforced in the kernel:

| Abstraction | What it is | Enforced by |
|---|---|---|
| **Agent** | A long-lived principal with a key pair, a declaration (purpose, capabilities, tools, budget) and an autonomy tier. Each agent owns a jail, a UID and an MAC label, so everything it creates is attributable. | Kernel: jail, MAC label, audit session |
| **Activity** | One unit of work: plan, act, verify, then commit or revert. It runs in a **cell**, a fresh thin jail built from the read-only base with a writable tmpfs, under rctl limits. | Kernel: rctl, Capsicum |
| **Capability** | A typed, delegable right that can only be narrowed: a Capsicum file capability, a path scope, a network endpoint, a tool. | Kernel: Capsicum, pf, MAC |
| **Transaction** | The only way an activity changes the phone: a staged change set that `commitd` applies atomically after the policy decision and, where required, the person's approval. The undo record is written before the change. | Kernel: action journal, A/B partitions |

Agents never write the real system directly. Their work is staged in a cell
and committed as a transaction. This is the "undo before action" principle
from the author's revoco and retie projects, made a property of the kernel.

### The mediation path

Every tool call, from an agent, from the GUI, from the shell, or from an app,
walks one path:

```
caller identity  ->  policyd decision  ->  approval if required
                  ->  budget and taint checks  ->  audit record is writable
                  ->  execute in a cell  ->  record result
```

"An agent does nothing it cannot record": if the audit log cannot be written,
the call is refused. Refuse rather than warn.

### Identity

Every agent credential is derived by signed attenuation from a human login
(the provenance chain of the author's veritrail project). A child agent's
rights are the intersection of its own declaration and its parent's; its
budget is the smaller of the two. The kernel refuses anything outside the
chain and records the refusal.

### Built-in agents

| Agent | Job | Autonomy |
|---|---|---|
| Assistant | The agent surface: answers, operates apps, runs tasks on request | Asks before anything outside its grants |
| Keeper | Updates, storage, battery, backups: proposes, and applies after approval for restarts | Reversible actions unprompted |
| Guardian | Watches other agents and the audit log; raises anomalies | Read-only |
| Router | Installs web apps the person asks for | Asks before installing |
| Auditor | Reviews transactions before commit | Read-only; its opinion gates high-impact commits |

Autonomy is earned: an agent gains a tier by passing adversarial tests with
planted instructions, never by declaration.

### Fully agentic by default

1. The agent surface exists on first boot. The default model runs on the
   device; a cloud model is used only with explicit consent.
2. Every system capability is a tool behind the mediation path.
3. System maintenance is agents using those tools. There are no privileged
   maintenance scripts that bypass the gate.
4. Apps offer tools. A web app's manifest may declare actions the Assistant
   can call, so apps are both interfaces and capabilities.

## 7. Many agents at once

| Problem | Mechanism |
|---|---|
| Isolation | Process per trust domain, task per agent. Orchestrators run in their own jails; each agent is an actor handling one message at a time, so its state needs no locks. Tool execution, tokenisation and inference run in separate jailed processes under Capsicum and rctl. |
| Talking | `busd`: a publish-subscribe bus in which topics are access-controlled objects. An agent publishes or subscribes only to topics in its grants. Every message is attributed, logged in the hash chain and rate-limited. |
| Shared resources | `leased`: leases on host resources such as the package database, network settings or a service. A write lease is exclusive and expires. Conflicts surface at commit, because each transaction records the preconditions it observed at plan time. |
| Retries | Idempotency keys (Begun, In-doubt, Repeat-of) so an action retried after a crash happens once. |
| Delegation | A supervisor spawns children with attenuated rights and a smaller budget, charged to the starter. Chain depth is bounded. |
| Load | Bounded mailboxes everywhere; `send().await` is the backpressure. |
| The phone is small | One inference service (`llmd`) holds one copy of each model's weights and schedules all agents' requests against it, so weights are not duplicated per agent. A concurrency budget caps live activities by device class and thermal state. Agents pause at screen-off unless granted background budget. |
| Cost by consequence | Reversible work runs unprompted in throwaway cells with a small model; irreversible or unknown work gets the strongest model and a person. |

None of the prior art, including the author's own tools, models this; it is
new work and is prototyped early in the roadmap.

## 8. Privacy by architecture

The requirement: extreme privacy, because that is what an OS with agents
needs. No bloatware, no ads, no tracking. The only data flows are those the
person, or an agent the person authorised, started.

### What is absent, by rule

Advertising identifiers, analytics, telemetry, crash reports that leave the
phone unreviewed, promotional apps, proprietary components, and any need for
an account. The image contains only what the public keep-list admits.

### Data stays on the device

* Storage is encrypted at rest. Each app has its own key, bound to the
  person's credential and to hardware where the phone has it.
* The default language model runs on the device. Contexts, memories and agent
  histories are stored locally, encrypted, per agent.
* Agent conversations can be incognito: nothing is kept beyond the action
  record, which holds metadata, never content.

### Data that leaves is shown and consented

* **Agents.** Each agent card states whether it uses an on-device or a cloud
  model and which classes of data may leave. A cloud model needs explicit
  consent, per agent, revocable at any time.
* **Apps.** A network permission per app (deny, ask, allow), with local
  network as a separate permission. An app without network permission has no
  interface through which to reach the network.
* **Agents.** Egress is default-deny: an agent reaches only the endpoints in
  its grant.
* **Updates.** Requests carry the version, the channel and a rotating random
  identifier, never a device identifier.

### In use, it is visible

* One permission system serves apps and agents alike: the policy gate. Camera,
  microphone, location, contacts, photos, files and sensors are capabilities.
* The status bar shows when the camera or microphone is in use.
* A Privacy view, built from the audit chain the OS already keeps, shows
  which app or agent used which capability, when. Apps cannot edit it.

### Tracking on the web is contained structurally, not by blocklists

* Storage is partitioned per top-level site, so a tracker present on many
  sites sees a different identity on each.
* Third-party storage access is denied by default.
* The engine sends the Global Privacy Control signal and uses a strict
  referrer policy.
* All rBSD phones report one user agent string. High-entropy client hints are
  off unless an app asks and the person allows.
* Encrypted DNS is on by default, with a resolver the person chooses at setup.
* The Wi-Fi address is randomised per connection, where the chip's driver
  supports it.
* WireGuard is built in, with a kill switch, for an always-on VPN.

rBSD does not alter pages to remove the ads a site shows itself; that is the
site's own content (open decision O7).

### Private from agents too

* Agents see the screen and the phone's data only within their grants.
* **Private Space.** Apps and data the person marks private are invisible to
  agents and locked behind authentication.
* One tap in quick settings pauses every agent.

### Proved, not promised

* **A traffic test in CI.** An idle system with no apps and no tasks emits no
  packets beyond the connectivity the person enabled. A new outbound flow
  fails the build until it is on a public allow-list with a written reason.
* **Every tool and app declares its network use** in its manifest. The
  declaration is checked against observed behaviour.
* **A per-app privacy summary** is computed from the capabilities an app
  actually used, not from developer promises.

## 9. Every tool is a tool

The requirement: every tool made for the OS is agentic, and extremely secure,
fast and private.

**The rule: a capability exists once, as a tool.** Settings, networking,
files, apps, updates, messaging, telephony: each function is implemented once
as a Rust function with a tool descriptor, registered in one registry, and
reachable only through `policyd`. The GUI, the command line and the agents are
three thin front-ends to that single implementation. This is Quilzo's "three
ways in, one set of rules".

What it buys: one policy for every caller; one test suite per capability; an
agent can do anything the person can do and nothing more; nothing bypasses
the audit.

**The tool standard.** A tool is admitted to the registry only if it has all
of these:

| Property | Requirement |
|---|---|
| Descriptor | Typed inputs and outputs, published for discovery through MCP |
| Capabilities | Declares exactly what it needs: paths, devices, network endpoints |
| Privacy | Whether any data leaves the device. The default is none. |
| Reversibility | Reversible, irreversible or unknown; this decides whether it asks a person |
| Safety | Memory-safe; inputs fuzzed; no `unsafe` outside the framework crate |
| Speed | A latency budget, measured in CI; a regression fails the build |
| Audit | Writes its record through the gate, or does not run |

Command-line programs are front-ends over the same tools, so the command line
carries the same guarantees.

## 10. Security against Android

### Where rBSD is designed to be stronger

| Layer | Android | rBSD |
|---|---|---|
| Language of the trusted base | Kernel, HALs, codecs, the runtime and libc in C and C++; system services and apps in Java and Kotlin. Rust since 2021, about 5 MLoC. | Rust throughout; all `unsafe` in one framework crate, counted in CI |
| Attack surface per app | Each app may ship native libraries | Apps cannot ship native code |
| App confinement | UID per app, SELinux, seccomp-BPF | Jail per app **and** Capsicum capability mode with no ambient authority |
| Privileged components | Google Play services hold broad system privileges | None; every daemon is a jailed Rust process |
| Agents | A proprietary assistant layered on top | First-class principals with attenuated credentials, mediated tools and a tamper-evident trail |
| Audit | Vendor logs | Kernel audit plus a signed hash-chained action log, fail-closed |
| Code volume | Tens of millions of lines in the platform | About 2.8 million lines to port, then Rust |

### Where Android is stronger today

Fifteen years of hardening, monthly security updates across the ecosystem,
and industrial-scale fuzzing. rBSD has none of that yet. It earns assurance
the same way: fuzzing from the first line, proofs on the mediation path,
reproducible builds, and independent audits.

### What would justify "more secure than Android"

Measured, published, and reproducible: the `unsafe` line count and its share;
fuzzing coverage of every parser; verified-boot and signed-update tests; the
results of an independent audit; and a public record of vulnerabilities and
their fix times.

## 11. Speed

Targets, to be measured against Android on the same hardware or published
side by side on hardware of the same class:

| Measurement | Target |
|---|---|
| Cold boot to lock screen | under 3 s |
| Memory with the system idle at the home screen | under 200 MB |
| Cold launch of an installed web app to first frame | under 500 ms |
| System UI frame time | within the display's refresh interval (16.7 ms at 60 Hz, 8.3 ms at 120 Hz) |
| Processes running idle | under 25 |
| Mediation overhead per tool call | under 100 µs |
| Agent pause to screen-off | no agent wake-ups unless granted background budget |

Why the design allows this: there is no Java runtime to warm, no JIT, no
preload of large managed heaps, no proprietary services stack; services are
statically linked and start only on demand. Why it is not automatic: without
a GPU driver the GUI renders on the CPU, and a web engine has its own start-up
cost that a pre-warmed process pool must hide.

## 12. Reliability

* **Memory safety** in every layer, with the `unsafe` boundary in one crate.
* **Crash-only services** under one supervisor: each daemon persists its intent before acting and recovers on restart. No daemon depends on a clean shutdown.
* **No hidden state**: the kernel action journal makes every committed transaction replayable, and every agent action traceable.
* **Atomic updates with rollback**: two system partitions, like NanoBSD's A/B scheme; an update either boots or the previous partition is booted.
* **Verified before release**: differential tests against the C implementation while it exists; Miri, Kani and cargo-fuzz in CI; kernel fuzzing on ARM64, which upstream syzkaller does not cover.

## 13. Open decisions

| # | Decision | Needed by | Current recommendation |
|---|---|---|---|
| O1 | The first physical phone. It needs a SoC with public documentation, eMMC or SD storage, a Wi-Fi chip with firmware MAC, and a USB modem. | Phase 4 | Decide after Phases 1 to 3, which run in a VM. Flagship phones are out of reach without vendor documentation. |
| O2 | Whether any C driver may be used temporarily during hardware bring-up. | Phase 4 | None in the shipped system; revisit only if bring-up stalls. |
| O3 | Cryptography with FIPS validation (aws-lc-rs, a C core validated on Linux only) or pure Rust (RustCrypto, not validated). | Phase 2 | Pure Rust for everything; revisit if a deployment requires validation. |
| O4 | Media codecs under patent licences (H.264, AAC). | Phase 3 | Open codecs first (AV1 through rav1d); licence decision later. |
| O5 | When cellular voice and SMS are in scope. | Phase 5 | Data connectivity first; voice and SMS last, as the highest-risk item. |
| O6 | How the libc is replaced. | Phase 5 | Port FreeBSD's libc behaviour into a Rust libc, ABI-compatible with rBSD's own kernel only. |
| O7 | Whether rBSD offers optional blocking of the ads a web page shows itself. | Phase 3 | Not in the image. rBSD removes no page content by default; a list the person adds is a later option. |
