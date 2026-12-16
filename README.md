# rBSD

**rBSD is a phone operating system derived from FreeBSD and rebuilt entirely
in Rust: very lightweight, designed to be faster and more secure than Android,
with AI agents built in by default and web apps running as native apps.**

Status: research and design complete (2026-12-16). There is no code yet.
Phase 0 in [docs/roadmap.md](docs/roadmap.md) is next.

## What it is

* **A phone OS.** ARM64 only. Phones only. New systems only; there is no
  laptop variant and no legacy hardware path.
* **Very lightweight.** Only required features. Of FreeBSD's 22.1 million
  lines of C, about 2.8 million are worth porting. The rest is dropped.
* **Everything in Rust.** Kernel, userland, agents, GUI, loader.
* **Web apps are the apps.** Any web app installs as a real native app with
  full native integration. Nobody builds apps for rBSD.
* **Agents are built in.** Agents are first-class parts of the OS, present on
  first boot, many of them working together, every action mediated, audited
  and reversible.
* **Its own GUI.** An agentic interface with only the features a phone needs.
* **Private by architecture.** No ads, no tracking, no telemetry, no
  bloatware. Data stays on the device by default; anything that leaves is
  shown and consented, and a test proves an idle system emits nothing
  unexpected.
* **Every tool is a tool.** Each capability is implemented once, as a tool
  behind one policy gate. The GUI, the command line and the agents are
  front-ends to the same code.

## Decisions

All taken with the owner on 2026-12-16.

| # | Decision |
|---|---|
| D1 | Base the system on FreeBSD and NanoBSD's model: a declarative profile builds a minimal image with A/B partitions. |
| D2 | License: AGPL-3.0-or-later. FreeBSD's BSD-licensed code may be used under it with notices. CDDL, GPL-only and unwaived 4-clause code are excluded. See [NOTICE](NOTICE). |
| D3 | Only required features. No bloat. |
| D4 | Everything in Rust. |
| D5 | Agents are built in by default and many work together. |
| D6 | Follow NIST guidance throughout. |
| D7 | No ZFS and no DTrace: not needed, and CDDL-licensed. |
| D8 | ARM64 only. No x86, no RISC-V. |
| D9 | Phones only. No laptop variant. |
| D10 | Web apps run as native apps, with full support. |
| D11 | rBSD has its own agentic GUI: only required features, elegant, easy to navigate, unique. |
| D12 | Very lightweight, extremely fast, more secure than Android, reliable. These are goals with measurements, not claims. |
| D13 | Extreme privacy: no ads, tracking or telemetry; data stays on the device by default. |
| D14 | Every tool made for the OS is agentic, and secure, fast and private by one tool standard. |

## By the numbers

Measured from the FreeBSD 15.2 release source on 2026-12-16; method in
[docs/research.md](docs/research.md).

| | Lines of C |
|---|---|
| FreeBSD 15.2 source tree | 22,135,734 |
| Kernel core without ACPICA, plus ARM64 | about 1,370,000 |
| Phone device support that exists in FreeBSD | about 370,000 |
| Userland upper bound | 1,023,416 |
| **Worth porting** | **about 2.8 million, 12% of the tree** |
| Replaced by existing Rust projects instead of ported | about 2.5 million |

FreeBSD has no drivers for phone flash storage, cellular modems, cameras or
GPUs, and no display server, toolkit or browser. Those are written in Rust.

## Documents

| Document | Contents |
|---|---|
| [docs/research.md](docs/research.md) | Which BSD and why; FreeBSD facts; the measured codebase; prior art; lessons from Quilzo and the author's agent-governance tools |
| [docs/architecture.md](docs/architecture.md) | The design: platform, layers, web apps as native apps, the GUI, the agent model, many agents at once, privacy, the tool standard, security and speed against Android, open decisions |
| [docs/rust.md](docs/rust.md) | What Rust buys, the safety architecture, a 36-item playbook, what C-to-Rust tools can and cannot do, the porting pipeline |
| [docs/nist-alignment.md](docs/nist-alignment.md) | Each design primitive mapped to its NIST source |
| [docs/roadmap.md](docs/roadmap.md) | Six phases with exit criteria; risks |
| [tools/census/](tools/census/README.md) | The scripts that measured FreeBSD, kept so the numbers can be reproduced |

## Rules of the project

1. Only what is required. Every component justifies its lines, memory and boot time.
2. No C in the shipped image.
3. No agent has ambient authority. Every capability is granted, narrowable and attributable.
4. Every change is a transaction: the undo is planned before the action, and the audit record is written or the action is refused.
5. Refuse rather than warn.
6. Nothing leaves the phone uninvited. No telemetry, no tracking, no
   advertising identifier. The traffic test fails the build otherwise.
7. A capability exists once, as a tool behind the gate.
8. Measured, not claimed. "Faster and more secure than Android" is said only
   when the numbers are published.

## License

AGPL-3.0-or-later; see [LICENSE](LICENSE). rBSD derives from FreeBSD; its
notices are kept, and the licence policy is in [NOTICE](NOTICE).
