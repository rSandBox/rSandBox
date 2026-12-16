# History: the FreeBSD phone plan (2026-12-16)

The project was called rBSD at the time. It was renamed rSandBox on 2026-12-16.

This folder preserves the first plan for rBSD exactly as it was written on
2026-12-16. **It is superseded.** The current design is in
[../../architecture.md](../../architecture.md).

The first plan was a phone operating system derived from FreeBSD and rebuilt
in Rust. The owner then changed direction: rSandBox is now a native,
agent-first layer of cells **for Linux**, with no Docker-style daemon or
images. It has no features for Windows or macOS.

Why keep these files: the work was real, and three parts of it still apply.
The prior art on agent systems is in [../../research.md](../../research.md);
the Rust playbook is in [../../rust.md](../../rust.md); the NIST mapping is in
[../../nist-alignment.md](../../nist-alignment.md).

| File | What it held |
|---|---|
| [architecture.md](architecture.md) | The phone OS design |
| [roadmap.md](roadmap.md) | Its six phases |
| [freebsd-research.md](freebsd-research.md) | Which BSD, FreeBSD facts, and the measured FreeBSD 15.2 codebase |
| [census/](census/README.md) | The scripts that measured FreeBSD |

What is no longer true in any of them: FreeBSD is not the base, there is no
kernel to port, there is no phone target, there is no graphical interface, and
"ARM64 only" is replaced by "every machine Linux runs on".
