# Rust in rBSD

Evidence gathered on 2026-12-16; sources in section 8. rBSD is written in
Rust for one reason: it is the only mature language that lets a small team
remove whole classes of bugs at compile time without giving up C-level
control. This document records what that buys, how rBSD uses it, and what
automated C-to-Rust tools can and cannot do.

## 1. What Rust buys, with evidence

| Claim | Evidence |
|---|---|
| Memory-safety vulnerabilities fall by orders of magnitude | Android: about 5 MLoC of Rust; rollback rate about 4 times lower than C++; 0.2 versus about 1,000 memory-safety vulnerabilities per MLoC; about 4% of the Rust code is `unsafe`. [Google, 2025-11-13](https://blog.google/security/rust-in-android-move-fast-fix-things/) |
| Data races, use-after-free and double free need `unsafe` | One `&mut` or many `&`; `T: Sync` if and only if `&T: Send`. [Rustonomicon](https://doc.rust-lang.org/nomicon/send-and-sync.html) |
| Performance is comparable to C | Rust-for-Linux drivers are mostly within 20% of C; the outlier was 11 times slower for missing acceleration features, not the language. [;login:, ATC '24 study](https://www.usenix.org/publications/loginonline/empirical-study-rust-linux-success-dissatisfaction-and-compromise) |
| Rust can beat C in real services | Pingora serves over a trillion requests a day with about 70% less CPU and 67% less memory than the nginx-based service it replaced. [Cloudflare, 2022-09-14](https://blog.cloudflare.com/how-we-built-pingora-the-proxy-that-connects-cloudflare-to-the-internet) |
| A kernel can confine its `unsafe` to a small framework | Asterinas keeps all `unsafe` in one framework of about 15 KLoC, 14% of the kernel. It cites trusted-computing-base shares of 62% for Theseus, 43% for Tock and 66% for RedLeaf. [Asterinas, 2025-06-04](https://asterinas.github.io/2025/06/04/kernel-memory-safety-mission-accomplished.html) |
| Rust can be verified to the level of proofs | Linux's Rust Binder deserializer was proven to return a valid object or `EINVAL` and never panic, using Charon, Aeneas and Lean 4. [Runtime Verification, 2026-08-05](https://runtimeverification.com/blog/verifying-linux-rust-code-from-binder-to-lean4) |

Where Rust loses: binaries are larger (even a trivial driver grew 33%), compile
times are long, and review is a bottleneck (280 hours on average in 2023).

And the warning that shapes the design: **safe Rust does not make a kernel
safe.** The ATC '24 study found 25 bugs in early Rust drivers, including 6
soundness and 3 thread-safety bugs in the safe-abstraction layer itself. What
matters is the size and design of the `unsafe` boundary.

## 2. The safety architecture: the framekernel split

1. **One crate holds all `unsafe`.** Every other crate carries
   `#![forbid(unsafe_code)]`. The audit surface shrinks to the framework.
2. **No raw C bindings outside abstraction crates.** This is Rust-for-Linux's
   core rule: leaf code touches only safe abstractions, never `bindings`.
3. **Every `unsafe` is justified in place**: a `# Safety` section on every
   `unsafe fn`, a `// SAFETY:` comment on every `unsafe` block, lints
   `unsafe_op_in_unsafe_fn` and `clippy::undocumented_unsafe_blocks` denied.
4. **Every struct that wraps raw memory has private fields and a written
   invariant.** The invariant holds by construction.
5. **An `unsafe` budget**, counted by cargo-geiger in CI, that can only go
   down. New `unsafe` must remove at least as much elsewhere.

## 3. The playbook

Ordered by impact. Each item states what it buys.

### Safety

1. Framekernel split (section 2): one crate holds all `unsafe`.
2. Constructors and `Drop` for C-style resources; errors as `Result`.
3. `# Safety` and `// SAFETY:` everywhere; `#[expect]` rather than `#[allow]`.
4. Private fields and documented invariants on every raw-memory wrapper.
5. cargo-geiger gate in CI, ratcheted down.
6. Miri on every abstraction's tests; Kani harnesses on parsers and deserializers: undefined behaviour and panics are caught before hardware.
7. Fallible allocation only (`try_reserve`, `try_new`): no out-of-memory aborts on kernel paths.
8. Errors as `#[non_exhaustive]` enums; `#[repr(u32)]` only at the syscall edge; `#[must_use]` on results: no errno plumbing, no ignored errors.
9. RAII guards for pages, locks, capabilities and jail references: release is guaranteed on every path.

### Kernel

10. Typestate for jail, capability and file-open lifecycles: illegal transitions do not compile.
11. Newtypes for all handles and flags.
12. A macro-generated syscall table where each entry is (number, mandatory mediation hook, handler): mediation cannot be bypassed by forgetting to call it.
13. `Send` and `Sync` as API contracts; `PhantomData<*mut ()>` for jail-bound handles.
14. Custom target spec with `build-std`: `core` and `alloc` compiled with kernel flags.
15. `panic=abort` (`immediate-abort` where possible); panics are fatal and logged.
16. Slab allocator with per-CPU magazines and lock-free cross-CPU free.
17. Locks whose guards yield `&mut`; lock order enforced by design, checked in debug builds.
18. Per-CPU, cache-line-padded hot-path data.
19. An interrupt-context token type: only interrupt-safe APIs accept it, so nothing sleeps or allocates there.
20. Kernel threads and completions in the kernel, not async: blocking on hardware is normal there.
21. `overflow-checks` on in debug; every checked hot loop is audited.

### Performance

22. Release profile `lto="fat"`, `codegen-units=1`, `opt-level=3`; Cargo's defaults (`lto=false`, 16 units, `panic="unwind"`) are wrong for an OS.
23. Profile-guided optimisation on syscall and UI microbenchmarks.
24. `repr(C)`, `repr(transparent)` or `repr(uN)` on every ABI type; `core::ffi` integers.
25. MMIO only through volatile wrapper types; `addr_of` on packed structs.
26. Hardening that costs nothing: full RELRO, stack protector, shadow-call-stack on AArch64.
27. Const generics for ring sizes and page orders: bounds checked at compile time.
28. Bounded queues and backpressure on every producer-consumer path: overload degrades instead of exhausting memory.

### The agent host

29. Process per trust domain, actor per agent (section 6).
30. Capabilities as owned, non-`Clone` tokens; a typed `SendPermit<SRC, DST>` is required to message another agent.
31. cap-std `Dir` for path access; Capsicum and rctl per jail, so the kernel enforces what the types promise.

### Assurance and supply chain

32. Fuzz every parser (ELF, device-tree, packets, IPC, web input) with cargo-fuzz and AddressSanitizer.
33. cargo-vet, cargo-deny, cargo-audit, `--locked`: dependencies are reviewed and policy-checked.
34. Reproducible builds (`--remap-path-prefix`, fixed `-C metadata`) and an SBOM.
35. Syscall and UI benchmarks in CI with a regression gate: parity with C is measured, not assumed.
36. A written safety standard: validity versus safety invariants, and honest suppressions.

## 4. C to Rust: what the tools can and cannot do

The brief assumed tools exist that convert C to Rust "very fast". They exist,
and the mechanical conversion is fast. Everything after it is not.

| Tool or report | Status | What it shows |
|---|---|---|
| [c2rust](https://github.com/immunant/c2rust) | v0.22.1 (2026-02-11); the only maintained transpiler | Needs `compile_commands.json`. C99 only. Output is `unsafe`, raw-pointer-heavy Rust, preprocessed per platform, with function-like macros expanded. Cannot translate `setjmp`/`longjmp`. Real ports: dav1d to rav1d, libexpat, libyaml, bzip2, lua, and Trifecta's zlib-rs, bzip2-rs and zstd. |
| c2rust `xcheck` | restored in 0.22.0 | Dynamic, not static: it logs function entry, exit and return, then diffs traces. Only executed paths are checked. |
| `c2rust-analyze`, `c2rust-postprocess` | research prototype; LLM cleanup that "can introduce errors" | Automatic safening is partial. |
| Google's giflib port | about 3 KLOC, one prompt plus expert fixes at the FFI boundary | Verified with 30 million real GIFs compared bit-for-bit and a six-day differential fuzz to 200 million iterations. The Rust build was immune to an upstream CVE. [InfoQ, 2026-09-27](https://www.infoq.com/news/2026/09/c-rust-rewrite) |
| Google at scale | agents "migrating C/C++ codebases to Rust across Google", up to 800K+ lines for the Fuchsia Zircon kernel | Rewrites get "rigorous automated and manual auditing, emulation testing, and review". No timeline or safety numbers; the model is not generally available. [Google, 2026-09-30](https://blog.google/innovation-and-ai/models-and-research/gemini-models/gemini-4-argon) |
| Microsoft | research goal of "1 engineer, 1 month, 1 million lines of code" | "Windows is NOT being rewritten in Rust with AI." [Hacker News](https://news.ycombinator.com/item?id=46360955) |
| Vendor self-reports | marketing, not independently verified | Blitzy: dnsmasq, 86K lines in 3 days, "90% done"; curl, 215K lines in 5 days with eleven CLI flags unwired; BlueZ with 272 `unsafe` blocks unaudited. [The New Stack](https://thenewstack.io/ai-agents-rust-migration) |
| "C-to-Rust Fallacy" | [arXiv 2609.25682](https://arxiv.org/abs/2609.25682) | Of 464 outputs from four tools on 116 buggy C programs, 342 did not compile, 177 kept the original bug and 77 added new ones. |
| C2SaferRust | [arXiv 2501.14257](https://arxiv.org/abs/2501.14257) | c2rust plus an LLM cut `unsafe` code by up to 28%. |
| ACToR | [arXiv 2510.03879](https://arxiv.org/abs/2510.03879) | An adversarial differential-fuzzing loop got over 90% of tests passing on 63 utilities. |
| R2C2 | [arXiv 2611.18036](https://arxiv.org/abs/2611.18036) | Machine-checked proofs that the Rust refines the C; 486 of 519 translations proved. |
| Commercial migrators | none for C to Rust | Amazon Q handles Java and .NET only and retires its transformations on 2027-04-30. CodeConvert works file by file at 25,000 characters. |

Throughput: c2rust takes minutes to hours per subsystem. LLM agents reach
roughly 29 to 43 KLoC per day of wall-clock time on incomplete results. **No
verified multi-million-line port has ever been published.**

The human work that remains: a 3-KLOC library still needed expert fixes.
Trifecta spent "over a year" cleaning c2rust's zstd output. And, from
Blitzy's own CTO: "When the AI that writes the code also writes the tests,
passing tests can just mean the code agrees with itself."

## 5. The pipeline

For each slice of FreeBSD code:

1. **Slice at a C ABI boundary.** One tool, library or leaf kernel subsystem at a time. The rest stays C until its turn.
2. **Mechanical pass.** c2rust on a clang build database. For kernel code, `--emit-no-std --emit-modules` with `build-std=core`, linked back as a C-ABI object.
3. **Validate before any cleanup.** Run FreeBSD's own Kyua and ATF suites, plus differential tests against the C build on real inputs, plus Miri.
4. **Safening loop, behind the same tests.** `c2rust-postprocess`, then `clippy --fix` one lint at a time, then an agentic tool gated on compile, tests and Miri. Kani or Verus on small critical functions. Code that cannot be proven stays `unsafe` behind a documented boundary.
5. **Hand-rewrite** anything using `setjmp`/`longjmp`, labels as values, heavy macro metaprogramming or intrusive lists.

Four rules make the result trustworthy:

* **Tests never come from the translating agent.** They come from FreeBSD's suites, from the specifications, or from a second agent that does not see the Rust.
* **The oracle is the C build**, run side by side, on real and adversarial inputs.
* **The `unsafe` budget ratchets per crate.**
* **Some code is replaced, not ported** (see research.md section 3F): crypto, TLS, SSH, compression, package management and the browser engine come from existing Rust projects.

## 6. Rust architecture for many agents on one phone

* **Not a thread per agent.** The default thread stack is 2 MiB; two thousand threads is about 4 GiB of reservation. Agents are I/O-bound, waiting on inference.
* **Process per trust domain, task per agent.** A few orchestrator processes, each in its own jail, each running a multi-threaded async runtime with hundreds of agents as actors. Each agent handles one message at a time, so its state needs no locks ([ractor](https://github.com/slawlor/ractor), used at Meta).
* **Tool execution, tokenisation and local inference run in separate jailed processes** under Capsicum and rctl, reached over capability-checked IPC. In-process `Send` and `Sync` cannot stop a prompt-injected tool call.
* **Bounded mailboxes everywhere.** `send().await` is the backpressure; unbounded queues only postpone exhaustion ([async-channel](https://github.com/smol-rs/async-channel)).
* **Structured shutdown** with `TaskTracker` and `CancellationToken` ([tokio-util](https://docs.rs/tokio-util/latest/tokio_util/task/struct.TaskTracker.html)).
* **Capabilities in the type system**, inside one binary: owned non-`Clone` tokens with private constructors, issued only by the mediator crate; `send(&Addr<B>, permit: SendPermit<A, B>, msg)` where `SendPermit<SRC, DST>` carries `PhantomData<fn(SRC) -> DST>`; agent lifecycle as typestate. Types prove nothing across processes, so the kernel enforces the same rules.

## 7. Toolchain facts that constrain the design

* **Tier 2, with host tools**, for `aarch64-unknown-freebsd`: `rustc` and `cargo` run natively. Tier 2 means "guaranteed to build", not "tested".
* **Cross-compiling from Linux to FreeBSD needs a FreeBSD sysroot**; cargo-zigbuild does not support FreeBSD targets. Builds happen on FreeBSD itself.
* **LTO across the C and Rust boundary** needs `-C linker-plugin-lto` with a bitcode-aware clang or lld. Plain `-C lto=fat` covers Rust crates only.
* **Still nightly**: `allocator_api`, `portable_simd`, `-Z build-std`, and all `-Zsanitizer` options.
* **Sanitiser gaps**: KCFI is listed only for x86_64 and aarch64 on Linux and Android, not FreeBSD. Shadow-call-stack is available for `aarch64-unknown-none` with `-Zfixed-x18`. Kernel address sanitiser needs a hand-written runtime.
* **Miri on FreeBSD is "unofficial"**: run Miri on a Linux CI runner against the same crates.
* **FIPS**: aws-lc-rs `fips` wraps a module certified FIPS 140-3 Level 1 only on specific Linux platforms. An rBSD build is off-certificate (open decision O3).

## 8. Crates and tools

Licences and maturity marked † were not verified in this session.

| Crate or tool | Role | Licence | Notes |
|---|---|---|---|
| [Asterinas](https://github.com/asterinas/asterinas) | Reference for the framekernel split | MPL-2.0 | v0.19.0, 2026-10 |
| [uefi-rs](https://github.com/rust-osdev/uefi-rs) | The loader | MIT/Apache-2.0 | aarch64 supported |
| [virtio-drivers](https://docs.rs/virtio-drivers/latest/virtio_drivers/) | Guest drivers for development VMs | † MIT/Apache-2.0 | 0.13.0, `no_std`, MMIO and PCI |
| [acpi](https://github.com/rust-osdev/acpi) | ACPI tables and AML | MIT/Apache-2.0 | "limited API"; ACPICA remains the safe bet for full AML |
| [RustCrypto](https://github.com/RustCrypto) | Kernel crypto | † MIT/Apache-2.0 | mixed maturity |
| [rustls](https://github.com/rustls/rustls) | TLS 1.2 and 1.3 | Apache-2.0/MIT/ISC | 0.24+, production; needs `std` |
| [cap-std](https://github.com/bytecodealliance/cap-std) | Capability filesystem and network | Apache-2.0/MIT | production in Wasmtime; uses `O_RESOLVE_BENEATH` on FreeBSD 13+ |
| [ractor](https://github.com/slawlor/ractor) | Actors | MIT | 0.16 |
| [tokio](https://docs.rs/tokio/latest/tokio/task/index.html), [async-channel](https://github.com/smol-rs/async-channel) | Runtime, bounded channels | † MIT | production |
| [parking_lot](https://github.com/Amanieu/parking_lot) | Locks whose guards yield `&mut` | MIT/Apache-2.0 | production |
| [heapless](https://github.com/japaric/heapless), spin | Static lock-free containers | † MIT | `no_std` |
| [mimalloc](https://github.com/microsoft/mimalloc) | Userland allocator | MIT | C; more than 2.5 times jemalloc on some benchmarks |
| [rmcp](https://github.com/modelcontextprotocol/rust-sdk) | Official MCP SDK | † MIT | 3.x, tokio-only |
| [rust-genai](https://github.com/jeremychone/rust-genai) | Multi-provider model client | Apache-2.0/MIT | v0.7, 2026-10; rustls by default |
| [rig](https://github.com/0xPlaygrounds/rig) | Agent framework | MIT | pre-1.0 |
| [candle](https://github.com/huggingface/candle), [mistral.rs](https://github.com/EricLBuehler/mistral.rs) | Local inference | Apache-2.0/MIT, MIT | mistral.rs v0.9.5 |
| [Miri](https://github.com/rust-lang/miri), [Kani](https://model-checking.github.io/kani/), [Verus](https://github.com/verus-lang/verus) | Undefined behaviour, model checking, proofs | MIT/Apache-2.0, † | Kani has no concurrency support |
| [cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz), cargo-audit, cargo-deny, [cargo-vet](https://github.com/mozilla/cargo-vet), cargo-geiger | Fuzzing, advisories, policy, supply chain, `unsafe` count | † | run in CI |
| c2rust | Transpiler | BSD-3-Clause † | 0.22.1 |

## 9. Sources

Linked inline. The Rust-for-Linux rules are in its
[general information](https://docs.kernel.org/rust/general-information.html) and
[coding guidelines](https://docs.kernel.org/rust/coding-guidelines.html).
Compiler facts are from the
[codegen options](https://doc.rust-lang.org/rustc/codegen-options/index.html),
[Cargo profiles](https://doc.rust-lang.org/cargo/reference/profiles.html),
[platform support](https://doc.rust-lang.org/rustc/platform-support.html) and
[the unstable book's sanitiser list](https://public-docs.ferrocene.dev/main/unstable-book/compiler-flags/sanitizer.html).
