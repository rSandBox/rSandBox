# NIST alignment

The owner's direction: "follow NIST guidelines for everything". This document
maps each thing rSandBox does, or plans, to the NIST source that asks for it,
and says which is which. rSandBox is for Linux; nothing here depends on any
other system. Evidence gathered on 2026-12-16, 2026-12-17, 2026-12-18 and 2026-12-20; each
provision quoted was read in the publication named. Updated on 2026-12-20 for
the exposure guard of 0.2.0 and the state of NIST's agent work that day.

## 1. How to read this

* **They are guidelines.** NIST publications bind only United States federal
  agencies. rSandBox uses them as its reference standard, and treats each as a
  provision to cite and a control to implement.
* **The vocabulary changed.** A CSRC note (created 2026-10-05) cites an
  executive order of 2026-09-29 directing agencies to use "Super Intelligence"
  and "SI" in place of "Artificial Intelligence" and "AI". Earlier
  publications keep their titles. Source: [CSRC SI Note](https://csrc.nist.gov/si-note). **verified**
* **AI RMF 1.0 is the final framework.** NIST AI 100-1 (January 2023) is
  final. Its successor, "SI RMF 2.0" (SP 2400-101), is an initial public draft
  of 2026-12-09, with comments due on 2027-02-08; it is cited as informative
  and tracked, not as normative. **verified**
* **Agent guidance is young.** The most applicable text is a concept paper of
  the National Cybersecurity Center of Excellence on agent identity and
  authorization (2026-02-05); an RFI on securing agent systems closed on
  2026-03-09. NIST's effort is now the "SI Agent Standards Initiative", under
  CAISSI. **verified** The control overlays for securing such systems on
  SP 800-53 (the project once called COSAiS, now COSIS) have an initial
  public draft for predictive systems (IR 8605A, December 2026); the overlay
  for agent systems (IR 8605D) is still planned, and the Cyber AI Profile
  (IR 8596) is a draft. Until an agent overlay is final, rSandBox maps itself
  to the base controls of SP 800-53 and to AI 600-1, and will map to the
  overlay when it is published. **verified on 2026-12-20**
* **No NIST publication says how to confine a process with Landlock.** SP
  800-190 names host mandatory access control and seccomp profiles. The
  mapping of namespaces, Landlock and seccomp to least privilege below is ours.

## 2. What is built, and what asks for it

Status "built" means implemented and covered by the test-suite
([architecture](architecture.md)).

| rSandBox mechanism | NIST source | The provision | Status |
|---|---|---|---|
| A cell holds only its grants, and runs as an ordinary user | SP 800-53 Rev. 5 **AC-6** LEAST PRIVILEGE; AC-6(2) NON-PRIVILEGED ACCESS FOR NONSECURITY FUNCTIONS; AC-6(8) PRIVILEGE LEVELS FOR CODE EXECUTION | only the accesses "necessary to accomplish assigned tasks" | built |
| The grants are enforced, whatever the command does | **AC-3** ACCESS ENFORCEMENT | "enforce approved authorizations for logical access" | built: two locks and a filter; and a profile's rules refuse a cell before anything runs, exit 3 |
| Nothing enters or leaves a cell but its grants and streams | **AC-4** INFORMATION FLOW ENFORCEMENT; **SC-7** BOUNDARY PROTECTION | enforce the approved flow of information within and between systems | built: no network without a grant, sockets closed, devices by name |
| A cell that could reach confidential data and also has a way out does not run unless a person approves it (the exposure guard) | **AC-4** INFORMATION FLOW ENFORCEMENT; **AC-4(21)** PHYSICAL OR LOGICAL SEPARATION OF INFORMATION FLOWS; **SC-7(10)** PREVENT EXFILTRATION; AI 600-1, the risks "Information Security" (indirect prompt injection among its examples) and "Data Privacy" | AC-4(21): "Separate information flows logically or physically using [Assignment: organization-defined mechanisms and/or techniques] to accomplish [Assignment: organization-defined required separations by types of information]"; SC-7(10): "Prevent the exfiltration of information" | built: `--confidential` marks data; credential stores count without a mark; the network or any reachable socket is a way out; a cell holding both is refused with exit 3 unless `--approve` or a profile rule for `exposure` decides; the refusal names the data and the way out, and says to give the reading and the reaching out to two cells (the separation AC-4(21) asks for); `rsandbox plan` reports it, and the record keeps `exposed`. Not built: exfiltration tests, SC-7(10)(b) |
| Work is held to what was authorized, and until when: `--engagement` | [SP 800-115](https://csrc.nist.gov/pubs/sp/800/115/final), *Technical Guide to Information Security Testing and Assessment*, whose rules of engagement are "Detailed guidelines and constraints regarding the execution of information security testing" ([glossary](https://csrc.nist.gov/glossary/term/rules_of_engagement)); **AC-3** ACCESS ENFORCEMENT | rules set before a test starts, under which a team acts | built: a cell outside the file is refused before it runs, and nobody can approve it; the gate holds each connection to it; the record keeps its digest ([architecture](architecture.md#rules-of-engagement)). Not built: a signature on the file, so who authorized it is as the file says |
| A network grant is ports, and nothing else | **SC-7(5)** DENY BY DEFAULT — ALLOW BY EXCEPTION; **SC-7(12)** HOST-BASED PROTECTION | "Deny network communications traffic by default and allow network communications traffic by exception"; "Implement [Assignment: organization-defined host-based boundary protection mechanisms] at [Assignment: organization-defined system components]" | built: `--net`, `--listen`, `--udp`; Landlock and the call filter hold it together, each closing the measured way around the other |
| Each cell is a domain of its own | AC-6(4) SEPARATE PROCESSING DOMAINS | | built: namespaces per cell |
| What was granted read-only stays as it was | **SI-7** SOFTWARE, FIRMWARE, AND INFORMATION INTEGRITY | | built: read-only mounts |
| A cell is the session's least privilege, given per run | [SP 800-207](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-207.pdf), tenet 3: access per session "with the least privileges needed"; tenet 4: dynamic policy, with "artifacts to authenticate automated tasks" | | built: grants per cell; the artifacts are designed (section 4) |
| Agent-run code is confined | [SP 800-190](https://csrc.nist.gov/pubs/sp/800/190/final): seccomp profiles "constrain the system-level capabilities containers are allocated at runtime" | | built: the call filter, on top of two locks; it denies by default and lets [a list of calls](system-calls.md) through |
| A cell can be stopped, and fails safe | AI 100-1 **MEASURE 2.6**: evaluated so that "it can fail safely"; **MANAGE 2.4**: mechanisms "to supersede, disengage, or deactivate AI systems that demonstrate performance or outcomes inconsistent with intended use"; AI 600-1 **GV-1.7-001**: "Protocols are put in place to ensure GAI systems are able to be deactivated when necessary." | | built: a stop request, a grace period, an end with the launcher |
| It is tested, and the tests are measured | **SA-11** DEVELOPER TESTING AND EVALUATION; **MEASURE 2.13**: the effectiveness of the testing and evaluation is itself evaluated | | built: 442 tests on kernel 6.18, each lock taken off in turn, every step broken in turn, 1,024 cells at once, the host's tools run in cells; continuous integration runs all of them on a second kernel, 7.0, for every push and pull request |
| The threats are named | AI 600-1 **MS-2.7-001** lists "autonomous agents" among the threats to assess; **MEASURE 2.7**: security and resilience are evaluated and documented | | this document; [research](research.md) |
| A cell ends, and is known to have ended | AI RMF **MANAGE 2.4**, as above | | built: `--time`, and one line about each cell with `--result` |
| A record is kept of each cell, and says whether it is whole | **AU-2** EVENT LOGGING; **AU-3** CONTENT OF AUDIT RECORDS; **AU-12** AUDIT RECORD GENERATION; **AU-9** PROTECTION OF AUDIT INFORMATION | | built: `--record`, one line per cell, each chained to the one before it by its SHA-256, saying how the cell ended, its grants as enforced, its profile, posture, exposure and whether a person approved it (AU-3); `rsandbox verify`; `--expect-last` as a witness for the newest lines; an Ed25519 signature on every line, checked with the public key alone, toward **AU-10** NON-REPUDIATION ([architecture](architecture.md#15-the-record-of-a-cell)). The key is a file of the user's: what it signs is shown to come from that key, and that nobody else had it is for its owner to keep |
| What was given to a cell is not left where others read it | **MEASURE 2.10**: privacy risk is examined and documented | | built: the record holds keyed digests in place of arguments and values (FIPS 198-1); the launcher writes over its own command line once it has read it, so the process table and journald do not keep it |
| What a cell could change is read before it runs, and a person owns what leaves residue | AI 600-1 **MS-4.2-004**: "Monitor and document instances where human operators or other systems override the GAI's decisions"; **MANAGE 1.3** | | built: `rsandbox plan` says the posture from the grants; a profile's rules ask for a person, or deny; `--approve`, and the record says it was given. A hook puts the question to the person where its harness can be asked, and refuses the call where it cannot ([integrations](integrations.md)) |
| A harness calls a cell through a server whose cell is fixed before the first message | **AC-6** LEAST PRIVILEGE, "only the accesses 'necessary to accomplish assigned tasks'"; [SP 800-207](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-207.pdf), tenet 3: access per session "with the least privileges needed" | | built: `rsandbox mcp`; a tool call names a command and can make a limit smaller, and anything else is refused before any cell exists; every cell ends with the server that started it ([architecture](architecture.md#17-agent-harnesses-a-server-and-two-hooks)) |
| What a machine can hold is known before it is asked | **SC-5(2)** CAPACITY, BANDWIDTH, AND REDUNDANCY (SP 800-53 Rev. 5, p. 296): "Managing capacity includes establishing selected capacities, quotas, partitioning, or load balancing" | | built: `rsandbox doctor` says which limit binds and how many cells it lets exist; a cell refused by a limit says which one; `--pids`, `--time`, `--memory` and `--cpus` are the quotas on one cell, and a cell over its memory is ended whole and says `memory-limit` |
| The readers of the program are fuzzed | **SA-11(8)** DYNAMIC CODE ANALYSIS (Rev. 5, p. 279): "A type of dynamic analysis, known as fuzz testing, induces program failures by deliberately introducing malformed or random data into software programs." | | built: ten targets, the option reader, the ceilings of `doctor`, the reader of a record, the profiles with their rules (exposure rules among them), the reader of the server's messages, the hook, the gate's rules and readers, the reader of rules of engagement, the reader of what systemd answers, and the reader of a TLS hello, on every pull request and every night, [rust.md](rust.md) section 7 |

## 3. The Secure Software Development Framework, practice by practice

[NIST SP 800-218](https://csrc.nist.gov/pubs/sp/800/218/final), the SSDF,
version 1.1 (2022-02-03), is about how software is made, not what it does.
Its practices were read in the publication's own table (Table 1, pages 5 to
19) on 2026-12-17, and the task is quoted from there. "Built" means it is
done and can be seen in the repository; "partly" says what is missing; "not
done" is not dressed up.

**Prepare the organization (PO)**

| Task | In rSandBox's words | Status |
|---|---|---|
| **PO.1.2** "Identify and document all security requirements for the software developed by the organization's developers to meet, and maintain the requirements over time." | The promise of a cell is stated once, in [SECURITY.md](../SECURITY.md), and the invariants a change must keep in [CONTRIBUTING.md](../CONTRIBUTING.md); the kernel facts the design rests on are kept in [architecture](architecture.md), section 11 | built |
| **PO.3.1** "Specify which tools or toolchains must be or should be used" | `rustfmt`; `clippy` at `-D warnings` in both profiles; `cargo-deny`; cargo-fuzz; `tools/unsafe-count.py`. Named in [rust.md](rust.md), section 6 | built |
| **PO.3.2** "Follow recommended security practices for deploying, operating, and maintaining tools and toolchains." | Every GitHub Action by the commit of its version, never by a tag that can be moved; crates.io trusts the release workflow by Trusted Publishing, so no long-lived publishing token exists; the toolchain fixed by `rust-toolchain.toml`; `Cargo.lock` committed and every build `--locked`; a nightly compiler for the fuzz instrumentation and nothing else | built |
| **PO.3.3** "Configure tools to generate artifacts of their actions and execution that support the organization's security practices" | Every run of every workflow is public with its logs; a release tarball is attested by the workflow that built it | built |
| **PO.4.1** "Define criteria for software security checks and track throughout the SDLC." | The criteria: the suite green in debug, in release and one test at a time; lint clean in both profiles; the count of `unsafe` blocks unchanged; every Linux target compiled | built; approvals and exceptions are pull requests on GitHub, with one maintainer |
| **PO.4.2** "Implement processes, mechanisms, etc. to gather and safeguard the information necessary to support the criteria." | Continuous integration runs all of it on every pull request; nothing is released from a red run | built |
| **PO.1.1**, **PO.1.3**, **PO.2.1** to **PO.2.3** | Roles, training, upper management, requirements of third parties: these are about an organization. rSandBox has one maintainer ([MAINTAINERS.md](../MAINTAINERS.md)), so there are no roles to define | not applicable as written |

**Protect the software (PS)**

| Task | In rSandBox's words | Status |
|---|---|---|
| **PS.1.1** "Store all forms of code – including source code, executable code, configuration-as-code – in a code repository, and restrict access to it based on the nature of the code." | A public repository under AGPL-3.0-or-later; writes by the maintainer | built; commits are not signed |
| **PS.2.1** "Make software integrity verification information available to software acquirers." | `SHA256SUMS` with each tarball; the registry's own checksum for each crate; an attestation of the build, checkable by anyone | built; the binary is not code-signed |
| **PS.3.1** "Securely archive the necessary files and supporting data (e.g., integrity verification information, provenance data) to be retained for each software release." | One annotated tag per release; the tarball and its sums on the release page; both crates on crates.io, published from the same tag by the same workflow | built |
| **PS.3.2** "Collect, safeguard, maintain, and share provenance data for all components of each software release" | The attestation and the lock file say what a release was built from; the notices name the third-party code in the binary | partly: no bill of materials in a standard format |

**Produce well-secured software (PW)**

| Task | In rSandBox's words | Status |
|---|---|---|
| **PW.1.1** "Use forms of risk modeling – such as threat modeling or attack surface mapping – to help assess the security risk for the software" | The threat model is [architecture](architecture.md), section 10, and the limits stated in the README. The risks were measured on two kernels rather than drawn on paper | built, without a modelling notation |
| **PW.1.2** "Track and maintain the software's security requirements, risks, and design decisions." | [architecture](architecture.md) for the decisions, [roadmap](roadmap.md) for what is not done and what went wrong, [research](research.md) for what was looked at | built |
| **PW.2.1** "Have 1) a qualified person (or people) who are independent of the software development process 2) review the software design to confirm that it satisfies all of the security requirements and risk information" | The author is one person, working with a language model. No one independent has reviewed the design | **not done** |
| **PW.4.4** "Verify that acquired commercial, open-source, and all other third-party software components comply with the requirements" | Four direct dependencies; `cargo-deny` checks licences and sources by hand before a release | partly: not in continuous integration, and no check against a database of known vulnerabilities |
| **PW.5.1** "Follow all secure coding practices that are appropriate to the development languages and environment" | `#![forbid(unsafe_code)]` everywhere but one crate; each of its 121 blocks carries its reason; "Validate all inputs": the option reader, the reader of a record, the profiles, the server's reader and the hook are fuzzed; "Detect errors and handle them gracefully": every failure is a sentence and an exit code, with no `unwrap` in the launcher | built |
| **PW.6.2** "Determine which compiler, interpreter, and build tool features should be used and how the configuration should be implemented and use the approved configurations." | The configuration is the toolchain's default and is written down, with what it gives, read from the binary ([rust.md](rust.md), section 6): a position-independent executable, a stack that is not executable, read-only after relocation | partly: a stack protector, `_FORTIFY_SOURCE` and the marking of CET are not asked for |
| **PW.7.2** "Perform the code review and/or code analysis based on the organization's secure coding standards" | `clippy` at `-D warnings`; the compile check over 35 targets; the count of `unsafe` blocks held by a tool | partly: one static analyzer, and review by one person |
| **PW.8.2** "Scope the testing, design the tests, perform the testing, and document the results, including recording and tracing all discovered issues"; its example 5, "Use fuzz testing tools to find issues with input handling" | 278 tests, every one of them on two kernels (6.18 here, 7.0 in continuous integration); each lock taken off in turn; every step of a cell stopped at in turn; the launcher killed at every step in turn; 1,024 cells at once; a record tried every way it could be changed; the server driven over pipes and each hook fed a request; each recipe for the host's tools run in a cell; the exposure guard tried through the binary; seven readers fuzzed every night; the results in [architecture](architecture.md#9-what-was-measured) and [scale.md](scale.md) | built; issues are traced in the git history, not in a tracker |
| **PW.9.1** "Define a secure baseline by determining how to configure each setting that has an effect on security or a security-related setting so that the default settings are secure and do not weaken the security functions provided by the platform, network infrastructure, or services." | The product's own defaults: an empty root, no network, nothing inherited, nothing writable unless granted; a cell that cannot be held safely is refused with a sentence | built |

**Respond to vulnerabilities (RV)**

| Task | In rSandBox's words | Status |
|---|---|---|
| **RV.1.1** "Gather information from software acquirers, users, and public sources on potential vulnerabilities" | Private reporting in [SECURITY.md](../SECURITY.md), with an acknowledgement in 72 hours and an assessment in seven days | partly: nothing watches a vulnerability database for the dependencies |
| **RV.1.3** "Have a policy that addresses vulnerability disclosure and remediation" | [SECURITY.md](../SECURITY.md): what is in scope, what to send, what happens next; a fix goes to `main` and into the next release | built |
| **RV.2.2** "Plan and implement risk responses for vulnerabilities" | As above: times, credit, no bounty, supported versions | written; no report has been received, so it has not been run |
| **RV.3.1** "Analyze identified vulnerabilities to determine their root causes" | No vulnerability has been reported. Three defects the author's own testing found were traced to their cause and written down: two on 2026-12-17 ([roadmap](roadmap.md), [changelog](../CHANGELOG.md)), and one on 2026-12-18, a line about a cell that said a command had run when the cell had failed after the launcher forked ([changelog](../CHANGELOG.md)) | not yet exercised by a report |

What this table says most plainly: the engineering practices are largely
built, and the two that are not are the ones one person cannot do alone —
an independent review of the design, and a second pair of eyes on code.

## 4. What is designed, and what asks for it

The last column says what is built of each, and where.

| rSandBox design | NIST source | The provision | Built |
|---|---|---|---|
| A record per cell: what, when, where, who, and the outcome | **AU-2** EVENT LOGGING; **AU-3** CONTENT OF AUDIT RECORDS; **AU-12** AUDIT RECORD GENERATION; AI 600-1 **MS-2.8-003**: "a tamper-proof history of the content" | | the record: [architecture §15](architecture.md#15-the-record-of-a-cell), [agents.md §5](agents.md#5-the-cell-record) |
| The record cannot be quietly changed | **AU-9** PROTECTION OF AUDIT INFORMATION; AU-9(4) ACCESS BY SUBSET OF PRIVILEGED USERS; **AU-11** AUDIT RECORD RETENTION; **AU-10** NON-REPUDIATION: "irrefutable evidence that an individual (or process acting on behalf of an individual) has performed" defined actions | | partly: a chain and a witness are built; a signature is designed, and until it is the record is not evidence against whoever can write the file |
| The record holds digests, not content | **MEASURE 2.10**: privacy risk is examined and documented; [SP 800-188](https://csrc.nist.gov/pubs/sp/800/188/final), de-identification as removing the association between data and subject; the [Privacy Framework](https://www.nist.gov/privacy-framework) | | built |
| A person owns what has residue | AI 600-1 **MS-4.2-004**: "Monitor and document instances where human operators or other systems override the GAI's decisions"; **MANAGE 1.3**: responses to high-priority risks are developed, planned and documented | | profiles and rules: [agents.md §6](agents.md#6-policy) |
| Reversibility is known before the command runs | **MANAGE 2.3**: procedures to respond to and recover from a previously unknown risk; **GOVERN 1.7**: processes for decommissioning and phasing out safely | | `rsandbox plan`; undo from a copy is designed: [agents.md §4](agents.md#4-reversibility-read-from-the-grants) |
| A signed delegation says who asked for a cell | The NCCoE [concept paper](https://www.nccoe.nist.gov/sites/default/files/2026-02/accelerating-the-adoption-of-software-and-ai-agent-identity-and-authorization-concept-paper.pdf) on agent identity and authorization: identification, authentication, authorization, auditing and non-repudiation | | the cell's id only: [agents.md §7](agents.md#7-identity-and-delegation) |
| The host is re-examined before a run, and cells are watched | **SI-4** SYSTEM MONITORING; **MANAGE 4.1**: post-deployment monitoring, with "appeal and override, decommissioning, incident response, recovery, and change management"; AI 600-1 MG-2.2-007, MG-4.3-002 | | not yet: [agents.md §8](agents.md#8-built-in-agents) |
| The record's hashes and signatures | [FIPS 180-4](https://csrc.nist.gov/pubs/fips/180-4/upd1/final) (SHA-256); [FIPS 198-1](https://csrc.nist.gov/pubs/fips/198-1/final) (HMAC, which NIST plans to move into SP 800-224); [FIPS 186-5](https://csrc.nist.gov/pubs/fips/186-5/final) (EdDSA); [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) (ML-DSA) and [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final) (SLH-DSA), both of 2024-08-13, for signatures that must outlast a quantum computer | | SHA-256, HMAC, and EdDSA over Ed25519; none that outlasts a quantum computer |
| Development with generative models in view | [SP 800-218A](https://csrc.nist.gov/pubs/sp/800/218/a/final), the SSDF community profile for generative AI | | [rust.md](rust.md) |
| Rules by address and by name, a resolver behind the gate, and a record of every connection | **SC-7(4)** EXTERNAL TELECOMMUNICATION SERVICES, (b) "Establish a traffic flow policy for each managed interface"; **SC-7(8)** ROUTE TRAFFIC TO AUTHENTICATED PROXY SERVERS: "Route [Assignment: organization-defined internal communications traffic] to [Assignment: organization-defined external networks] through authenticated proxy servers at managed interfaces" | | built: `--reach` keeps the cell in a network of its own and routes every connection through the gate, by rule of domain and of range ([architecture](architecture.md#6-devices-sockets-and-the-network)); a line is kept for every connection |

## 5. The AI RMF functions applied to rSandBox

| Function | In rSandBox |
|---|---|
| GOVERN | The grant list is the policy, written once and enforced by the kernel. A profile is that list named once and reviewed as any code, with rules on the posture: built. |
| MAP | The grants of a cell say what it can see and touch. `rsandbox plan` prints the posture, what it could reach, and whether it is exposed (confidential data and a way out together), before a run: built. |
| MEASURE | The suite counts: cells that hold with each lock off, what is refused, what is left behind, what a cell costs. The numbers are in [architecture.md](architecture.md#9-what-was-measured). |
| MANAGE | Stopping a cell is built. Containment by grant is built for files and for network ports; a rule asks a person for what would leave residue, and the exposure guard asks one for every cell that could leak secrets, with no profile needed. Undo from a copy taken before the run is designed. |

## 6. Gaps, stated plainly

* No NIST document maps user namespaces, Landlock and seccomp to least
  privilege; SP 800-190 names namespaces, seccomp and host mandatory access
  control only. The mapping in section 2 is ours.
* The AI RMF's second version is a draft. Its identifiers may change.
* No SP 800-53 overlay for agent systems is final: IR 8605D is planned. The
  mapping of the exposure guard to AC-4(21) and SC-7(10) is ours, made on the
  base controls, and will be checked against that overlay when it is
  published.
* There is no NIST glossary definition of an "AI agent", and no NIST text on
  how agents should authorize, mediate or share with each other; rSandBox's
  rules for that are its own design.
* SP 800-63-4 covers people authenticating; agent identity follows the NCCoE
  concept paper instead.
* For several documents only the landing page was read (SP 800-92 on log
  management among them); what is said of them is limited to what the page
  states.
* Outside NIST: the [EU AI Act](https://eur-lex.europa.eu/legal-content/EN/TXT/?uri=CELEX%3A02024R1689-20260727)
  asks, for high-risk systems, that they "technically allow for the automatic
  recording of events (logs) over the lifetime of the system" (Article 12),
  that they have "a 'stop' button or a similar procedure that allows the system
  to come to a halt in a safe state" (Article 14(4)(e)), and that logs be kept
  at least six months (Article 19). By Regulation (EU) 2026/1744, the duties
  apply to Annex III systems from 2027-12-02 and to Annex I systems from
  2028-08-28. **verified** Whether rSandBox's users are in scope is theirs to
  determine. [ISO/IEC 42001:2023](https://www.iso.org/standard/42001) exists;
  its content was not read.

## 7. Privacy

The owner's direction: "extreme use privacy". rSandBox's rules: a cell record
holds digests in place of content; the command's output goes to whoever
started the cell, and to the harness through the server, and is stored by
rSandBox nowhere; what
was given to a cell is not left in the process table or in the journal; what
the server says of its cell to a model names the variables of its environment
by their keys alone; nothing is sent anywhere; there is no telemetry. The
NIST sources behind the first two
are in section 4; the law behind them is GDPR Article 5(1)(c), data "adequate,
relevant and limited to what is necessary", and 5(1)(e), kept "no longer than
is necessary". The record is built ([architecture](architecture.md#15-the-record-of-a-cell)),
and so is the server ([integrations](integrations.md));
a detailed mapping to the privacy control families is still to do.

## 8. What rSandBox cites

**Final, normative:** NIST AI 100-1 (AI RMF 1.0); AI 600-1 (Generative AI
Profile); SP 800-53 Rev. 5; SP 800-207; SP 800-190; SP 800-218 and SP 800-218A;
SP 800-188; FIPS 180-4, 186-5, 198-1, 203, 204, 205.

**Draft or concept, informative and tracked:** SP 2400-101 (SI RMF 2.0); IR 8605A
(the first COSIS overlay, for predictive systems) and the planned IR 8605D for
agent systems; IR 8596 (the Cyber AI Profile); the
NCCoE concept paper on agent identity and authorization.

## 9. Sources

* [NIST AI Risk Management Framework](https://www.nist.gov/itl/ai-risk-management-framework);
  [AI 100-1](https://nvlpubs.nist.gov/nistpubs/ai/NIST.AI.100-1.pdf);
  [AI 600-1](https://nvlpubs.nist.gov/nistpubs/ai/NIST.AI.600-1.pdf);
  [SI RMF 2.0 initial public draft](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.2400-101.ipd.pdf);
  [CSRC SI Note](https://csrc.nist.gov/si-note);
  [SI Agent Standards Initiative](https://www.nist.gov/news-events/news/2026/02/announcing-ai-agent-standards-initiative-interoperable-and-secure);
  [CAISSI](https://www.nist.gov/caisi);
  [the RFI on securing agent systems](https://www.nist.gov/news-events/news/2026/01/caisi-issues-request-information-about-securing-ai-agent-systems);
  [the concept paper](https://www.nccoe.nist.gov/sites/default/files/2026-02/accelerating-the-adoption-of-software-and-ai-agent-identity-and-authorization-concept-paper.pdf).
* [SP 800-53 Rev. 5](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-53r5.pdf);
  [SP 800-207](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-207.pdf);
  [SP 800-190](https://csrc.nist.gov/pubs/sp/800/190/final);
  [SP 800-218](https://csrc.nist.gov/pubs/sp/800/218/final);
  [SP 800-218A](https://csrc.nist.gov/pubs/sp/800/218/a/final);
  [SP 800-188](https://csrc.nist.gov/pubs/sp/800/188/final);
  [Privacy Framework](https://www.nist.gov/privacy-framework).
* [FIPS 180-4](https://csrc.nist.gov/pubs/fips/180-4/upd1/final);
  [FIPS 186-5](https://csrc.nist.gov/pubs/fips/186-5/final);
  [FIPS 198-1](https://csrc.nist.gov/pubs/fips/198-1/final);
  [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final);
  [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final);
  [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final).
* Outside NIST: the consolidated
  [EU AI Act](https://eur-lex.europa.eu/legal-content/EN/TXT/?uri=CELEX%3A02024R1689-20260727)
  and its [amending regulation](https://eur-lex.europa.eu/legal-content/EN/TXT/?uri=celex%3A32026R1744);
  [ISO/IEC 42001](https://www.iso.org/standard/42001);
  [CISA on memory-safe roadmaps](https://www.cisa.gov/resources-tools/resources/case-memory-safe-roadmaps).
