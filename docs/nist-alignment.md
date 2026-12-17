# NIST alignment

The owner's direction: "follow NIST guidelines for everything". This document
maps each thing rSandBox does, or plans, to the NIST source that asks for it,
and says which is which. rSandBox is for Linux; nothing here depends on any
other system. Evidence gathered on 2026-12-16 and 2026-12-17; each provision
quoted was read in the publication named.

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
  CAISSI. **verified**
* **No NIST publication says how to confine a process with Landlock.** SP
  800-190 names host mandatory access control and seccomp profiles. The
  mapping of namespaces, Landlock and seccomp to least privilege below is ours.

## 2. What is built, and what asks for it

Status "built" means implemented and covered by the test-suite
([architecture](architecture.md)).

| rSandBox mechanism | NIST source | The provision | Status |
|---|---|---|---|
| A cell holds only its grants, and runs as an ordinary user | SP 800-53 Rev. 5 **AC-6** LEAST PRIVILEGE; AC-6(2) NON-PRIVILEGED ACCESS FOR NONSECURITY FUNCTIONS; AC-6(8) PRIVILEGE LEVELS FOR CODE EXECUTION | only the accesses "necessary to accomplish assigned tasks" | built |
| The grants are enforced, whatever the command does | **AC-3** ACCESS ENFORCEMENT | "enforce approved authorizations for logical access" | built: two locks and a filter |
| Nothing enters or leaves a cell but its grants and streams | **AC-4** INFORMATION FLOW ENFORCEMENT; **SC-7** BOUNDARY PROTECTION | enforce the approved flow of information within and between systems | built: no network without a grant, sockets closed, devices by name |
| A network grant is ports, and nothing else | **SC-7(5)** DENY BY DEFAULT — ALLOW BY EXCEPTION; **SC-7(12)** HOST-BASED PROTECTION | "Deny network communications traffic by default and allow network communications traffic by exception"; "Implement [Assignment: organization-defined host-based boundary protection mechanisms] at [Assignment: organization-defined system components]" | built: `--net`, `--listen`, `--udp`; Landlock and the call filter hold it together, each closing the measured way around the other |
| Each cell is a domain of its own | AC-6(4) SEPARATE PROCESSING DOMAINS | | built: namespaces per cell |
| What was granted read-only stays as it was | **SI-7** SOFTWARE, FIRMWARE, AND INFORMATION INTEGRITY | | built: read-only mounts |
| A cell is the session's least privilege, given per run | [SP 800-207](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-207.pdf), tenet 3: access per session "with the least privileges needed"; tenet 4: dynamic policy, with "artifacts to authenticate automated tasks" | | built: grants per cell; the artifacts are designed (section 3) |
| Agent-run code is confined | [SP 800-190](https://csrc.nist.gov/pubs/sp/800/190/final): seccomp profiles "constrain the system-level capabilities containers are allocated at runtime" | | built: the call filter, on top of two locks |
| A cell can be stopped, and fails safe | AI 100-1 **MEASURE 2.6**: evaluated so that "it can fail safely"; **MANAGE 2.4**: mechanisms "to supersede, disengage, or deactivate AI systems that demonstrate performance or outcomes inconsistent with intended use"; AI 600-1 **GV-1.7-001**: "Protocols are put in place to ensure GAI systems are able to be deactivated when necessary." | | built: a stop request, a grace period, an end with the launcher |
| It is tested, and the tests are measured | **SA-11** DEVELOPER TESTING AND EVALUATION; **MEASURE 2.13**: the effectiveness of the testing and evaluation is itself evaluated; [SP 800-218](https://csrc.nist.gov/pubs/sp/800/218/final) SSDF v1.1 (PO, PS, PW, RV) | | built: 91 tests, each lock taken off in turn; continuous integration on a second kernel |
| The threats are named | AI 600-1 **MS-2.7-001** lists "autonomous agents" among the threats to assess; **MEASURE 2.7**: security and resilience are evaluated and documented | | this document; [research](research.md) |

## 3. What is designed, and what asks for it

| rSandBox design | NIST source | The provision | Where |
|---|---|---|---|
| A record per cell: what, when, where, who, and the outcome | **AU-2** EVENT LOGGING; **AU-3** CONTENT OF AUDIT RECORDS; **AU-12** AUDIT RECORD GENERATION; AI 600-1 **MS-2.8-003**: "a tamper-proof history of the content" | | [agents.md §5](agents.md#5-the-cell-record) |
| The record cannot be quietly changed | **AU-9** PROTECTION OF AUDIT INFORMATION; AU-9(4) ACCESS BY SUBSET OF PRIVILEGED USERS; **AU-11** AUDIT RECORD RETENTION; **AU-10** NON-REPUDIATION: "irrefutable evidence that an individual (or process acting on behalf of an individual) has performed" defined actions | | as above: a chain, a signature, a witness |
| The record holds digests, not content | **MEASURE 2.10**: privacy risk is examined and documented; [SP 800-188](https://csrc.nist.gov/pubs/sp/800/188/final), de-identification as removing the association between data and subject; the [Privacy Framework](https://www.nist.gov/privacy-framework) | | as above |
| A person owns what has residue | AI 600-1 **MS-4.2-004**: "Monitor and document instances where human operators or other systems override the GAI's decisions"; **MANAGE 1.3**: responses to high-priority risks are developed, planned and documented | | [agents.md §6](agents.md#6-policy) |
| Reversibility is known before the command runs | **MANAGE 2.3**: procedures to respond to and recover from a previously unknown risk; **GOVERN 1.7**: processes for decommissioning and phasing out safely | | [agents.md §4](agents.md#4-reversibility-read-from-the-grants) |
| A signed delegation says who asked for a cell | The NCCoE [concept paper](https://www.nccoe.nist.gov/sites/default/files/2026-02/accelerating-the-adoption-of-software-and-ai-agent-identity-and-authorization-concept-paper.pdf) on agent identity and authorization: identification, authentication, authorization, auditing and non-repudiation | | [agents.md §7](agents.md#7-identity-and-delegation) |
| The host is re-examined before a run, and cells are watched | **SI-4** SYSTEM MONITORING; **MANAGE 4.1**: post-deployment monitoring, with "appeal and override, decommissioning, incident response, recovery, and change management"; AI 600-1 MG-2.2-007, MG-4.3-002 | | [agents.md §8](agents.md#8-built-in-agents) |
| The record's hashes and signatures | [FIPS 180-4](https://csrc.nist.gov/pubs/fips/180-4/upd1/final) (SHA-256); [FIPS 186-5](https://csrc.nist.gov/pubs/fips/186-5/final) (EdDSA); [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) (ML-DSA) and [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final) (SLH-DSA), both of 2024-08-13, for signatures that must outlast a quantum computer | | as above |
| Development with generative models in view | [SP 800-218A](https://csrc.nist.gov/pubs/sp/800/218/a/final), the SSDF community profile for generative AI | | [rust.md](rust.md) |
| Rules by address and by name, a resolver behind the gate, and a record of every connection | **SC-7(4)** EXTERNAL TELECOMMUNICATION SERVICES, (b) "Establish a traffic flow policy for each managed interface"; **SC-7(8)** ROUTE TRAFFIC TO AUTHENTICATED PROXY SERVERS: "Route [Assignment: organization-defined internal communications traffic] to [Assignment: organization-defined external networks] through authenticated proxy servers at managed interfaces" | | [roadmap.md](roadmap.md), phase 2; [agents.md §5](agents.md#5-the-cell-record) |

## 4. The AI RMF functions applied to rSandBox

| Function | In rSandBox |
|---|---|
| GOVERN | The grant list is the policy, written once and enforced by the kernel. A profile file, reviewed as any code, is designed. |
| MAP | The grants of a cell say what it can see and touch. `rsandbox plan`, which would print the posture before a run, is designed. |
| MEASURE | The suite counts: cells that hold with each lock off, what is refused, what is left behind, what a cell costs. The numbers are in [architecture.md](architecture.md#9-what-was-measured). |
| MANAGE | Stopping a cell is built. Containment by grant is built for files and for network ports; undo from a copy taken before the run is designed. |

## 5. Gaps, stated plainly

* No NIST document maps user namespaces, Landlock and seccomp to least
  privilege; SP 800-190 names namespaces, seccomp and host mandatory access
  control only. The mapping in section 2 is ours.
* The AI RMF's second version is a draft. Its identifiers may change.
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

## 6. Privacy

The owner's direction: "extreme use privacy". rSandBox's rules: a cell record
holds digests in place of content; the command's output is never held; nothing
is sent anywhere; there is no telemetry. The NIST sources behind the first two
are in section 3; the law behind them is GDPR Article 5(1)(c), data "adequate,
relevant and limited to what is necessary", and 5(1)(e), kept "no longer than
is necessary". A detailed mapping to the privacy control families is work of
the roadmap's first phase, to be made together with the record format.

## 7. What rSandBox cites

**Final, normative:** NIST AI 100-1 (AI RMF 1.0); AI 600-1 (Generative AI
Profile); SP 800-53 Rev. 5; SP 800-207; SP 800-190; SP 800-218 and SP 800-218A;
SP 800-188; FIPS 180-4, 186-5, 203, 204, 205.

**Draft or concept, informative and tracked:** SP 2400-101 (SI RMF 2.0); the
NCCoE concept paper on agent identity and authorization.

## 8. Sources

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
  [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final);
  [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final);
  [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final).
* Outside NIST: the consolidated
  [EU AI Act](https://eur-lex.europa.eu/legal-content/EN/TXT/?uri=CELEX%3A02024R1689-20260727)
  and its [amending regulation](https://eur-lex.europa.eu/legal-content/EN/TXT/?uri=celex%3A32026R1744);
  [ISO/IEC 42001](https://www.iso.org/standard/42001);
  [CISA on memory-safe roadmaps](https://www.cisa.gov/resources-tools/resources/case-memory-safe-roadmaps).
