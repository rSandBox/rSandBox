# NIST alignment

The owner's direction: "follow NIST guidelines for everything". This document
maps each rBSD design primitive to the NIST source that asks for it. Evidence
gathered on 2026-12-16.

## 1. How to read this

* **They are guidelines.** NIST publications bind only United States federal
  agencies. rBSD uses them as its reference standard and treats each as a
  provision to cite and a control to implement.
* **The vocabulary changed.** A CSRC note (created 2026-10-05) cites an
  executive order of 2026-09-29 directing agencies to use "Super Intelligence"
  and "SI" in place of "Artificial Intelligence" and "AI". Earlier
  publications keep their titles. Source: [CSRC SI Note](https://csrc.nist.gov/si-note). **verified**
* **Agent guidance is young.** AI RMF 1.0 is still the only final risk
  framework; its successor, "SI RMF 2.0" (SP 2400-101), is an initial public
  draft of 2026-12-09. The most applicable text on agents is a concept paper,
  and the agent control catalog is planned for 2027.
* **There is no NIST memory-safety publication.** SP 800-227 is about
  key-encapsulation mechanisms. The nearest text is the draft SSDF practice
  PO.6.2: "Use new languages or features in existing languages that eliminate
  classes of vulnerabilities." Rust is justified by that practice and by NSA
  and CISA guidance, not by a NIST standard.

## 2. Design primitive to NIST source to rBSD mechanism

| rBSD primitive | NIST source | The provision | rBSD mechanism |
|---|---|---|---|
| Agent identity and authentication | NCCoE concept paper (Feb 2026); IR 8596 (draft); SP 800-53r5 IA-2, IA-4, IA-5, IR 8587 | Agents must be "known, trusted, and properly governed" with distinct non-human identities; "signing and verifying agent assertions and tokens … supports organizations in verifying that only the expected agents are operating" | Key pair per agent; an MAC label naming the agent on everything it creates; an audit session per activity |
| Authorization and delegation | NCCoE concept paper; SP 800-53r5 AC-3, AC-4; SP 800-207; SP 800-162 | Enforce access on the agent's identity; support "on behalf of" delegation; bind the agent to a human principal | Capabilities derived by signed attenuation from a human login; the kernel refuses anything outside the chain |
| Least privilege per task | IR 8596 (draft); SI RMF 2.0 draft §3.3; AC-6; CM-7 | "Apply the principle of least privilege to AI agents by granting only the permissions necessary to carry out their role", and review privileges over time | Agent declarations; rights that only narrow; rctl limits; Capsicum mode with no ambient authority |
| Sandboxing agent-run code | IR 8596 (draft); SP 800-190; SP 800-53r5 SC-7, SI-14, SI-17 | "AI agent systems are sometimes allowed to execute arbitrary code. In most applications, this ability should be curtailed, sandboxed, subject to approval and monitoring, or completely disallowed." | Agent tools and apps run in jails in capability mode; agent-written native code never runs |
| Audit logging of agent actions | NCCoE concept paper; SI RMF 2.0 draft §3.3; AU-2, AU-3, AU-6, AU-9; SP 800-92 | Log actions and intent "in a tamper-proof and verifiable manner" with non-repudiation; keep the provenance of prompts and inputs | Kernel audit plus a signed hash-chained action log; fail-closed when it cannot be written |
| Integrity and boot | SI-7, CM-2, CM-5; SP 800-193; SP 800-147B; FIPS 204, FIPS 205 | Verify software and firmware integrity; protect the boot chain; sign updates | Signed images; read-only root; veriexec; A/B partitions; TPM 2.0 measurements where the phone has one |
| Cryptography | FIPS 140-3, FIPS 180-4, FIPS 203/204/205; SP 800-227; SP 800-131Ar2; IR 8547 | Use approved algorithms; plan the post-quantum transition | RustCrypto and rustls; ML-DSA for long-lived signatures (update keys, identity roots) per IR 8547 |
| Memory protection and tainting | SP 800-53r5 SI-16, SI-20; SP 800-218, SP 800-218A; SSDF draft PO.6.2 | Protect memory from unauthorised code execution; taint-mark untrusted inputs; use languages that eliminate vulnerability classes | Rust with one `unsafe` crate; integrity labels on files written from untrusted input |
| Risk assessment and documentation | AI 100-1; AI 600-1; SI RMF 2.0 draft; RA-2, RA-3, PL-2, PL-8, SA-5, CA-6; IR 8605 (draft) | Map context, risks and affected parties; document the system and its authorisation | A card per agent: purpose, data, tools, model, known risks, owner |
| Monitoring and incident response | SI-2, SI-3, SI-4, AU-6, CA-7; SP 800-137; SP 800-61 Rev. 3; AI 800-4; CAISSI, NSA and CISA Key Practices (Oct 2026) | Treat uninstructed agent actions as incidents; "validate that monitors, logging, egress allowlists, shutdown mechanisms, permission restrictions, and other containment layers are functional before" deployment | The Guardian agent; containment as one call; a pre-release drill that proves containment works |
| Human oversight | NCCoE concept paper; IR 8596 (draft); SI RMF 2.0 draft §3.2 | Support "controlled human-in-the-loop approval to autonomous action"; keep "the ability for rapid intervention" | Approval gates by consequence; one-touch takeover of the screen; a global agent pause |
| Multi-agent systems | IR 8596 (draft) lists "Single Agent & Multi-Agent"; IR 8605 (draft) names indirect prompt injection, tool manipulation and workflow hijacking | **No NIST document yet specifies inter-agent authorization, communication mediation or shared-resource governance.** | rBSD designs these itself (bus permissions, leases, attenuation) and documents them for alignment with IR 8605D when it appears |

## 3. The AI RMF functions applied to rBSD

| Function | In rBSD |
|---|---|
| GOVERN | Agent declarations are reviewed artefacts. Autonomy is earned by adversarial testing. The phone's owner is the policy owner. |
| MAP | Each agent card records what it can see and touch, which models it uses, where data flows and which apps are involved. |
| MEASURE | Refused calls, approval rates, revert rates, containment drills, fuzzing coverage and the `unsafe` count are tracked as numbers. |
| MANAGE | Work is routed by consequence. Containment is one operation: kill the cells, revert the transactions, revoke the credential subtree. There is a written incident playbook. |

## 4. Gaps, stated plainly

* NIST has no memory-safety standard and no final agent control catalog.
* Nothing in NIST says how agents should authorize, mediate or share with
  each other. rBSD's multi-agent rules are its own design.
* SP 800-63-4 covers people only: "these guidelines do not explicitly address
  some subjects including, but not limited to, machine-to-machine
  authentication, interconnected devices …, or access to Application
  Programming Interfaces (APIs) on behalf of subjects." Agent identity
  follows the NCCoE concept paper instead.
* For several documents (SP 800-207, 800-190, 800-162, 800-92, 800-137,
  800-61 Rev. 3, the FIPS other than dates) only number, title, date, status
  and URL were checked; the content summaries rest on prior knowledge.

## 5. Privacy, to be mapped in detail

Privacy is a first-class requirement (architecture.md section 8). The NIST
sources that apply are the NIST Privacy Framework, SP 800-122 on protecting
the confidentiality of personally identifiable information, the privacy
control families of SP 800-53 Rev. 5, and the data-privacy risks that AI
600-1 lists among its generative-AI risks. Beyond titles, these were not
read in this session. The detailed mapping is a Phase 1 task, produced
together with the agent cards.

rBSD's privacy rules stand on their own meanwhile: data stays on the device
by default; sensors and personal data are capabilities granted through the
one policy gate and recorded in the audit chain, which is what makes use
visible to the person; and a CI test proves that an idle system emits no
unexpected traffic.

## 6. What rBSD cites

**Final, cite as normative**

* AI 100-1 (AI RMF 1.0), AI 600-1 (Generative AI Profile), AI 100-2e2025
* SP 800-53 Rev. 5 and SP 800-53B
* SP 800-218 (SSDF), SP 800-218A
* SP 800-207 (Zero Trust), SP 800-190 (containers), SP 800-162 (attribute-based access control), SP 800-92 (log management)
* SP 800-61 Rev. 3, CSWP 29 (Cybersecurity Framework 2.0)
* IR 8587 (protecting tokens), IR 8547 (post-quantum transition)
* FIPS 140-3, 180-4, 203, 204, 205; SP 800-227; SP 800-131Ar2
* SP 800-193, SP 800-147B
* Key Practices for Incident Readiness and Response (Oct 2026)
* Outside NIST: the NSA and CISA memory-safe-language guidance

**Draft, cite as informative and track**

* SP 2400-101 (SI RMF 2.0)
* NCCoE concept paper on agent identity and its comment summary
* IR 8596 (Cyber AI Profile), IR 8605 (COSIS), IR 8605D (planned)
* AI 800-5, SP 800-218r1

## 7. Sources

* [NIST AI Risk Management Framework](https://www.nist.gov/itl/ai-risk-management-framework) and its [resources](https://www.nist.gov/itl/ai-risk-management-framework/ai-risk-management-framework-resources)
* [SI RMF 2.0 initial public draft](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.2400-101.ipd.pdf)
* [CSRC SI Note](https://csrc.nist.gov/si-note), [CAISSI](https://www.nist.gov/caissi), [SI Agent Standards Initiative](https://www.nist.gov/super-intelligence/si-agent-standards-initiative)
* [NCCoE Agentic SI Identity and Authorization project](https://pages.nist.gov/nccoe-ai-identity/) and [concept paper](https://www.nccoe.nist.gov/sites/default/files/2026-02/accelerating-the-adoption-of-software-and-ai-agent-identity-and-authorization-concept-paper.pdf)
* [Analysis of responses on securing AI agents](https://www.nist.gov/publications/summary-analysis-responses-request-information-regarding-security-considerations-ai)
* [COSIS project](https://csrc.nist.gov/Projects/cosis), [CSRC SP 800 index](https://csrc.nist.gov/publications/sp800)
* [CISA: The Case for Memory Safe Roadmaps](https://www.cisa.gov/resources-tools/resources/case-memory-safe-roadmaps)
