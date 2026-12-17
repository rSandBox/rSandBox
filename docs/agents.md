# Agents: governance, security and logging

How rSandBox confines agents, and what is to be built on top of that for
governance and logging. rSandBox is for Linux; nothing here is for any other
system, and none of it has a graphical interface.

Status, 17 December 2026. **Built and tested:** sections 2 and 3, the
enforcement, the network by port included. **Designed, not built:** sections 4
to 8. Each fact about Linux,
NIST, OWASP or the law was taken from the primary source named in section 10 on
that date; what is inference is marked as such.

## 1. The idea: the grant is the unit of authority

A cell is built from a list of grants. That list is enforced by the kernel,
twice over, with no program of rSandBox running in between. So the one list is
three things at once:

* **the policy**, in the only form that cannot be disobeyed;
* **the blast radius**, complete and known before the command starts;
* **the record** of what was allowed, exact because it is what was enforced.

Most agent governance answers "was this allowed" and "was this logged" after
the fact, by inspecting calls. rSandBox's answer is made before the fact, by
construction: a tool call cannot touch what its cell was not granted, so the
question of whether it did has one source of truth, and that source is the
kernel. We call this **governance by construction**. It is what rSandBox adds
to the author's [agent-governance](https://github.com/rsh1k/agent-governance)
tools, which say of themselves that execution sandboxing belongs at "a
different layer than provenance".

## 2. What a cell gives an agent system today

Each line is enforced by the kernel and covered by a test
([architecture](architecture.md)).

| Risk | What the cell does |
|---|---|
| Unexpected code execution: a tool call runs something it should not | It runs inside the cell or not at all. Whatever it runs finds nothing beyond the grants, cannot mount, cannot make a namespace, cannot load kernel code. |
| A cell gaining privileges | `no_new_privs` is set before anything runs: an exec can never raise privileges. The cell's processes are the launcher's user, mapped to itself and nobody else. |
| A cell reaching other agents, services or the host | No network unless it is granted: none but its own loopback. With `--net PORTS`, those TCP ports and no others, by no call; with `--listen PORTS`, only those ports listened on; no datagram without `--udp`; no netlink, no other socket; the user's abstract Unix sockets out of reach. None of the host's processes visible or signalable. Sockets inside a read-only grant closed. |
| A cell rummaging through the launcher | It inherits the standard streams and nothing else: no descriptors, no environment, no signal mask, no dumpable mark. The cell's own first process is hidden from it. |
| A cell outliving its welcome | It ends with its command and with its launcher. A stop request reaches the command first; ten seconds, or a second request, end it. Nothing is left behind, zombies included. |
| A caller not knowing what the host allows | `rsandbox doctor --json` reports what this kernel allows a confined process to do, and what it does not. |

This is the part OWASP leaves to "complementary controls": veritrail covers
eight of the ten OWASP Top 10 for Agentic Applications (2026) and states that
ASI04 (supply chain) and ASI05 (unexpected code execution) belong at another
layer. The cell is that layer for ASI05 on one machine.

**What a network grant is: a list of ports.** A cell with `--net 443` reaches
port 443 and no other, whatever the command does: the grants are still its
whole reach, held by the kernel. What a grant does not say yet: an address, a
domain, or what was sent. A grant is a port on every address the host can
route to, its loopback included, and the cell can read the tables of the
network it shares ([architecture](architecture.md), section 6). A rule by
address and by name, and a record of every connection, need a connection the
host makes for the cell: the next part of the roadmap.

## 3. Grants as authority

| rSandBox | Means | In revoco's terms | In RFC 9396 |
|---|---|---|---|
| `--ro PATH` | may read | `actions={"read"}` | `actions`, `location=PATH` |
| `--rw PATH` | may read and change | `actions={"read","write"}` | |
| a device granted by itself | may use that device | a tool of its own | one `location` |
| a socket granted by itself | may reach that listener | a tool of its own | one `location` |
| `--net PORTS` | may connect to those TCP ports, and to no others | `actions={"connect"}`, once per port | the port as `location` |
| `--listen PORTS` | may listen on those TCP ports | `actions={"listen"}`, once per port | |
| `--udp` | may send and receive datagrams on any port | an unconstrained `connect` over UDP | none: the kernel has no rule for UDP ports yet |
| `--pids N`, `--nodev`, `--env` | bounds and the rest of the scope | `constraints` | attributes |

Three properties follow from enforcement rather than from a check:

* **Authority cannot grow.** A cell has its grants and nothing else. An agent
  that starts a sub-agent gives it a cell whose grants are a subset; the kernel
  is what stops the subset from becoming a superset.
* **Authority ends.** When the launcher ends, the authority ends: there is no
  token to leak that outlives the cell.
* **Authority is visible.** The grant list on the command line is the complete
  authority, readable by whoever reads the process table.

What a grant does not say: who asked for it, on whose behalf, and for what
purpose. That is the delegation chain of veritrail, and it is not built here
(section 7).

## 4. Reversibility, read from the grants

revoco's thesis is that recovery is the missing half of agent security:
`containment = prevented + verifiably recovered`. It treats reversibility as an
input to authorization (one of its rules: "No rollback path exists, so a
person must own this decision."), with postures ranked `unknown < irreversible
< compensable < reversible < idempotent`. retie applies it to a shell: "a
sandboxed, network-cut shell is reversible so it runs without prompting".

Today that is an assumption about the sandbox. In a cell it is a fact about the
grants, and it can be computed:

| Grants of the cell | What the cell could have changed | Posture |
|---|---|---|
| read-only grants only, and tmpfs | nothing outside the cell | nothing to undo |
| and writable grants | exactly those trees | reversible, by a copy taken before and put back after |
| and a socket or a device granted by itself | and whatever those did | residue: compensable at most, and the policy should know |
| and the network: `--net`, `--listen`, `--udp` | whatever was sent to the ports granted and received from them, and whatever a port listened on was asked | residue that leaves the machine: compensable at most, and a person should own the grant |
| streams to a terminal or a pipe | whatever went out of them | residue, as with any program |

**Designed, not built:** `rsandbox plan` prints this table for a grant list, as
JSON, before anything runs; and `rsandbox run` can take a copy of each writable
grant before the command starts (a reflink where the filesystem allows it) and
offer `rsandbox undo CELL` to put it back. revoco's finding that "a backup
nobody has restored is a hypothesis" applies: an undo would be drilled against
a disposable copy before it is reported as held.

What rSandBox cannot make reversible by itself: a payment, a message, a deploy.
Those are revoco's inverse specifications, on their surfaces.

## 5. The cell record

Every cell should leave one record, written by the launcher, outside the cell.

**What goes in it.** The cell's id; the launcher's user and process; when the
cell started and ended, on the wall clock and the monotonic clock; the program
and its arguments; the full grant list, as enforced; the bounds (`--pids`,
devices or none); what the kernel allowed at the time (Landlock ABI version,
which locks were closed); how the cell ended: the exit code or the signal, the
stop requests and whether the grace period ran out.

**What never goes in it by default: content.** Not the command's output, which
is passed straight through and never held; not the values of environment
variables; not the text of arguments, which carry tokens and prompts. For each,
a keyed digest, so that a later search can match a known value without the
record holding it. The industry settles there (OpenAI Codex and Claude Code
ship with content logging off; the W3C Trace Context forbids personal data in
its headers), and the law asks for it: GDPR Article 5(1)(c) limits data to
what is necessary, and Article 5(1)(e) limits how long it is kept. Paths in the
grant list are kept as given: they are the policy, and without them the record
says nothing.

**How it is kept honest.** One JSON object per line. Each line carries the
SHA-256 of the line before it (FIPS 180-4), and optionally an Ed25519 signature
of its hash by the launcher's key (FIPS 186-5), as veritrail signs its
delegations. Said plainly, as the author's own README says of its ledger: a
chain detects edits, reorders and interior deletions, and **not the truncation
of the newest lines**. Detecting that needs the latest hash kept somewhere
else: a witness. Certificate Transparency (RFC 9162) and the `tlog-witness`
specification are the model; AWS CloudTrail's signed digest files are the
working example.

**Why it is the launcher's own file, and not something the system keeps.**
Each of the obvious anchors was checked, and none holds for an unprivileged
launcher:

* **The kernel's audit log cannot be written from a cell**: a process in a
  user namespace that is not the first one is refused outright
  (`-ECONNREFUSED`), and a userspace record needs `CAP_AUDIT_WRITE` in the
  first namespace. The container identifier for audit records (`contid`) is
  not in the mainline kernel. `loginuid` can be set by any process while it is
  unset, and is inherited across user namespaces: not a trust anchor.
* **No file can be made append-only without privileges.** The `append-only`
  attribute needs `CAP_LINUX_IMMUTABLE`; file seals exist only for memory-backed
  files.
* **journald is a transport, not a store.** Its trusted fields (`_PID`,
  `_UID`, `_COMMAND_LINE`) are collected from the sender's credentials and
  cannot be forged, which makes one datagram per cell a good *copy*; but its
  storage may be volatile, it drops above ten thousand messages per thirty
  seconds per service, and its seals are interval hashes, not a chain per line.

So the barrier is the one the cell already has: the record is a file of the
launcher's, outside every cell, and a cell cannot reach what it was not
granted. **Designed, not built:** `--record FILE`, appending one line;
`--send-journal`, sending the same line to journald; `rsandbox verify FILE`,
checking a chain; and a field naming scheme that follows the OCSF `ai_operation`
profile and the OpenTelemetry GenAI conventions where they have names (both
are young: OCSF has no agent category, and the GenAI conventions' first
standalone release is version 0.1.0), without claiming conformance to either.

## 6. Policy

Grants on a command line are complete but long. **Designed, not built:** a
profile file that names them once, and rules that read the posture of section 4:

```yaml
profile: build
ro: [/usr, /etc, /bin]
tmpfs: [/tmp]
pids: 256
env:
  PATH: /usr/bin:/bin
rules:
  - effect: allow
    posture: [nothing-to-undo, file-reversible]
  - effect: require_approval
    posture: [has-residue]
    reason: "A socket, a device or the network leaves this machine: a person owns this."
```

`rsandbox run --profile build --rw "$PWD" -- make`. A rule that would need a
person, with no way to ask one, refuses: exit code 3 and one sentence. An
agent-first tool has no dialog to pop up; the harness that called it is where
the question goes.

## 7. Identity and delegation

veritrail's model: a human's authority is signed to an agent, and each agent
signs a narrower authority to the next; the chain is verified back to a named
human, and a revoked grant fails every action under it.

**Designed, not built:** the leaf of that chain is a cell. `rsandbox run
--delegation FILE` would verify, with the human's public key, that a signed
delegation names this agent, this purpose, these grants or wider ones, and a
time that has not run out, before it builds the cell. The launcher would not
hold any private key. A cell id from `getrandom` (256 bits) would be set as the
cell's hostname and given as `RSANDBOX_CELL` in its environment, so that a
program's own log lines can be joined to the cell record without the record
holding their content.

What the kernel can anchor is little, and it is said here so that it is not
overestimated: `loginuid` is set by the login service for sessions it manages
and is otherwise self-assigned; the audit session id is read-only in procfs
but means nothing to a process that cannot reach the audit log.

## 8. Built-in agents

rSandBox is to be agentic by default: agents built in, several at once,
working together. Two rules keep that from becoming a privilege problem.

1. **An agent is a subject like any other.** Each built-in agent runs in a cell
   of its own, with the least grants that let it work (NIST AC-6 says so of
   system processes too). There is no agent that runs unconfined.
2. **Agents cooperate through named channels only.** A cell has no network
   unless its grants name ports, and its read-only directories have their
   sockets closed. The channel an agent is given is a Unix socket granted by
   itself, held by the harness outside every cell; a network grant reaches
   ports, and another agent's channel only where the harness opened that port
   on purpose. Every message between agents is signed, as veritrail signs
   delegations, and names the delegation it is made under.

Roles foreseen, none built:

| Agent | In its cell | Works on |
|---|---|---|
| the gate | a policy file, the delegation's public key | turns a requested tool call into a grant list, or a refusal with a reason |
| the recorder | the record file, its own key | writes one line per cell; hands the latest hash to a witness |
| the watcher | the process table | holds the launchers' process numbers, watches for a grant to be revoked, stops every cell under it |
| the inspector | `/proc`, `/etc/os-release` | re-runs the doctor's probes before a run when the kernel may have changed |

They run concurrently because cells are independent: no shared memory, one
channel each. They cooperate because each one's output is another's grant list
and record.

## 9. What is built first

[roadmap.md](roadmap.md) has the order. In one paragraph: the cell record and
the posture computation, because they make a cell legible to the tools that
already exist; then the network by address and by name, on top of the network
by port that is built, because a port is a coarse grant and no connection is
recorded yet; then the profile and the delegation check; then the agents,
which are clients of all the former.

## 10. Sources

All opened on 2026-12-16.

* The author's tools: [agent-governance](https://github.com/rsh1k/agent-governance),
  [revoco](https://github.com/rsh1k/revoco), [veritrail](https://github.com/rsh1k/veritrail),
  [mcp-gate](https://github.com/rsh1k/mcp-gate), [retie](https://github.com/rsh1k/retie),
  [mnemosyne](https://github.com/rsh1k/mnemosyne): their READMEs, for what
  each one is and claims.
* OWASP: [Top 10 for Agentic Applications 2026](https://genai.owasp.org/top-10-for-agentic-applications-2026/)
  (ASI01 to ASI10); [Agent Control Standard](https://genai.owasp.org/resource/agent-control-standard-acs/).
* NIST: [AI RMF 1.0](https://nvlpubs.nist.gov/nistpubs/ai/NIST.AI.100-1.pdf);
  [Generative AI Profile](https://nvlpubs.nist.gov/nistpubs/ai/NIST.AI.600-1.pdf)
  (GV-1.7-001, MS-2.7-001, MS-2.8-003, MS-4.2-004);
  [SP 800-53 Rev. 5](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-53r5.pdf)
  (AC-3, AC-4, AC-6, AU-2, AU-3, AU-9, AU-10);
  [SP 800-207 Zero Trust](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-207.pdf);
  [the concept paper on agent identity and authorization](https://www.nccoe.nist.gov/sites/default/files/2026-02/accelerating-the-adoption-of-software-and-ai-agent-identity-and-authorization-concept-paper.pdf);
  [FIPS 180-4](https://csrc.nist.gov/pubs/fips/180-4/upd1/final), [FIPS 186-5](https://csrc.nist.gov/pubs/fips/186-5/final).
  NIST's agent standards effort is now the "SI Agent Standards Initiative".
* IETF: [RFC 9396 Rich Authorization Requests](https://www.rfc-editor.org/rfc/rfc9396.html);
  [RFC 9162 Certificate Transparency](https://datatracker.ietf.org/doc/html/rfc9162);
  [W3C Trace Context](https://www.w3.org/TR/trace-context/);
  [CloudEvents 1.0.2](https://raw.githubusercontent.com/cloudevents/spec/v1.0.2/cloudevents/spec.md).
* Logging formats: [OCSF categories](https://schema.ocsf.io/categories) and
  its `ai_operation` profile; [OpenTelemetry GenAI conventions](https://opentelemetry.io/docs/specs/semconv/gen-ai/);
  [SP 800-188 de-identification](https://csrc.nist.gov/pubs/sp/800/188/final).
* Linux: the kernel's [audit code](https://raw.githubusercontent.com/torvalds/linux/master/kernel/audit.c)
  and [procfs base](https://raw.githubusercontent.com/torvalds/linux/master/fs/proc/base.c);
  [capabilities(7)](https://man7.org/linux/man-pages/man7/capabilities.7.html);
  [the journald native protocol](https://systemd.io/JOURNAL_NATIVE_PROTOCOL/) and
  [journal file format](https://systemd.io/JOURNAL_FILE_FORMAT/);
  [memfd_create(2)](https://man7.org/linux/man-pages/man2/memfd_create.2.html);
  [the Landlock header](https://github.com/torvalds/linux/blob/master/include/uapi/linux/landlock.h).
* Witnessing: [tlog-tiles](https://c2sp.org/tlog-tiles), [tlog-witness](https://c2sp.org/tlog-witness);
  [CloudTrail log file validation](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-log-file-validation-intro.html);
  Bellare and Yee, [forward-secure audit logs](https://eprint.iacr.org/2001/035).
* Law: [GDPR Article 5](https://gdpr-info.eu/art-5-gdpr/); the
  [EU AI Act](https://eur-lex.europa.eu/legal-content/EN/TXT/?uri=CELEX%3A02024R1689-20260727),
  Articles 12, 14 and 19.
* Products, for what they log by default: [Codex configuration](https://learn.chatgpt.com/docs/config-file/config-reference),
  [Claude Code monitoring](https://code.claude.com/docs/en/monitoring-usage.md).

Not verified, and so not relied on: Schneier and Kelsey's 1999 paper on
secure audit logs (its text could not be fetched); any NIST definition of
"agent"; any standard for digesting arguments instead of logging them.
