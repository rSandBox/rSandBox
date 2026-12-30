# Agents: governance, security and logging

How rSandBox confines agents, and what is to be built on top of that for
governance and logging. rSandBox is for Linux; nothing here is for any other
system, and none of it has a graphical interface.

Status, 30 December 2026. **Built and tested:** sections 2 and 3, the
enforcement, the network by port included; the reading of the posture of
section 4; the record of section 5, its chain and its copy to journald; the
profiles and rules of section 6; and the server and the hooks of section 9.
The signature of a record is built too
([architecture.md](architecture.md#the-signature-of-a-line)).
**Designed, not built:** undo, and sections 7 and 8; the
[roadmap](roadmap.md#set-aside) sets them aside. Each fact about Linux, NIST, OWASP or the law was taken from the
primary source named in section 11 on the day it names, and each fact about a
harness from the page [integrations.md](integrations.md) names, with the
day it was read; what is inference is marked as such.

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
| A cell reaching other agents, services or the host | No network unless it is granted: none but its own loopback. With `--net PORTS`, those TCP ports and no others, by no call; with `--listen PORTS`, those TCP ports bound and listened on, and `listen` refused wherever the network is shared without that grant (a socket never bound can still listen on a port the kernel picks: a limit, in the README); no datagram without `--udp`; no netlink, no other socket; the user's abstract Unix sockets out of reach. None of the host's processes visible or signalable. Sockets inside a read-only grant closed. |
| A cell rummaging through the launcher | It inherits the standard streams and nothing else: no descriptors, no environment, no signal mask, no dumpable mark. The cell's own first process is hidden from it. |
| A cell outliving its welcome | It ends with its command and with its launcher. A stop request reaches the command first; ten seconds, or a second request a quarter of a second or more after the first, end it. Nothing is left behind, zombies included. With `--time SECONDS`, it ends when the limit runs out. |
| A caller not told what a call did | `--result`: one line of JSON on how the cell ended and what it held. `--record`: the same kept, chained line to line, without what was given to the cell. |
| A caller not knowing what the host allows | `rsandbox doctor --json` reports what this kernel allows a confined process to do, and what it does not. |
| A harness's own shell tool running a command with nothing around it | `rsandbox mcp` serves the cell to any harness with a client of the Model Context Protocol: where that shell tool is denied, the server's command line is the policy (section 9). The hooks wrap a shell call in a cell, and are no boundary. |

This is the part OWASP leaves to "complementary controls": veritrail covers
eight of the ten OWASP Top 10 for Agentic Applications (2026) and states that
ASI04 (supply chain) and ASI05 (unexpected code execution) belong at another
layer. The cell is that layer for ASI05 on one machine.

**What a network grant is: a list of ports.** A cell with `--net 443` reaches
port 443 and no other, whatever the command does: the grants are still its
whole reach, held by the kernel. A grant by port does not say an address, a
domain, or what was sent: it is a port on every address the host can route
to, its loopback included, and the cell can read the tables of the network
it shares ([architecture](architecture.md), section 6). `--reach` says an
address and a domain. The cell keeps a network of its own and asks a gate
in the launcher for each connection; a name is looked up only where a rule
names it; what it resolves to is reached only where that is on the public
internet or granted too; and every connection is a line in the record:
where, how much, how it ended, and never what went across.

## 3. Grants as authority

| rSandBox | Means | In revoco's terms | In RFC 9396 |
|---|---|---|---|
| `--ro PATH` | may read | `actions={"read"}` | `actions`, `location=PATH` |
| `--rw PATH` | may read and change | `actions={"read","write"}` | |
| a device granted by itself | may use that device | a tool of its own | one `location` |
| a socket granted by itself | may reach that listener | a tool of its own | one `location` |
| `--net PORTS` | may connect to those TCP ports, and to no others | `actions={"connect"}`, once per port | the port as `location` |
| `--listen PORTS` | may bind and listen on those TCP ports | `actions={"listen"}`, once per port | |
| `--udp` | may send and receive datagrams on any port | an unconstrained `connect` over UDP | none: the kernel has no rule for UDP ports yet |
| `--calls GROUP` | may make the system calls of that group too | `constraints` | attributes |
| `--pids N`, `--nodev`, `--env` | bounds and the rest of the scope | `constraints` | attributes |

Three properties follow from enforcement rather than from a check:

* **Authority cannot grow.** A cell has its grants and nothing else. An agent
  that starts a sub-agent gives it a cell whose grants are a subset; the kernel
  is what stops the subset from becoming a superset. Through the server it
  cannot grow by protocol either: a tool call names a command and can make a
  limit smaller, and nothing else (section 9).
* **Authority ends.** When the launcher ends, the authority ends: there is no
  token to leak that outlives the cell.
* **Authority is visible.** The grant list on the command line is the complete
  authority. `rsandbox plan` says what it means before anything runs, and the
  record keeps it as it was enforced. The command line itself is hidden from
  the process table once the launcher has read it (section 5).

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
| the standard streams | whatever went out of them | not a grant, and not read by `plan`: they are passed as they are |

**Built:** `rsandbox plan` reads this for a grant list and prints it as JSON
before anything runs, with the postures named `nothing-to-undo`,
`file-reversible` and `has-residue`, the places the cell could change, and
what it could reach that looks like a credential
([architecture](architecture.md), section 16). It is a look at the grants, and
it is as exact as the cell, because each grant is what the kernel enforces; a
socket the cell could reach in a directory it may write to is looked for three
levels deep, and the answer says when the look stopped early. retie's
assumption, "a sandboxed, network-cut shell is reversible", is in a cell a
fact about its grants, and `plan` computes it.

**Designed, not built:** undo. `rsandbox run` would take a copy of each
writable grant before the command starts (a reflink where the filesystem
allows it) and offer `rsandbox undo CELL` to put it back. revoco's finding
that "a backup nobody has restored is a hypothesis" applies: an undo would be
drilled against a disposable copy before it is reported as held.

What rSandBox cannot make reversible by itself: a payment, a message, a deploy.
Those are revoco's inverse specifications, on their surfaces.

## 5. The cell record

Every cell should leave one record, written by the launcher, outside the cell.

**What goes in it.** The cell's id; the launcher's user and process; when the
cell started and ended, on the wall clock and the monotonic clock; the program
as it was named; the full grant list, as enforced; the bounds (`--pids`, the
time limit, devices or none); what the kernel allowed at the time (Landlock
ABI version, which locks were closed); how the cell ended: the exit code or
the signal, and the sentence where the cell could not be built or its profile
refused it; and, where a profile carried rules, whether a person approved and
what the cell could have changed.

**What never goes in it by default: content.** Not the command's output, which
is passed straight through and never held; not the values of environment
variables; not the text of arguments, which carry tokens and prompts. For each,
a keyed digest, so that a later search can match a known value without the
record holding it: built as an HMAC-SHA-256 under a key of this user's own,
the same for the same value and giving nothing back without the key, and
`rsandbox digest` computes the digest of a value that is known, to look for.
The industry settles there (OpenAI Codex and Claude Code
ship with content logging off; the W3C Trace Context forbids personal data in
its headers), and the law asks for it: GDPR Article 5(1)(c) limits data to
what is necessary, and Article 5(1)(e) limits how long it is kept. Paths in the
grant list are kept as given: they are the policy, and without them the record
says nothing.

**How it is kept honest.** One JSON object per line. Each line carries the
SHA-256 of the line before it (FIPS 180-4). Said plainly, as the author's own
README says of its ledger: a chain detects edits, reorders and interior
deletions, and **not the truncation of the newest lines**. Detecting that
needs the latest hash kept somewhere else: a witness. Certificate Transparency
(RFC 9162) and the `tlog-witness` specification are the model; AWS CloudTrail's
signed digest files are the working example.

Built: `rsandbox verify FILE` reads a chain back and names the first line that
is wrong, by its number; `--expect-last HASH` is the witness, and says whether
the record still ends where the witness says it does; and an Ed25519
signature of each line by the launcher's key (FIPS 186-5), as veritrail signs
its delegations, which a reader checks with the public key alone. A launcher
that is killed writes no line: the record then says nothing of that cell.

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
* **journald is a transport, not a store.** Its fields that say who sent a
  line (`_PID`, `_UID`, `_GID`) come from the datagram's credentials, which a
  sender cannot choose, which makes one datagram per cell a good *copy*. Its
  `_CMDLINE` and `_EXE` are read from `/proc`, and the first can be set by
  the sender: a process may write over its own command line, which the
  launcher does before it sends anything, as journald would otherwise keep
  every argument of every cell as plain text (measured on systemd 260). It
  keeps no datagram longer than 4,096 bytes and says nothing when it drops
  one; it drops above ten thousand messages per thirty seconds per service;
  its storage may be volatile; and its seals are interval hashes, not a chain
  per line.

So the barrier is the one the cell already has: the record is a file of the
launcher's, outside every cell, and a cell cannot reach what it was not
granted. **Built:** `--record FILE`, appending one line; `--record-key FILE`;
`--send-journal`, sending the same line to journald as one datagram, shortened
where the whole of it would pass what journald keeps; `rsandbox verify FILE`;
and `rsandbox digest`. **Designed, not built:** a field naming that follows
the OCSF `ai_operation` profile and the OpenTelemetry GenAI conventions where
they have names (both
are young: OCSF has no agent category, and the GenAI conventions' first
standalone release is version 0.1.0), without claiming conformance to either.
The names in the record today are rSandBox's own.

## 6. Policy

Grants on a command line are complete but long. **Built:** a profile that
names them once — `--profile shell`, `build` or `workspace`; `browser`,
`desktop` or `device` for the host's tools ([tools.md](tools.md)); `poc` or
`package` for security research ([threat-model.md](threat-model.md)) — or a JSON
file of the same shape; and rules that read the posture of section 4. This is
the built-in `build`, as its file holds it, its description cut:

```json
{
  "description": "What compiles and tests: …",
  "ro": ["/usr", "/etc"],
  "ro_if_there": ["/bin", "/sbin", "/lib", "/lib64"],
  "tmpfs": ["/tmp", "/var/tmp"],
  "env": {
    "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
    "HOME": "/tmp"
  },
  "pids": 1024,
  "time": 3600,
  "rules": [
    { "effect": "require_approval", "exposure": true,
      "reason": "It could read what is confidential and also reach out of this machine, which is how an injected prompt leaks secrets: …" },
    { "effect": "allow", "posture": ["nothing-to-undo", "file-reversible"] },
    { "effect": "require_approval", "posture": ["has-residue"],
      "reason": "A socket, a device or the network is granted, and what they do leaves this machine: a person should own that." }
  ]
}
```

`rsandbox run --profile build --rw "$PWD" -- make`. A rule that would need a
person, with no way to ask one, refuses: exit code 3 and one sentence, and
nothing runs. An agent-first tool has no dialog to pop up; the harness that
called it is where the question goes, and `--approve` is its word that a
person answered. A rule with the effect `deny` refuses whatever anyone says.
No built-in profile grants a home directory, a socket or a device, and only
`package` reaches the network, through its gate to the registries: a caller
that needs more names it, and the rule then asks for a person.

**Built in 0.2.0: the exposure guard.** Prompt injection leaks a secret when
one context holds private data, untrusted input and a way out. An agent
reads untrusted input all the time, so rSandBox breaks the other two legs
apart. A cell is *exposed* when it could reach something confidential (a
place marked with `--confidential` or a profile's `confidential` list, or a
store of credentials that `rsandbox plan` names) while it holds a way out
(the network, or any socket it could reach). Under every profile, and with
no profile at all, an exposed cell needs a person: exit `3` unless
`--approve`. A profile changes that only with a rule that names `exposure`:
`{"effect": "deny", "exposure": true, ...}` forbids it outright, and
`{"effect": "allow", "exposure": true}` lets it run. The refusal names what
is confidential and the way out, and says the safe design: give the reading
and the reaching out to two cells. `rsandbox plan` reports `exposure`, and
the result line and the record say `exposed`. It is read from the grants
before the cell is built; following data from one cell to the next through
the record is designed ([direction.md](direction.md), pillar 2), not built.

## 7. Identity and delegation

veritrail's model: a human's authority is signed to an agent, and each agent
signs a narrower authority to the next; the chain is verified back to a named
human, and a revoked grant fails every action under it.

**Designed, not built:** the leaf of that chain is a cell. `rsandbox run
--delegation FILE` would verify, with the human's public key, that a signed
delegation names this agent, this purpose, these grants or wider ones, and a
time that has not run out, before it builds the cell. The launcher would not
hold any private key. The cell id is built: 256 bits from `getrandom`, set as
the cell's hostname and given as `RSANDBOX_CELL` in its environment, so that a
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

## 9. Every agent harness

rSandBox is model-agnostic: the model never matters, only where the tool
call executes does, and it can confine only a call that executes on a Linux
machine the caller controls. What a vendor runs on its own machines is
beyond anyone's reach but the vendor's. **Built:** two ways into a harness.
[integrations.md](integrations.md) has the configuration of each as its
vendor documents it, with the page and the day it was read, or says "not
verified".

| Way | What it is | What it holds |
|---|---|---|
| `rsandbox mcp` | A server on the harness's standard streams, by the Model Context Protocol, with the tools `run`, `plan` and `doctor` | The cell, where the harness's own shell tool is denied: the server's command line is then the policy, and nothing a model writes can widen it |
| `rsandbox hook claude-code`, `rsandbox hook codex` | The request a harness makes before a shell call, answered with the same call in a cell | Convenience, and no boundary: both vendors say so of their hooks |
| `rsandbox run` | The command line | The cell, wherever the tool is the caller's own code |

Three properties follow from how the server is made
([architecture](architecture.md), section 17):

* **Authority cannot grow, by protocol.** The server's cell is read once,
  before the first message, from its own command line, which the harness's
  configuration holds. A tool call names a command, a directory of the cell
  and a limit no longer than the server's own; anything else is refused
  before any cell exists.
* **The question goes to the harness, or the call is refused.** A profile's
  rule that needs a person is put where the harness can ask one — Claude
  Code, shown the command as it would run — and refuses the call where it
  cannot, as the launcher does. No path lets a cell that needs a person run
  without one.
* **Nothing outlives the caller.** Every cell is a child of the server and
  is tied to it: a harness that ends takes its cells with it. The record is
  the server's own where its command line names one (`--record`), and holds
  a line for every cell it ran, without what was given to it.

No library speaks the protocol, and none is bound into a process: a cell is
built between `fork` and `exec`, which is sound only in a process with one
thread, so the server starts every cell as a child process. No agent
harness was run against it here; what each does with an answer is as its
pages say.

## 10. What is built first

[roadmap.md](roadmap.md) has the order. In one paragraph: the record, the
posture and the profiles are built, because they make a cell legible to the
tools that already exist; so is a way for every harness to call a cell, the
server and the two hooks; then the host's tools, tested in cells; then
the network by address and by name, on top of the network by port, because
a port is a coarse grant and no connection was recorded: all five are in the
source; then undo and the delegation check; then the agents, which are
clients of all the former.

## 11. Sources

All opened on 2026-12-16; `journald.conf(5)` and the kernel's source at the
tag `v6.18` on 2026-12-17. The page of each agent harness, and the day it
was read, are named in [integrations.md](integrations.md).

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
  [journald.conf(5)](https://www.freedesktop.org/software/systemd/man/latest/journald.conf.html),
  for the rate limit and its defaults;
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
