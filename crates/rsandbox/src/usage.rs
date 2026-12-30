// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The rSandBox Project and contributors

//! What `rsandbox --help` says, and what every refusal for a mistake in the
//! options says after it: the options, once, where any part of the program
//! can show them.

pub const USAGE: &str = "\
rsandbox: native, agent-first cells on Linux.

USAGE:
    rsandbox doctor [--json]     report what this Linux kernel allows a
                                 confined process to do, and how many cells
                                 this machine can hold at once
    rsandbox apparmor [PATH...]  print the AppArmor profile that lets this program
                                 build cells where the system restricts user
                                 namespaces (Ubuntu 24.04 and later), for its own
                                 path or the paths given. Not for a debug build
    rsandbox run [GRANTS...] -- COMMAND
                                 run COMMAND inside a cell that holds only the grants
    rsandbox plan [--probe] [GRANTS...] [-- COMMAND]
                                 say, as JSON, what the cell could change and what it
                                 could reach, and whether its profile lets it run.
                                 Nothing is built, unless --probe comes first: then the
                                 cell is, and its walls are tried from inside in place
                                 of COMMAND. The exit is 1 where one does not hold
    rsandbox engagement check FILE [--engagement-key KEY]
                                 say, as JSON, what an engagement states, its digest and
                                 whether it is open now; the exit is 3 where it is not
    rsandbox engagement pin FILE [NAME...]
                                 print the file again, with every name in scope pinned to
                                 the addresses it resolves to now, and each NAME under one
    rsandbox engagement sign FILE [--sign-key KEY]
                                 print the signature of an engagement, to be kept beside
                                 it as FILE.sig
    rsandbox verify FILE [--public-key KEY]... [--expect-line HASH]
                         [--expect-last HASH] [--json]
                                 say whether a record is whole; with a public key, whether
                                 every line is signed with it; and whether it still holds,
                                 or ends at, the line whose digest a witness kept
    rsandbox attest FILE [--cell ID] [--line N]
                                 print the signed lines of a record as attestations, for
                                 a verifier of in-toto and DSSE that knows no rSandBox
    rsandbox public-key [KEY | --new KEY]
                                 print the public half of the key that signs this user's
                                 records, or of the one in KEY; --new makes one there
    rsandbox digest [--key FILE] [VALUE...]
                                 the keyed digests of values that are known, to look for
                                 them in a record; one value per line on the standard
                                 input when none is given
    rsandbox mcp [--at-once N] [--ready N] [GRANTS...]
                                 serve an agent harness over the standard streams, as its
                                 MCP server: the tools run, plan and doctor. The grants fix
                                 the cell; a tool call names only the command. N cells may
                                 run at once (4), and N are kept built for calls to come (1)
    rsandbox hook claude-code|codex [GRANTS...]
                                 the request a harness makes before a shell call, answered
                                 with the same call inside a cell
    rsandbox --help
    rsandbox --version

GRANTS:
    --ro PATH | SRC=DEST         a file or directory the cell may only read
    --rw PATH | SRC=DEST         one the cell may also change
    --tmpfs DIR                  an empty memory-backed directory. It is mounted
                                 with the grants, parents before children: one
                                 may hold a grant, or hide what a read-only
                                 grant keeps under it
    --tmpfs-size SIZE            the most each --tmpfs directory may hold, as 512M
                                 or 2G; 64M by default. What it holds is memory,
                                 and counts toward --memory
    --env KEY=VALUE              a variable of the environment; none are inherited
    --cwd DIR                    where COMMAND starts; / by default
    --pids N                     the most processes COMMAND and all it starts may
                                 run at once; a thread counts. Left to the system
                                 by default
    --nodev                      no device files; otherwise null, zero, full, random,
                                 urandom, the cell's own pseudo-terminals and /dev/shm
    --calls GROUP                system calls beside those every cell may make: debug,
                                 to trace the cell's own processes (gdb, strace, the
                                 leak check of AddressSanitizer); aio, for libaio;
                                 numa, to place memory on the nodes of a large machine.
                                 Every call that is not on the list is refused:
                                 docs/system-calls.md
    --net [PORTS]                the host's network: TCP to any port, or only to PORTS,
                                 a list and ranges as 80,443,8000-8999
    --listen PORTS               TCP ports the cell may listen on, in the host's network
    --udp                        UDP datagrams, to and from any port. What the system
                                 resolver needs to resolve a name
    --reach RULE                 the network through a gate, to what the rules name and
                                 nowhere else: DOMAIN[:PORT], with everything under it;
                                 A.B.C.D[/PREFIX][:PORT]; or [IPv6[/PREFIX]][:PORT]. A
                                 rule without a port is 80 and 443. Names are resolved
                                 by the gate, and only where a rule names them. The
                                 cell's programs find the gate in HTTP_PROXY,
                                 HTTPS_PROXY and ALL_PROXY. Not with --net, --listen
                                 or --udp
    --engagement FILE            hold the cell to rules of engagement: who authorized the
                                 work, until when, and what is in scope and out of it.
                                 It grants nothing. A cell outside it is refused and
                                 nothing runs, whoever approves; the gate refuses what
                                 is out of scope inside --reach, and an address that a
                                 name was not pinned to. The cell ends with it
    --engagement-key KEY         the engagement has to be signed with this public key, by
                                 the signature beside it in FILE.sig, or nothing runs
    --profile NAME | FILE        start from a profile's grants and add the rest: a
                                 built-in one (shell, build, workspace; browser,
                                 desktop or device for the host's tools; poc or
                                 package for security research) or a JSON file of
                                 the same shape
    --approve                    a person approved what the profile asks a person to
                                 approve. Without it such a cell is refused: nothing
                                 runs, and the exit is 3
    --confidential PATH          mark a host path as confidential data; it grants
                                 nothing. A cell that could reach it (or a store of
                                 credentials) while it holds the network or could
                                 reach a socket is exposed, and needs --approve
                                 unless its profile has a rule for exposure

LIMITS AND REPORTS:
    --memory SIZE                the most memory the cell may hold, as 512M or 2G
                                 (powers of 1024): what its processes allocate, the
                                 files of its tmpfs and its page cache, with no swap
                                 beyond it. A cell that needs more is ended, all of
                                 it, and ends memory-limit
    --cpus N                     the processor time the cell may use, as 2 or 0.5
                                 processors. Both are kept in a cgroup of the cell's
                                 own, below one this user's systemd delegates; where
                                 there is none, a cell that asks is refused.
                                 rsandbox doctor says which
    --time SECONDS               the longest the cell may live. At the end of it
                                 COMMAND is asked to stop, and made to after the
                                 grace period; the exit is then 124
    --result FD | FILE           one line, as JSON, about the cell when it ends: how
                                 it ended, how long the building and the command
                                 took, and the grants as enforced. FD is a
                                 descriptor the caller opened, from 2 up; FILE is
                                 appended to, one write per line
    --record FILE                the same line, with more, kept in this file when the
                                 cell ends, chained to the line before it by its
                                 SHA-256. The arguments and the values of the
                                 environment are keyed digests in it, never their
                                 text. With --reach, a line for every connection
                                 as it ends. rsandbox verify reads it back. Each line
                                 is signed, and a cell that could read the key it is
                                 signed with is refused
    --record-key FILE            the file holding the key they are digested under.
                                 This user's own by default, made the first time
                                 a record is asked for
    --sign-key KEY               the file with the private key the record is signed with,
                                 Ed25519 in PEM. This user's own by default, made the
                                 first time a record is asked for
    --unsigned                   keep the record without signatures
    --send-journal               send the line to journald as well, as a copy that
                                 holds what journald notes of whoever sent it.
                                 Needs --record

WHAT A CELL IS:
    It starts from an empty root and holds only what was granted. The kernel
    confines it; rSandBox has no daemon, needs no privileges and runs no code
    between the command and the kernel.

    It has a network of its own, with nothing in it but a loopback, sees none
    of the host's other processes, has no controlling terminal, and inherits
    nothing but the standard streams. A program is found through the cell's
    own PATH.

    Its hostname and RSANDBOX_CELL in it are the cell's id: 256 bits of the
    kernel's randomness, in hexadecimal. Every line about the cell names it.
    Once the options are read, the launcher's command line says \"rsandbox run\"
    and nothing more: ps shows nothing of the command.

    With the network granted, the cell shares the host's, and nothing goes
    there that was not granted: only the TCP ports named may be reached, and
    nothing may listen unless --listen says so, nor send a datagram unless
    --udp does. No other kind of socket can be made: not netlink, not a packet
    socket. The user's abstract Unix sockets stay closed, and no connection
    is started without the call that ports are checked in. Needs Landlock ABI
    version 6 (Linux 6.12).

    With --reach, the cell keeps a network of its own and reaches the host's
    through a gate in the launcher, which speaks to its programs as a proxy
    does: HTTP, and the fifth version of the protocol named after socks. A
    name is looked at before it is looked up, and what it resolves to is
    looked at before anything is connected: a name reaches only what is on
    the public internet, unless its range is granted too. With --record, one
    line is kept for every connection: where, how much, how it ended, and
    why it was refused; never what went across. Needs the same Landlock
    version as the network granted. Only TCP connections are carried, over
    that protocol only the command CONNECT; under TLS the bytes go as they
    are, and the gate reads nothing in them. Over plain HTTP a connection
    the program keeps is read request by request, and Host has to be the
    place each one asks for. A cell whose lines cannot be kept is ended,
    with the exit 125.

    Grants and tmpfs directories are mounted parents before children, whatever
    the order they are given in. No two share a place, and none is placed on a
    path that the host keeps as a link.

    A device file works when it is granted by itself. Inside a granted
    directory, device files are inert: the grant did not name them. One
    granted read-only is held by Landlock alone, and is refused where that
    cannot hold.

    The same goes for sockets: what listens on one acts for this user, so a
    directory granted read-only has its sockets closed. A socket the cell must
    reach is granted by itself.

    It ends when COMMAND ends, and it ends with its launcher. A request to
    stop the launcher reaches COMMAND first; ten seconds, or a second
    request, end it for good. With --time, the limit does the same at its end.

    Exit codes: 125 when the cell could not be built, 127 when the command
    could not start, 128 plus the signal when the command was killed, 124
    when the time limit ended it, 3 when its profile or the exposure guard
    refused it, or it is outside its engagement, and nothing ran, 2 for a
    mistake in the options.
";
