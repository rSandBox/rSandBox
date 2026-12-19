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
    rsandbox run [GRANTS...] -- COMMAND
                                 run COMMAND inside a cell that holds only the grants
    rsandbox plan [GRANTS...] [-- COMMAND]
                                 say, as JSON, what the cell could change and what it
                                 could reach, and whether its profile lets it run.
                                 Nothing is built
    rsandbox verify FILE [--expect-last HASH] [--json]
                                 say whether a record is whole
    rsandbox digest [--key FILE] [VALUE...]
                                 the keyed digests of values that are known, to look for
                                 them in a record; one value per line on the standard
                                 input when none is given
    rsandbox mcp [--at-once N] [GRANTS...]
                                 serve an agent harness over the standard streams, as its
                                 MCP server: the tools run, plan and doctor. The grants fix
                                 the cell; a tool call names only the command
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
    --env KEY=VALUE              a variable of the environment; none are inherited
    --cwd DIR                    where COMMAND starts; / by default
    --pids N                     the most processes COMMAND and all it starts may
                                 run at once; a thread counts. Left to the system
                                 by default
    --nodev                      no device files; otherwise null, zero, full, random,
                                 urandom, the cell's own pseudo-terminals and /dev/shm
    --net [PORTS]                the host's network: TCP to any port, or only to PORTS,
                                 a list and ranges as 80,443,8000-8999
    --listen PORTS               TCP ports the cell may listen on, in the host's network
    --udp                        UDP datagrams, to and from any port. What the system
                                 resolver needs to resolve a name
    --profile NAME | FILE        start from a profile's grants and add the rest: a
                                 built-in one (shell, build, workspace, or browser,
                                 desktop or device for the host's tools) or a JSON
                                 file of the same shape
    --approve                    a person approved what the profile asks a person to
                                 approve. Without it such a cell is refused: nothing
                                 runs, and the exit is 3

LIMITS AND REPORTS:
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
                                 text. rsandbox verify reads it back
    --record-key FILE            the file holding the key they are digested under.
                                 This user's own by default, made the first time
                                 a record is asked for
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
    when the time limit ended it, 3 when its profile refused it and nothing
    ran, 2 for a mistake in the options.
";
