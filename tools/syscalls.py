#!/usr/bin/env python3
"""Write the system-call table of `rsandbox-sys` from the kernel's own tables.

No number is typed by hand. The script reads the tables Linux publishes for
each machine architecture, and the machine-code identifiers that seccomp
checks from `<linux/audit.h>`, and writes
`crates/rsandbox-sys/src/linux/syscalls.rs`.

    # once, into an empty directory, from one kernel tag
    curl -O https://raw.githubusercontent.com/torvalds/linux/<tag>/<file>   # see TABLES
    echo '#include <linux/audit.h>' | gcc -E -dM - | grep '^#define' > audit.txt

    python3 -I tools/syscalls.py --kernel DIR --out crates/rsandbox-sys/src/linux/syscalls.rs

    # compare with the libc crate, architecture by architecture
    python3 -I tools/syscalls.py --kernel DIR --check --libc ~/.cargo/registry/src/*/libc-*/src

With `--check` nothing is written: the numbers are compared with those of the
libc crate for every architecture both know, and a matrix is printed. libc
0.2.191 differs in one place: it gives m68k `umount` as 52, where the kernel
table says 22. The kernel table wins. libc publishes no MIPS n32 numbers.

Besides the numbers of the calls rSandBox names, the file says which numbers
the kernel gives to no call at all, on every architecture whose table is one
file. A cell answers ENOSYS to them, and to every number above the table:
Linux fills an old gap now and then, as it did with `uprobe` at 336, and a
call the filter has never heard of must not go through. The architectures
that share `asm-generic/unistd.h` keep their gaps open, because their
processor-specific calls live there, as RISC-V's cache flush does.
"""
import argparse
import pathlib
import re
import shutil
import subprocess
import sys

KERNEL_TAG = "v6.18"
KERNEL_URL = f"https://raw.githubusercontent.com/torvalds/linux/{KERNEL_TAG}/"

# Each row: a name, the kernel file it comes from, the ABI columns to take,
# and the number every entry has to be shifted by. MIPS tables count from a
# base that differs per ABI; every other table holds the final numbers.
TABLES = [
    ("x86_64", "arch/x86/entry/syscalls/syscall_64.tbl", {"common", "64"}, 0),
    ("x86", "arch/x86/entry/syscalls/syscall_32.tbl", {"i386", "common"}, 0),
    ("arm", "arch/arm/tools/syscall.tbl", {"common"}, 0),
    ("generic", "include/uapi/asm-generic/unistd.h", None, 0),
    ("powerpc", "arch/powerpc/kernel/syscalls/syscall.tbl", {"common", "nospu", "32"}, 0),
    ("powerpc64", "arch/powerpc/kernel/syscalls/syscall.tbl", {"common", "nospu", "64"}, 0),
    ("s390x", "arch/s390/kernel/syscalls/syscall.tbl", {"common", "64"}, 0),
    ("mips_o32", "arch/mips/kernel/syscalls/syscall_o32.tbl", {"o32", "common"}, 4000),
    ("mips_n32", "arch/mips/kernel/syscalls/syscall_n32.tbl", {"n32", "common"}, 6000),
    ("mips_n64", "arch/mips/kernel/syscalls/syscall_n64.tbl", {"n64", "common"}, 5000),
    ("sparc", "arch/sparc/kernel/syscalls/syscall.tbl", {"common", "32"}, 0),
    ("sparc64", "arch/sparc/kernel/syscalls/syscall.tbl", {"common", "64"}, 0),
    ("m68k", "arch/m68k/kernel/syscalls/syscall.tbl", {"common"}, 0),
]

# Which Rust targets each row describes. Each entry is a list of `cfg` leaves.
ROWS = {
    "x86_64": [['target_arch = "x86_64"']],
    "x86": [['target_arch = "x86"']],
    "arm": [['target_arch = "arm"']],
    "generic": [
        ['target_arch = "aarch64"'],
        ['target_arch = "riscv32"'],
        ['target_arch = "riscv64"'],
        ['target_arch = "loongarch64"'],
        ['target_arch = "csky"'],
        ['target_arch = "hexagon"'],
    ],
    "powerpc": [['target_arch = "powerpc"']],
    "powerpc64": [['target_arch = "powerpc64"']],
    "s390x": [['target_arch = "s390x"']],
    "mips_o32": [['target_arch = "mips"']],
    "mips_n32": [['target_arch = "mips64"', 'target_abi = "abin32"']],
    "mips_n64": [['target_arch = "mips64"', 'not(target_abi = "abin32")']],
    "sparc": [['target_arch = "sparc"']],
    "sparc64": [['target_arch = "sparc64"']],
    "m68k": [['target_arch = "m68k"']],
}

# The seccomp machine-code identifier of each Rust target: cfg leaves and the
# name in <linux/audit.h>.
AUDIT = [
    (['target_arch = "x86_64"'], "AUDIT_ARCH_X86_64", "x86-64"),
    (['target_arch = "x86"'], "AUDIT_ARCH_I386", "x86, 32-bit"),
    (['target_arch = "aarch64"'], "AUDIT_ARCH_AARCH64", "ARM, 64-bit"),
    (['target_arch = "arm"', 'target_endian = "little"'], "AUDIT_ARCH_ARM", "ARM, 32-bit, little-endian"),
    (['target_arch = "arm"', 'target_endian = "big"'], "AUDIT_ARCH_ARMEB", "ARM, 32-bit, big-endian"),
    (['target_arch = "riscv32"'], "AUDIT_ARCH_RISCV32", "RISC-V, 32-bit"),
    (['target_arch = "riscv64"'], "AUDIT_ARCH_RISCV64", "RISC-V, 64-bit"),
    (['target_arch = "powerpc"'], "AUDIT_ARCH_PPC", "PowerPC, 32-bit"),
    (['target_arch = "powerpc64"', 'target_endian = "big"'], "AUDIT_ARCH_PPC64", "PowerPC, 64-bit, big-endian"),
    (['target_arch = "powerpc64"', 'target_endian = "little"'], "AUDIT_ARCH_PPC64LE", "PowerPC, 64-bit, little-endian"),
    (['target_arch = "s390x"'], "AUDIT_ARCH_S390X", "s390x"),
    (['target_arch = "mips"', 'target_endian = "big"'], "AUDIT_ARCH_MIPS", "MIPS, o32, big-endian"),
    (['target_arch = "mips"', 'target_endian = "little"'], "AUDIT_ARCH_MIPSEL", "MIPS, o32, little-endian"),
    (['target_arch = "mips64"', 'target_abi = "abin32"', 'target_endian = "big"'], "AUDIT_ARCH_MIPS64N32", "MIPS, n32, big-endian"),
    (['target_arch = "mips64"', 'target_abi = "abin32"', 'target_endian = "little"'], "AUDIT_ARCH_MIPSEL64N32", "MIPS, n32, little-endian"),
    (['target_arch = "mips64"', 'not(target_abi = "abin32")', 'target_endian = "big"'], "AUDIT_ARCH_MIPS64", "MIPS, n64, big-endian"),
    (['target_arch = "mips64"', 'not(target_abi = "abin32")', 'target_endian = "little"'], "AUDIT_ARCH_MIPSEL64", "MIPS, n64, little-endian"),
    (['target_arch = "loongarch64"'], "AUDIT_ARCH_LOONGARCH64", "LoongArch, 64-bit"),
    (['target_arch = "sparc"'], "AUDIT_ARCH_SPARC", "SPARC, 32-bit"),
    (['target_arch = "sparc64"'], "AUDIT_ARCH_SPARC64", "SPARC, 64-bit"),
    (['target_arch = "m68k"'], "AUDIT_ARCH_M68K", "m68k"),
    (['target_arch = "csky"'], "AUDIT_ARCH_CSKY", "C-SKY"),
    (['target_arch = "hexagon"'], "AUDIT_ARCH_HEXAGON", "Hexagon"),
]

# Kernel name, Rust name, what the call does, and what a cell gets instead:
# "refuse" (EPERM), "missing" (ENOSYS), "inspect" (nothing here: the filter
# looks at the call where the network is the host's) or "use" (nothing:
# rSandBox calls it).
CALLS = [
    ("mount", "Mount", "Add a filesystem to this mount namespace", "refuse"),
    ("umount", "Umount", "Remove a filesystem from this mount namespace", "refuse"),
    ("umount2", "Umount2", "Remove a filesystem from this mount namespace", "refuse"),
    ("pivot_root", "PivotRoot", "Change the root of this mount namespace", "refuse"),
    ("chroot", "Chroot", "Change the root directory of this process", "refuse"),
    ("open_tree", "OpenTree", "New mount interface: get a handle on a mount", "refuse"),
    ("move_mount", "MoveMount", "New mount interface: attach a mount", "refuse"),
    ("mount_setattr", "MountSetattr", "New mount interface: change what a mount allows", "refuse"),
    ("fsopen", "Fsopen", "New mount interface: start creating a filesystem", "refuse"),
    ("fsconfig", "Fsconfig", "New mount interface: set parameters of a filesystem", "refuse"),
    ("fsmount", "Fsmount", "New mount interface: get a handle on a new filesystem", "refuse"),
    ("fspick", "Fspick", "New mount interface: get a handle on an existing filesystem", "refuse"),
    ("open_tree_attr", "OpenTreeAttr", "New mount interface: get a handle on a mount, with attributes", "refuse"),
    ("unshare", "Unshare", "Enter new namespaces", "refuse"),
    ("setns", "Setns", "Join the namespaces of another process", "refuse"),
    ("init_module", "InitModule", "Load code into the kernel", "refuse"),
    ("finit_module", "FinitModule", "Load code into the kernel from a file", "refuse"),
    ("delete_module", "DeleteModule", "Remove code from the kernel", "refuse"),
    ("kexec_load", "KexecLoad", "Load another kernel to boot into", "refuse"),
    ("kexec_file_load", "KexecFileLoad", "Load another kernel to boot into, from a file", "refuse"),
    ("reboot", "Reboot", "Restart or halt the machine", "refuse"),
    ("swapon", "Swapon", "Add swap space", "refuse"),
    ("swapoff", "Swapoff", "Remove swap space", "refuse"),
    ("acct", "Acct", "Turn on process accounting", "refuse"),
    ("quotactl", "Quotactl", "Manage disk quotas", "refuse"),
    ("quotactl_fd", "QuotactlFd", "Manage disk quotas through a descriptor", "refuse"),
    ("nfsservctl", "Nfsservctl", "Command the kernel's NFS server", "refuse"),
    ("bpf", "Bpf", "Load a BPF program into the kernel", "refuse"),
    ("perf_event_open", "PerfEventOpen", "Open performance counters", "refuse"),
    ("userfaultfd", "Userfaultfd", "Handle page faults from user space", "refuse"),
    ("keyctl", "Keyctl", "Manage the kernel keyring", "refuse"),
    ("add_key", "AddKey", "Add a key to the kernel keyring", "refuse"),
    ("request_key", "RequestKey", "Ask the kernel to look up a key", "refuse"),
    ("io_uring_setup", "IoUringSetup", "Create an io_uring ring; its operations bypass system-call filters", "refuse"),
    ("io_uring_enter", "IoUringEnter", "Run operations of an io_uring ring", "refuse"),
    ("io_uring_register", "IoUringRegister", "Change an io_uring ring", "refuse"),
    ("syslog", "Syslog", "Read or clear the kernel's message buffer", "refuse"),
    ("clone3", "Clone3", "Create a process or thread", "missing"),
    ("vm86", "Vm86", "Enter virtual 8086 mode", "refuse"),
    ("modify_ldt", "ModifyLdt", "Change the segment table", "refuse"),
    ("ioperm", "Ioperm", "Open access to I/O ports", "refuse"),
    ("iopl", "Iopl", "Open access to all I/O ports", "refuse"),
    ("clone", "Clone", "Create a process or thread; refused when it asks for namespaces", "use"),
    ("socket", "Socket", "Make a socket; looked at by its family and type where the network is the host's", "inspect"),
    ("listen", "Listen", "Wait for connections on a socket; refused where the network is the host's and nothing may listen", "inspect"),
    ("socketcall", "Socketcall", "The old multiplexer of the socket calls on some 32-bit machines; missing where the network is the host's", "inspect"),
    ("sendto", "Sendto", "Send data to a socket; refused where the network is the host's and the flags ask for Fast Open", "inspect"),
    ("sendmsg", "Sendmsg", "Send a message on a socket; refused where the network is the host's and the flags ask for Fast Open", "inspect"),
    ("sendmmsg", "Sendmmsg", "Send many messages on a socket; refused where the network is the host's and the flags ask for Fast Open", "inspect"),
    ("landlock_create_ruleset", "LandlockCreateRuleset", "Create a set of Landlock rules", "use"),
    ("landlock_add_rule", "LandlockAddRule", "Add a rule to a Landlock ruleset", "use"),
    ("landlock_restrict_self", "LandlockRestrictSelf", "Apply a Landlock ruleset to the calling process", "use"),
]

# The rows whose gaps stay open: the generic table leaves room for calls that
# each architecture adds in a header of its own, which this script does not read.
OPEN_GAPS = {"generic"}

# Where the calls private to an architecture begin, above its whole table.
# ARM keeps a few there, and a program needs them, as the cache flush.
PRIVATE_FROM = {"arm": 0x0F0000}

SPDX = "// SPDX-License-Identifier: AGPL-3.0-or-later\n// SPDX-FileCopyrightText: 2026 The rSandBox Project and contributors\n"


def read_table(path, abis, base):
    """One kernel table: the call numbers name -> number, and every number the table gives out."""
    numbers = {}
    spent = set()
    for line in path.read_text().splitlines():
        line = line.split("#", 1)[0].split()
        if len(line) < 3 or line[1] not in abis:
            continue
        number, name = base + int(line[0]), line[2]
        spent.add(number)
        # A number kept for a call the kernel never implemented answers ENOSYS by itself.
        if len(line) > 3 and line[3] == "sys_ni_syscall":
            continue
        if numbers.get(name, number) != number:
            sys.exit(f"{path.name}: {name} has two numbers")
        numbers[name] = number
    return numbers, spent


def read_generic(path):
    """`asm-generic/unistd.h`: name -> number, and every number it gives out."""
    numbers = {}
    for line in path.read_text().splitlines():
        found = re.match(r"#define\s+__NR_(\w+)\s+(\d+)\s*$", line)
        if found:
            numbers[found.group(1)] = int(found.group(2))
    # `__NR_syscalls` counts the calls; it is not one.
    spent = {number for name, number in numbers.items() if name != "syscalls"}
    del numbers["syscalls"]
    return numbers, spent


def read_audit(path):
    """The value of every macro of <linux/audit.h>, expanded."""
    defines = {}
    for line in path.read_text().splitlines():
        found = re.match(r"#define\s+(\w+)\s+(.+?)\s*$", line)
        if found:
            defines[found.group(1)] = found.group(2)

    def value(name):
        text = defines[name]
        for _ in range(16):
            expanded = re.sub(
                r"\b(EM_\w+|__AUDIT_ARCH_\w+)\b",
                lambda found: f"({defines[found.group(1)]})",
                text,
            )
            if expanded == text:
                break
            text = expanded
        if not re.fullmatch(r"[0-9a-fA-FxX()| ]+", text):
            sys.exit(f"{name} does not reduce to a number: {text}")
        return eval(text, {"__builtins__": {}}, {})  # only digits, parentheses and |

    return value


def kernel_name(file):
    return file.replace("/", "_")


def load(kernel):
    """Every row: {call: number} with the numbers the table gives out; and the audit lookup."""
    tables = {}
    for row, file, abis, base in TABLES:
        path = kernel / kernel_name(file)
        if not path.is_file():
            sys.exit(f"missing {path}")
        tables[row] = read_generic(path) if abis is None else read_table(path, abis, base)
    return tables, read_audit(kernel / "audit.txt")


def unspent(spent, base, top):
    """The numbers in [base, top] the table gives to no call, as runs."""
    runs = []
    for number in range(base, top + 1):
        if number in spent:
            continue
        if runs and runs[-1][1] == number - 1:
            runs[-1][1] = number
        else:
            runs.append([number, number])
    return [tuple(run) for run in runs]


def matrix(tables):
    """call -> {row: number}."""
    return {name: {row: rows[0][name] for row, rows in tables.items() if name in rows[0]} for name, *_ in CALLS}


def cfg(leaves):
    """A Rust `cfg` condition for one target: every leaf must hold."""
    return leaves[0] if len(leaves) == 1 else "all(" + ", ".join(leaves) + ")"


def cfg_any(targets):
    """A Rust `cfg` condition that holds for each of several targets."""
    conditions = [cfg(leaves) for leaves in targets]
    return conditions[0] if len(conditions) == 1 else "any(" + ", ".join(conditions) + ")"


def write_rust(tables, audit, out):
    numbers = matrix(tables)
    by_refusal = {}
    for name, rust, _, refusal in CALLS:
        by_refusal.setdefault(refusal, []).append(rust)

    lines = [
        SPDX,
        "",
        "//! System call numbers of the Linux kernel, one row per machine architecture.",
        "//!",
        "//! GENERATED FILE. `tools/syscalls.py` writes it from the kernel's own tables",
        f"//! for Linux {KERNEL_TAG[1:]}; do not edit it. The kernel gives a number out",
        "//! only once, so older kernels match wherever they have the call at all.",
        "",
    ]
    lines += [
        "/// A system call rSandBox refers to by name.",
        "#[derive(Debug, Clone, Copy, PartialEq, Eq)]",
        "#[allow(clippy::enum_variant_names)]",
        "pub enum Call {",
    ]
    for name, rust, what, _ in CALLS:
        lines.append(f"    /// `{name}(2)`: {what[0].lower() + what[1:]}.")
        lines.append(f"    {rust},")
    lines += [
        "}",
        "",
        "impl Call {",
        "    /// Every call this table knows.",
        "    pub const ALL: [Call; %d] = [" % len(CALLS),
    ]
    for _, rust, _, _ in CALLS:
        lines.append(f"        Call::{rust},")
    lines += [
        "    ];",
        "",
        "    /// The error a cell gets instead of this call, or `None` when a cell",
        "    /// may make it.",
        "    pub fn refusal(self) -> Option<libc::c_int> {",
        "        match self {",
    ]
    for refusal, error in (("refuse", "EPERM"), ("missing", "ENOSYS")):
        lines.append("            " + " | ".join(f"Self::{rust}" for rust in by_refusal[refusal]))
        lines.append("            => Some(libc::%s)," % error)
    lines.append("            " + " | ".join(f"Self::{rust}" for rust in by_refusal["use"] + by_refusal["inspect"]))
    lines += [
        "            => None,",
        "        }",
        "    }",
        "",
        "    /// The number of this call on the architecture this program was built",
        "    /// for, or -1 where the kernel has no such call there.",
        "    pub fn number(self) -> libc::c_long {",
        "        TABLE",
        "            .iter()",
        "            .find_map(|(call, number)| (*call == self).then_some(*number))",
        "            .unwrap_or(-1)",
        "    }",
        "}",
        "",
    ]
    for row, file, _, _ in TABLES:
        present = [(rust, numbers[name][row]) for name, rust, _, _ in CALLS if row in numbers[name]]
        lines += [
            f"/// The numbers of Linux on {row.replace('_', '-')} (`{file}`).",
            f"#[cfg({cfg_any(ROWS[row])})]",
            "const TABLE: &[(Call, libc::c_long)] = &[",
        ]
        lines += [f"    (Call::{rust}, {number})," for rust, number in present]
        lines += ["];", ""]

    for row, _, _, base in TABLES:
        spent = tables[row][1]
        top = max(spent)
        if row in OPEN_GAPS:
            runs = []
        else:
            # Below the first number of a table that counts from a base, none is given out either.
            runs = ([(0, base - 1)] if base else []) + unspent(spent, base, top)
        where = row.replace("_", "-")
        lines += [
            f"/// The numbers Linux gives to no call on {where}, as runs from the first",
            "/// to the last. A cell answers `ENOSYS` to them, whatever a later kernel",
            "/// puts there.",
            f"#[cfg({cfg_any(ROWS[row])})]",
            "pub const UNSPENT: &[(u32, u32)] = &[",
        ]
        lines += [f"    ({first}, {last})," for first, last in runs]
        lines += [
            "];",
            "",
            f"/// The highest number Linux gives to a call on {where}. A cell answers",
            "/// `ENOSYS` above it.",
            f"#[cfg({cfg_any(ROWS[row])})]",
            f"pub const HIGHEST: u32 = {top};",
            "",
        ]
    lines.append("/// The identifier seccomp gives to the machine code of this program.")
    for leaves, macro, description in AUDIT:
        digits = f"{audit(macro):08x}"
        lines += [
            f"/// {description}: `{macro}`.",
            f"#[cfg({cfg(leaves)})]",
            f"const AUDIT_ARCH: Option<u32> = Some(0x{digits[:4]}_{digits[4:]});",
        ]
    everywhere = ", ".join(cfg(leaves) for leaves, _, _ in AUDIT)
    lines += [
        "/// An architecture without cells.",
        f"#[cfg(not(any({everywhere})))]",
        "const AUDIT_ARCH: Option<u32> = None;",
        "",
        "/// The identifier seccomp gives to the machine code of this program, or",
        "/// `None` on an architecture rSandBox has no table for.",
        "pub fn audit_arch() -> Option<u32> {",
        "    AUDIT_ARCH",
        "}",
        "",
        "/// Whether calls of the x32 ABI carry the machine-code tag of this program.",
        "/// They do on x86-64, where the kernel may have the x32 ABI built in.",
        "#[cfg(target_arch = \"x86_64\")]",
        "pub const X32_SHARES_THE_MACHINE_CODE: bool = true;",
        "/// Whether calls of the x32 ABI carry the machine-code tag of this program.",
        "#[cfg(not(target_arch = \"x86_64\"))]",
        "pub const X32_SHARES_THE_MACHINE_CODE: bool = false;",
        "",
        "/// Which argument of `clone(2)` holds the flags. On s390x the kernel takes",
        "/// the stack pointer first.",
        "#[cfg(target_arch = \"s390x\")]",
        "pub const CLONE_FLAGS_ARGUMENT: u32 = 1;",
        "/// Which argument of `clone(2)` holds the flags.",
        "#[cfg(not(target_arch = \"s390x\"))]",
        "pub const CLONE_FLAGS_ARGUMENT: u32 = 0;",
        "",
    ]
    private = [leaves for row in PRIVATE_FROM for leaves in ROWS[row]]
    for row, start in PRIVATE_FROM.items():
        lines += [
            f"/// Where the calls private to {row.replace('_', '-')} begin, above its whole",
            "/// table. A cell may make them: they change nothing a cell is kept from.",
            f"#[cfg({cfg_any(ROWS[row])})]",
            f"pub const PRIVATE_FROM: Option<u32> = Some(0x{start >> 16:04x}_{start & 0xFFFF:04x});",
        ]
    lines += [
        "/// Where the calls private to the machine begin, if it has any.",
        f"#[cfg(not(any({', '.join(cfg(leaves) for leaves in private)})))]",
        "pub const PRIVATE_FROM: Option<u32> = None;",
        "",
    ]
    out.write_text("\n".join(lines), encoding="utf-8", newline="\n")
    # Rust format, so that regenerating never fails `cargo fmt --check`.
    if shutil.which("rustfmt"):
        subprocess.run(["rustfmt", "--edition", "2024", str(out)], check=True)
    else:
        print("rustfmt not found: the file is written unformatted")


LIBC_ROWS = [
    # The libc crate keeps the numbers of several architectures in one file,
    # so each file names the kernel rows it may describe.
    ({"x86_64"}, r"x86_64/(?:not_x32|mod)\.rs$"),
    ({"x86"}, r"/x86/mod\.rs$|/x86\.rs$"),
    ({"arm"}, r"/arm/mod\.rs$|/arm\.rs$"),
    ({"generic"}, r"/(?:aarch64|riscv64|riscv32|loongarch64|csky|hexagon)(?:/mod\.rs|\.rs)$"),
    ({"powerpc64", "powerpc"}, r"powerpc64(?:/mod\.rs|\.rs)$"),
    ({"powerpc"}, r"powerpc(?:/mod\.rs|\.rs)$"),
    ({"s390x"}, r"s390x(?:/mod\.rs|\.rs)$"),
    ({"mips_n64", "mips_n32"}, r"mips64(?:el)?(?:/mod\.rs|\.rs)$"),
    ({"mips_o32"}, r"mips32/mod\.rs$|mips(?:el)?(?:/mod\.rs|\.rs)$"),
    ({"sparc64"}, r"sparc64(?:/mod\.rs|\.rs)$"),
    ({"sparc"}, r"/sparc/mod\.rs$"),
    ({"m68k"}, r"m68k/mod\.rs$"),
]


# A number the libc crate gives a call under the kernel's name of another:
# on m68k the kernel's `umount` is the old one, and the C library's `umount`
# is the kernel's `umount2`. Both are refused either way.
ALSO_NUMBERED = {"umount": ("umount2",)}


def check(tables, libc):
    """Compare with the libc crate; return the number of real mismatches."""
    wanted = {name for name, *_ in CALLS}
    numbers = matrix(tables)

    def kernel_numbers(name, row):
        found = [numbers[name][row]] if row in numbers[name] else []
        return found + [numbers[other][row] for other in ALSO_NUMBERED.get(name, ()) if row in numbers[other]]

    compared = {row: 0 for row in numbers["mount"]}
    only_libc = set()
    mismatches = 0
    # libc writes some numbers as a sum, for example `5000 + 160` for MIPS n64.
    pattern = re.compile(r"pub const SYS_(\w+): c_long = (\d+)(?: \+ (\d+))?;")
    for path in sorted((libc / "unix" / "linux_like").rglob("*.rs")):
        text = path.as_posix()
        rows = next((rows for rows, needle in LIBC_ROWS if re.search(needle, text)), None)
        if rows is None:
            continue
        for name, first, second in pattern.findall(path.read_text()):
            if name not in wanted:
                continue
            number = int(first) + int(second or 0)
            # A file that serves several rows holds the numbers of each in
            # its own block, so one matching row clears the number.
            matches = [row for row in sorted(rows) if number in kernel_numbers(name, row)]
            for row in matches:
                compared[row] += 1
            if not any(row in numbers[name] for row in rows):
                only_libc.add((name, tuple(sorted(rows)), number))
            elif not matches:
                shown = ", ".join(f"{row} {numbers[name][row]}" for row in sorted(rows) if row in numbers[name])
                print(f"  MISMATCH {name}: kernel {shown}; libc {number}")
                mismatches += 1
    for name, rows, number in sorted(only_libc):
        print(f"  libc lists {name} = {number} for {', '.join(rows)}; the kernel has no such call there")
    print("numbers compared with libc, per architecture: "
          + ", ".join(f"{row} {count}" for row, count in compared.items()))
    return mismatches


def print_matrix(tables):
    numbers = matrix(tables)
    rows = [row for row, *_ in TABLES]
    print("call".ljust(22) + "".join(row[:9].rjust(10) for row in rows))
    for name, *_ in CALLS:
        print(name.ljust(22) + "".join(
            (str(numbers[name][row]) if row in numbers[name] else "-").rjust(10) for row in rows
        ))


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--kernel", required=True, type=pathlib.Path, help="directory of the downloaded kernel tables and audit.txt")
    parser.add_argument("--out", type=pathlib.Path, help="the Rust file to write")
    parser.add_argument("--check", action="store_true", help="compare with libc and print a matrix; write nothing")
    parser.add_argument("--libc", type=pathlib.Path, help="the `src` directory of the libc crate")
    args = parser.parse_args()
    tables, audit = load(args.kernel)
    if args.check:
        print_matrix(tables)
        if args.libc:
            if mismatches := check(tables, args.libc):
                sys.exit(f"{mismatches} mismatches with libc")
            print("every number libc has matches the kernel table")
        return
    if not args.out:
        sys.exit("give --out or --check")
    write_rust(tables, audit, args.out)
    print(f"wrote {args.out}")


if __name__ == "__main__":
    main()
