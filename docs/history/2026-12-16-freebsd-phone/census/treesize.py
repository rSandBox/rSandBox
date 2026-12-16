#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 The rBSD Project and contributors
#
"""treesize.py <out-root> <bytes-per-line> name=owner/repo@branch ...

Byte size of every *.c / *.h / *.S blob in the named GitHub trees, taken from
the git/trees API (no content is downloaded). Writes <out-root>/<name>.tsv
("bytes<TAB>path") and prints a per-directory report with a line estimate.
The trees are untrusted data: only paths and sizes are read, nothing executed.
"""
import json
import os
import subprocess
import sys
from collections import defaultdict

EXT = ('.c', '.h', '.S')
MB = 1e6

# FreeBSD keeps per-architecture code in sys/<arch>; unknown arch dirs would
# just be counted as portable code, so the list only has to be mostly right.
FREEBSD_ARCH = {'amd64', 'x86', 'arm', 'arm64', 'i386', 'powerpc', 'riscv', 'mips',
                'sparc64', 'ia64', 'loongarch', 'loongson', 'pc98', 'arm32', 'lpc32',
                'mvmeppc', 'ps3', 'sun4v', 'sunalways'}
USERLAND = ('bin', 'sbin', 'usr.bin', 'usr.sbin', 'lib', 'libexec')


def api(url):
    err = ''
    for _ in range(6):
        p = subprocess.run(['gh', 'api', url], capture_output=True, text=True)
        if p.returncode == 0:
            return json.loads(p.stdout)
        err = p.stderr.strip()[:160]
    raise SystemExit(f'API failed after retries: {url}: {err}')


def walk(repo, sha, prefix, rows, calls):
    """Collect (size, path) under one tree, recursing where the API truncates."""
    d = api(f'repos/{repo}/git/trees/{sha}?recursive=1')
    calls[0] += 1
    if not d.get('truncated'):
        for e in d['tree']:
            if e['type'] == 'blob' and e['path'].endswith(EXT):
                rows.append((e.get('size', 0), prefix + e['path']))
        return
    d = api(f'repos/{repo}/git/trees/{sha}')
    calls[0] += 1
    for e in d['tree']:
        if e['type'] == 'tree':
            walk(repo, e['sha'], prefix + e['path'] + '/', rows, calls)
        elif e['path'].endswith(EXT):
            rows.append((e.get('size', 0), prefix + e['path']))


def collect(repo, branch):
    rows, calls = [], [0]
    root = api(f'repos/{repo}/git/trees/{branch}')
    calls[0] += 1
    for e in root['tree']:
        if e['type'] == 'tree':
            walk(repo, e['sha'], e['path'] + '/', rows, calls)
        elif e['path'].endswith(EXT):
            rows.append((e.get('size', 0), e['path']))
    return rows, calls[0]


def by_dir(rows, depth, filt=lambda p: True):
    agg = defaultdict(lambda: [0, 0])
    for size, path in rows:
        if not filt(path):
            continue
        parts = path.split('/')
        if len(parts) > depth:
            key = '/'.join(parts[:depth])
        else:
            key = '/'.join(parts[:-1]) + '/(top-level)'
        agg[key][0] += size
        agg[key][1] += 1
    return sorted(agg.items(), key=lambda kv: -kv[1][0])


def show(title, items, limit=None, bpl=1):
    print(f'# {title}')
    for key, (b, n) in (items[:limit] if limit else items):
        print(f'{b / MB:8.1f} MB  {b / bpl / 1e3:7.1f}k lines  {n:6d} files  {key}')


def scope(name, rows):
    """Split a tree into rewrite scopes. Path rules are approximate by nature."""
    def is_vendor(p):
        low = p.lower()
        return (low.startswith(('sys/contrib/', 'sys/external/', 'sys/gnu/', 'sys/ofed/'))
                or '/drm/' in low)
    if name == 'dragonfly':
        is_arch = lambda p: p.startswith(('sys/cpu/', 'sys/platform/'))
    elif name == 'freebsd':
        is_arch = lambda p: p.startswith('sys/') and p.split('/')[1] in FREEBSD_ARCH
    else:
        is_arch = lambda p: p.startswith('sys/arch/')
    kern = [(s, p) for s, p in rows if p.startswith('sys/')]
    arch_all = sum(s for s, p in kern if is_arch(p))
    if name == 'dragonfly':
        arch_x86 = arch_all
    elif name == 'freebsd':
        arch_x86 = sum(s for s, p in kern if p.startswith(('sys/amd64/', 'sys/x86/')))
    else:
        arch_x86 = sum(s for s, p in kern if p.startswith(('sys/arch/amd64/', 'sys/arch/x86/')))
    vendor = sum(s for s, p in kern if is_vendor(p))
    kern_total = sum(s for s, _ in kern)
    user = sum(s for s, p in rows if p.split('/')[0] in USERLAND)
    third = sum(s for s, p in rows if p.split('/')[0] in
                ('contrib', 'external', 'gnu', 'crypto', 'cddl', 'xenocara', 'tools'))
    return {
        'total': sum(s for s, _ in rows),
        'files': len(rows),
        'kern_total': kern_total,
        'kern_mi': kern_total - arch_all - vendor,
        'arch_all': arch_all,
        'arch_x86': arch_x86,
        'kern_vendor': vendor,
        'userland': user,
        'third_party': third,
    }


def main():
    out_root, bpl, specs = sys.argv[1], float(sys.argv[2]), sys.argv[3:]
    os.makedirs(out_root, exist_ok=True)
    summary = []
    for spec in specs:
        name, rest = spec.split('=', 1)
        repo, branch = rest.split('@', 1)
        rows, calls = collect(repo, branch)
        with open(os.path.join(out_root, name + '.tsv'), 'w') as f:
            for size, path in rows:
                f.write(f'{size}\t{path}\n')
        print(f'\n## {name}  ({repo}@{branch}, {calls} API calls)')
        kern = [(s, p) for s, p in rows if p.startswith('sys/')]
        show(f'{name}: top-level', by_dir(rows, 1), bpl=bpl)
        show(f'{name}: sys/ subdirectories', by_dir(kern, 2), limit=30, bpl=bpl)
        if any(p.startswith('sys/dev/') for _, p in kern):
            show(f'{name}: sys/dev subdirectories',
                 by_dir([(s, p) for s, p in kern if p.startswith('sys/dev/')], 3), limit=10, bpl=bpl)
        if any(p.startswith('sys/arch/') for _, p in kern):
            show(f'{name}: sys/arch/*', by_dir([(s, p) for s, p in kern if p.startswith('sys/arch/')], 3), bpl=bpl)
        summary.append((name, scope(name, rows)))

    print('\n## REWRITE SCOPE COMPARISON (MB, estimated lines in brackets)')
    keys = ['total', 'kern_total', 'kern_mi', 'arch_x86', 'arch_all', 'kern_vendor', 'userland', 'third_party']
    print(f'{"":14s}' + ''.join(f'{k:>24s}' for k in keys))
    for name, sc in summary:
        print(f'{name:14s}' + ''.join(f'{sc[k] / MB:9.1f} [{sc[k] / bpl / 1e6:4.2f}M]' for k in keys))
    print('files: ' + ', '.join(f'{name}={sc["files"]}' for name, sc in summary))


if __name__ == '__main__':
    main()
