# The host's tools in cells

An agent's tools are the host's: a shell and a build, package managers, a
browser, a desktop, a device. Each has a recipe here, and each recipe is a
test in [`tests/tools.rs`](../crates/rsandbox/tests/tools.rs): it runs in a
cell where the host has the tool, and says so and returns where the host has
it not (`RSANDBOX_REQUIRE_TOOLS=1` makes a missing tool a failure). Three
profiles carry what the recipes were found to need: `browser`, `desktop` and
`device`. As every built-in profile, they grant no home directory, no socket
of the host, no network and no device: a caller names those.

Every block below was run as written, top to bottom, in one directory, on one
machine: x86-64, WSL2, kernel 6.18.33, with the tools a Kali Linux has. What
could not be run there is listed last.

## What the three profiles grant

| Profile | For | Bounds |
|---|---|---|
| `browser` | a browser without a display, or any program that draws text | 512 processes, ten minutes |
| `desktop` | a program that needs a display: Xvfb gives it one of the cell's own | 512 processes, an hour |
| `device` | a program that uses a device granted beside it, by name | 512 processes |

All three grant `/usr` and `/etc` to read, and `/bin`, `/sbin`, `/lib` and
`/lib64` where the system keeps them apart from `/usr`; an empty `/tmp` and
`/var/tmp`; a `PATH`; and `HOME=/tmp`, a directory of the cell's own. `browser`
and `desktop` grant as well **the cache of the system's fonts**,
`/var/cache/fontconfig`, where the system has it: without it a program that
draws text reads every font of the system again at each start (under
[Browsers](#browsers)). `desktop` sets `DISPLAY=:99`.

A tmpfs of a cell holds 64 MB, `/dev/shm` as much. A short session fits its
browser profile under `/tmp`; a long one keeps it in the workspace.

## A shell and a build

```console
$ printf 'pear\napple\npear\n' > notes.txt
$ rsandbox run --profile shell --rw "$PWD=/work" --cwd /work -- bash -c "sort -u notes.txt | tr 'a-z' 'A-Z'"
APPLE
PEAR
$ printf '#include <stdio.h>\nint main(void) { puts("built in a cell"); return 0; }\n' > hello.c
$ rsandbox run --profile build --rw "$PWD=/work" --cwd /work -- sh -c 'gcc -Wall -o hello hello.c && ./hello'
built in a cell
```

The build is written into the workspace, which ends with the command: nothing
else of the host was written to. A compiler's own temporary files go to
`/tmp`, which goes with the cell.

## A debugger, and a check for leaks

A tracer reads and changes another process, and the system calls it needs are
closed in a cell unless they are asked for. The profile `build` opens them;
elsewhere `--calls debug` does. Without them a program built with
AddressSanitizer still runs, and says at its end that its check for leaks
could not:

```console
$ printf '#include <stdlib.h>\nint main(void) { char *volatile lost = malloc(12345); lost = 0; return 0; }\n' > leak.c
$ rsandbox run --profile build --rw "$PWD=/work" --cwd /work -- sh -c 'gcc -g -fsanitize=address -o leak leak.c && ./leak 2>&1 | grep SUMMARY'
SUMMARY: AddressSanitizer: 12345 byte(s) leaked in 1 allocation(s).
```

With strace on the host, `--calls debug -- strace -f -Z PROGRAM` shows the
calls that failed, which is how to find the one a program lacks
([system-calls.md](system-calls.md)). A tracer sees the processes of its own
cell and no other.

## Packages: where each one puts what it makes

Each package manager is run in the form that needs no network and no
directory of any user's, and installs into the workspace or a prefix of the
cell's own. Their caches are not alike, and that is the whole of this
section:

* **cargo** reads the registry of the host granted read-only, and writes
  only to a `CARGO_HOME` of the cell's own. Tested.
* **pip** wants no cache to install from a directory of wheels, granted
  read-only. Tested.
* **npm** cannot read a cache it cannot write: one granted read-only is no
  cache to it, and one granted for writing a cell could empty or re-label.
  It gets none. What it installs is a tarball of the workspace. Tested.

**cargo.** The registry of the host is granted where cargo looks for it under
a `CARGO_HOME` of the cell's own, a tmpfs, where cargo keeps its lock and
nothing else. A toolchain that is not the system's own (rustup's) is granted
as it stands and put first on the `PATH`; the system's own needs neither:

```console
$ mkdir -p hello-cargo/src
$ printf '[package]\nname = "hello"\nversion = "0.1.0"\nedition = "2024"\n\n[dependencies]\nlibc = "0.2"\n' > hello-cargo/Cargo.toml
$ printf 'fn main() { println!("built with cargo in a cell, pid {}", unsafe { libc::getpid() }); }\n' > hello-cargo/src/main.rs
$ SYSROOT=$(rustc --print sysroot)
$ rsandbox run --profile build --rw "$PWD=/work" --cwd /work/hello-cargo --tmpfs /tmp/cargo-home \
    --ro "$HOME/.cargo/registry=/tmp/cargo-home/registry" --env CARGO_HOME=/tmp/cargo-home \
    --ro "$SYSROOT" --env "PATH=$SYSROOT/bin:/usr/bin:/bin" -- cargo build --release --offline --quiet
$ rsandbox run --profile build --rw "$PWD=/work" --cwd /work/hello-cargo -- ./target/release/hello
built with cargo in a cell, pid 2
```

Into a prefix of the cell's own, which ends with the cell: `cargo install
--offline --root /tmp/prefix --path .`.

**pip.** No index, no cache, and no build isolation (which would fetch the
build tools from the index). A wheel is built into a directory of the
workspace, then installed from that directory granted read-only: the cache
pip is given is a directory of wheels, and it is the caller's.

```console
$ mkdir -p thing/thing house vendor
$ printf "from setuptools import setup\nsetup(name='thing', version='1.0', packages=['thing'])\n" > thing/setup.py
$ printf 'VALUE = 41 + 1\n' > thing/thing/__init__.py
$ rsandbox run --profile build --rw "$PWD/thing=/work/thing" --rw "$PWD/house=/work/house" --cwd /work/thing -- \
    python3 -m pip wheel --quiet --no-deps --no-index --no-cache-dir --no-build-isolation -w /work/house .
$ ls house
thing-1.0-py3-none-any.whl
$ rsandbox run --profile build --rw "$PWD/vendor=/work/vendor" --ro "$PWD/house=/work/house" -- \
    python3 -m pip install --quiet --no-index --no-cache-dir --no-build-isolation --find-links /work/house --target /work/vendor thing
$ rsandbox run --profile build --rw "$PWD/vendor=/work/vendor" -- \
    python3 -I -c "import sys; sys.path.insert(0, '/work/vendor'); import thing; print('the package says', thing.VALUE)"
the package says 42
```

**npm.** Its cache is not granted, so what it installs comes from the
workspace: a tarball packed in a cell, installed from its directory granted
read-only. That needs no cache at all. Two things were found about npm, and
both shape the recipe:

* **An npm that is not the system's own is run as `node` on its
  `npm-cli.js`.** Its launcher, `bin/npm`, is written for the Node.js
  installer: it finds npm beside `node` and nowhere else, and says "Could not
  determine Node.js install directory" in a cell. The tree is granted
  read-only: nvm's, or the one corepack fetched into
  `~/.cache/node/corepack/npm/<version>/`, which is an npm in all but name.
  An npm the system's places keep is simply `npm`, and needs no grant.
* **No cache of the host is shared with it.** Every lookup in npm's cache
  begins by rewriting its index, and a lookup that cannot is taken for a
  miss: with the cache granted read-only, `npm install --offline` says
  `ENOTCACHED` for a package the cache holds (make-fetch-happen 16.0.1,
  `lib/cache/entry.js`, `find`). Granted for writing, it would let a cell
  re-label what the cache holds, which a later install on the host would
  trust. The packages that are not on the machine need the network: by port
  (`--net 443`), or by name through the gate (`--reach pypi.org:443`, or
  `--reach registry.npmjs.org:443`), which a package manager is told of as
  any program is, by `HTTPS_PROXY`
  ([README](../README.md#by-name-through-the-gate)). None of the
  blocks below reaches either way; the last one in this section does.

```console
$ TREE=$(ls -d "$HOME"/.cache/node/corepack/npm/*/ | tail -1); TREE=${TREE%/}
$ mkdir -p module house-js project
$ printf '{ "name": "local-thing", "version": "1.0.0", "main": "index.js" }\n' > module/package.json
$ printf 'module.exports = 41 + 1\n' > module/index.js
$ rsandbox run --profile build --rw "$PWD/module=/work/module" --rw "$PWD/house-js=/work/house" --ro "$TREE" \
    --env PATH=/usr/bin:/bin --cwd /work/module -- \
    node "$TREE/bin/npm-cli.js" pack --ignore-scripts --loglevel=error --pack-destination /work/house
local-thing-1.0.0.tgz
$ rsandbox run --profile build --rw "$PWD/project=/work/project" --ro "$PWD/house-js=/work/house" --ro "$TREE" \
    --env PATH=/usr/bin:/bin --cwd /work/project -- \
    node "$TREE/bin/npm-cli.js" install --offline --ignore-scripts --no-audit --no-fund --loglevel=error \
    /work/house/local-thing-1.0.0.tgz | cut -d' ' -f1-3
added 1 package
$ ls project/node_modules
local-thing
$ rsandbox run --profile build --rw "$PWD/project=/work/project" --cwd /work/project -- \
    node -e "console.log('the package says', require('local-thing'))"
the package says 42
```

Into a prefix of the cell's own, which ends with the cell: `npm install -g
--prefix /tmp/prefix`.

**Through the gate.** A package manager reaches its registry as any program
reaches anything once it is in a cell with `--reach`: told of the gate by
`HTTPS_PROXY`, which the environment of the cell names by itself. What it
needs beyond that is what any program needs in a cell:

* **The certificates of the host**, for TLS. Every profile grants them with
  `/etc`; a cell built grant by grant needs `--ro /etc/ssl/certs` or the
  like. Without them pip ends with `FileNotFoundError` before it asks for
  anything.
* **A cache of the cell's own**: `/tmp` of a profile, which is `HOME` there,
  and which npm is given by `--cache`.
* **A person's approval**, for a profile asks that of any cell with the
  network: `--approve`.

Each block was run by hand on 2026-12-19. The test of the suite runs the
same clients against a registry of its own, on the loopback, with a wheel
that pip builds and a tarball that npm packs.

```console
$ rsandbox run --profile build --approve --reach pypi.org:443 --reach files.pythonhosted.org:443 \
    --rw "$PWD=/work" --cwd /work -- \
    python3 -m pip download --quiet --no-cache-dir --disable-pip-version-check --no-deps --dest /work/dl six==1.17.0
$ ls dl
six-1.17.0-py2.py3-none-any.whl
$ TREE=$(ls -d "$HOME"/.cache/node/corepack/npm/*/ | tail -1); TREE=${TREE%/}
$ mkdir -p by-name && printf '{ "name": "work", "version": "1.0.0", "private": true }\n' > by-name/package.json
$ rsandbox run --profile build --approve --reach registry.npmjs.org:443 --rw "$PWD/by-name=/work/project" --cwd /work/project \
    --tmpfs /tmp/npm-cache --ro "$TREE" --env PATH=/usr/bin:/bin -- \
    node "$TREE/bin/npm-cli.js" install --cache /tmp/npm-cache --ignore-scripts --no-audit --no-fund --loglevel=error ms@2.1.3 | cut -d' ' -f1-3 | grep .
added 1 package
$ ls by-name/node_modules
ms
```

## Browsers

A browser in a cell runs on the cell's sandbox alone. Chromium's own is a
namespace of the kernel, or a helper made setuid root; a cell gives no
privileges and refuses a nested namespace, so Chromium will not start on it
(here it ended 134, `FATAL`). The recipe turns it off with `--no-sandbox`,
and that is said plainly: **one lock where Chromium alone would give two.**
What a cell confines it confines alike, the browser and every renderer it
forks; it does not separate those from each other. Give a cell you do not
trust one page, not several.

```console
$ printf '%s\n' '<!doctype html><html><body><div id="out">before</div>' '<script>' \
    "document.getElementById('out').textContent = 'after ' + (2 + 3);" \
    "fetch('https://example.com/').then(() => { document.getElementById('out').textContent += ' | fetched'; })" \
    ".catch((why) => { document.getElementById('out').textContent += ' | refused: ' + why.message; });" \
    '</script></body></html>' > page.html
$ rsandbox run --profile browser --rw "$PWD=/work" -- chromium --headless=new --no-sandbox --disable-gpu \
    --disable-dev-shm-usage --user-data-dir=/tmp/profile --virtual-time-budget=3000 --dump-dom \
    file:///work/page.html 2>/dev/null | grep -o '<div id="out">[^<]*</div>'
<div id="out">after 5 | refused: Failed to fetch</div>
```

The page's script ran, and its request was refused: the cell has no network.
A screenshot is the same command with `--screenshot=/work/shot.png
--window-size=800,600` in place of `--dump-dom`, and the file is a PNG of
800 by 600.

**With the network, a browser needs `--listen`.** At its start Chromium
binds a socket in its profile directory (`SingletonSocket`) and listens on
it, so that a second browser with the same profile hands its pages to the
first. A cell that has the network refuses `listen` unless `--listen` names
a port, and Chromium 148, refused so, dies at once without a word: it ends
133, a trap. Any port serves, for the browser binds a TCP port of its own
not. What `--listen` then means is in the README's limits: ports are exact
for sockets that were bound, and a socket never bound can still listen on a
port the kernel picks.

```console
$ rsandbox run --profile browser --rw "$PWD=/work" --net 443 --udp --ro /etc/resolv.conf --approve -- \
    chromium --headless=new --no-sandbox --disable-gpu --disable-dev-shm-usage --user-data-dir=/tmp/profile \
    --virtual-time-budget=3000 --dump-dom about:blank 2>/dev/null; echo "exit $?"
exit 133
$ rsandbox run --profile browser --rw "$PWD=/work" --net 443 --udp --listen 9 --ro /etc/resolv.conf --approve -- \
    chromium --headless=new --no-sandbox --disable-gpu --disable-dev-shm-usage --user-data-dir=/tmp/profile \
    --virtual-time-budget=5000 --dump-dom https://example.com/ 2>/dev/null | grep -o '<title>[^<]*</title>'
<title>Example Domain</title>
```

`--approve` is there because the profile asks a person for a cell that has
the network; `--ro /etc/resolv.conf` is what a name needs to be resolved,
with `--udp`.

**The fonts' cache.** A cell has an empty `HOME`, and `/var` is not in it;
so where the profile did not grant the system's cache of fonts, fontconfig
read every font of the system again at each start. That was measured: 1,101
ms for a start that takes 329 ms with the cache granted. A system that keeps
that cache elsewhere, or in `/usr`, needs nothing: `ro_if_there` grants what
is there and passes over what is not.

**Firefox** needs no switch: in a cell it says why and runs, on the cell's
sandbox alone — `Sandbox: CanCreateUserNamespace() clone() failure: EPERM`.
What its content processes keep of their sandboxes there was not looked at.
Its screenshot of `about:blank` in a cell took 876 ms.

## A desktop

Never the display of the host: its socket is not in the cell. Xvfb gives the
cell a screen of its own, on `DISPLAY=:99` as the profile says, and the X
tools of the system draw on it and read it back.

```console
$ printf '%s\n' 'Xvfb $DISPLAY -screen 0 1024x768x24 -ac -nolisten tcp 2>/dev/null &' \
    'for i in $(seq 1 50); do [ -S /tmp/.X11-unix/X99 ] && break; sleep 0.1; done' \
    'xmessage -geometry +80+80 "a window of the cell" &' \
    'for i in $(seq 1 50); do xwininfo -root -tree | grep -q "\"xmessage\"" && break; sleep 0.1; done' \
    'xwininfo -root -tree | grep -c "\"xmessage\""' \
    'echo "DISPLAY is $DISPLAY, and /tmp/.X11-unix holds $(ls /tmp/.X11-unix)"' \
    'import -window root /work/screen.png' > desktop.sh
$ rsandbox run --profile desktop --rw "$PWD=/work" -- sh /work/desktop.sh
1
DISPLAY is :99, and /tmp/.X11-unix holds X99
$ python3 -c "import struct; print(struct.unpack('>II', open('screen.png', 'rb').read(24)[16:24]))"
(1024, 768)
```

The screen is 1024 by 768, the window is on it, and a screenshot of it is
in the workspace. A browser runs on that desktop too, without `--headless`.
For an agent that works a desktop, the tools to drive one are xdotool (keys
and the pointer) and scrot (a screenshot); neither was on this machine, and
neither is in the suite.

## A device

A device is granted by itself, by name: never a whole `/dev`. What the cell
makes of `/dev` it keeps — null, zero, the random devices, its own
pseudo-terminals and `/dev/shm` — and the one granted is where it is on the
host. A directory granted read-only keeps its device files inert. This
machine has `/dev/kvm`, `root:kvm` and mode 660, and this user is in the
group `kvm`: **a group of the user's still counts in a cell**, so the device
opens there for reading and writing when granted so. `--ro` grants it for
reading only.

```console
$ rsandbox run --profile device -- ls /dev/kvm 2>&1; echo "exit $?"
ls: cannot access '/dev/kvm': No such file or directory
exit 2
$ rsandbox plan --profile device --rw /dev/kvm | python3 -c 'import json, sys; a = json.load(sys.stdin); print(a["posture"], a["verdict"], a["residue"])'; echo "exit ${PIPESTATUS[0]}"
has-residue needs-a-person ['device']
exit 3
$ rsandbox run --profile device --rw /dev/kvm --approve -- sh -c 'exec 3<>/dev/kvm && echo "opened for reading and writing"'
opened for reading and writing
$ rsandbox run --profile device --rw /dev/kvm --approve -- ls /dev | xargs
fd full kvm null ptmx pts random shm stderr stdin stdout urandom zero
```

Not granted, it is not there. What a device does leaves the machine, so the
profile asks a person for the cell: without `--approve` nothing runs, and
the exit is 3.

## What a cell costs them

The same command bare and in a cell, alternated nine times, the medians. The
bare run had the environment a cell has — a `PATH`, and an empty `HOME` —
for a login shell's environment slows gcc, Python and the browser by itself.

| Command | Bare | In a cell |
|---|---|---|
| `sh -c true` | 1 ms | 4 ms |
| `gcc hello.c` | 38 ms | 39 ms |
| `node -e 0` | 75 ms | 78 ms |
| `python3 -c pass` | 17 ms | 18 ms |
| `pip --version` | 193 ms | 189 ms |
| `npm --version` | 155 ms | 166 ms |
| Chromium, the DOM of a page | 403 ms | 331 ms |
| Xvfb, until its socket is there | 2,260 ms | 20 ms |

A cell costs a program the 0 to 4 ms of its building, and a browser nothing
that can be seen: its profile is on a tmpfs. Xvfb bare is this machine: its
`/tmp/.X11-unix` is a mount of WSLg, and Xvfb takes two seconds to put a
socket there. Firefox bare on this machine did not end in 40 s where it was
tried, reaching for the graphics session of WSLg; in a cell it ends in a
second. The same measurements for the cell itself are in
[scale.md](scale.md).

## What was not run

On this machine, and so in no test:

* **xdotool and scrot**, which a computer-use agent drives a desktop with:
  neither is installed here, and nothing can be.
* **A GPU's render node, a camera, an ALSA control.** WSL has no `/dev/dri`,
  no `/dev/video*` and no `/dev/snd`. The recipe for them is the one above
  with the node's name, and the test looks for them first and takes
  `/dev/kvm` where they are not.
* **Playwright and Puppeteer.** They start a Chromium of their own with
  `--no-sandbox`, and so want the same cell as here, with their browser
  granted beside; that was not tried.
* **An npm the system's places keep**, by name. This host has node and
  corepack and no npm: the npm of these tests is the one corepack fetched,
  run as `node` on its `npm-cli.js`. An npm found on the `PATH` is found the
  same way by the test.
* **Any other distribution, architecture or kernel** than one x86-64 machine
  on kernel 6.18.
