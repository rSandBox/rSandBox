# rsandbox-sys

The raw Linux system calls of
[rSandBox](https://crates.io/crates/rsandbox), one function per call, each
with the reason it is sound beside it. It is the only crate of rSandBox where
`unsafe` is allowed, and it holds the numbers of the system calls, generated
from the kernel's own tables for every machine Linux runs on.

It is for Linux, and it is not meant to be used on its own: it is published
so that `rsandbox` can be. Licence: AGPL-3.0-or-later.

The repository is https://github.com/rSandBox/rSandBox.
