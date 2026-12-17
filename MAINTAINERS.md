# Maintainers

| Name | GitHub ID | Organization |
|---|---|---|
| rsh1k | [@rsh1k](https://github.com/rsh1k) | Independent |

rSandBox has one maintainer. That is a fact about the project's age rather
than a policy. Anyone landing sustained, reviewed work here will be invited to
this table.

## Becoming a maintainer

There is no quota and no waiting period. The bar is a track record: several
merged changes, review comments other people found useful, and judgement about
what *not* to change. [CONTRIBUTING.md](CONTRIBUTING.md) says where the
load-bearing invariants are, because the fastest way to show that judgement is
to notice one before breaking it.

## What maintainers decide

What a cell is allowed to do, and what a grant means. A change to either needs
a test that takes each lock off in turn, a measurement if it could cost time,
and the sentence in the documents that described the old behaviour.

## Releases

A maintainer cuts a release as [CONTRIBUTING.md](CONTRIBUTING.md#releases)
says: from a commit of `main` that CI has passed, by pushing a tag. The
binary is built from the tag by the release workflow, never by hand, and the
notes of a release say what is not there.
