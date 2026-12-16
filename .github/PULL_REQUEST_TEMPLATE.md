# What this change does, and why

<!-- One concern per pull request. If the change makes a cell do something it
     did not do, or stop doing something it did, name the sentence in the
     README or docs/architecture.md that described the old behaviour. -->

## How it was tested

<!-- The commands you ran and what they printed. A test should fail if the
     change is reverted: say that you checked. -->

```console
$ cargo test
$ cargo test --release
$ cargo fmt --all --check
$ cargo clippy --locked --all-targets -- -D warnings
```

## If it touches what a cell may do

<!-- Delete this section if it does not. -->

- [ ] A test takes each lock off in turn and shows the other two hold.
- [ ] If the kernel lets only one lock do the job, the grant says so and is
      refused where that lock is missing.
- [ ] If it could cost time, the number was measured and the documents have it.

## What was not done, and why

<!-- A stated gap is worth more than a silent one. -->
