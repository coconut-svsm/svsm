# CONTRIBUTING

Submissions to the project are accepted via pull-requests on
GitHub against this repository: [https://github.com/coconut-svsm/svsm](https://github.com/coconut-svsm/svsm)

Patches may also be sent to the development mailing list
(coconut-svsm@lists.linux.dev) for review.

## Pull Requests

Pull requests should have a suitable title decribing the changes (see commit
format below). The PR description should explain the intent and content of the
commits, as well as documenting any design decisions relevant to the changes.
Treat the description as any other commit message, as it may be used in the
merge commit for your PR.

### Scope of a Pull Request

Each PR should address a single topic. Unrelated changes, such as fixes for
independent bugs, should be submitted as separate PRs. This makes review easier
and allows each change to be merged on its own. Grouping unrelated changes in
the same PR should be the exception, for example:

- trivial changes (typos, comment fixes, small cleanups) where separate PRs
  would only add noise;
- the same mechanical change applied across the code-base (e.g. fixing new
  `clippy` warnings after a toolchain update);
- changes that would otherwise conflict with each other;
- fixes required for the PR to pass CI (e.g. a broken build).

Whenever unrelated changes are grouped in the same PR, for these or any other
reasons, the reason should always be explained in the PR description.

A PR may also include changes submitted in another PR that is not merged yet,
if it depends on them. In this case, the PR must be marked as draft, to avoid
merging by mistake changes that are still under review in the other PR, and
the dependency should be clearly stated in the PR description. Once the other
PR is merged, the dependent PR should be rebased as soon as possible and,
unless there are other reasons to keep it as draft, marked as ready for review.
This is a workaround for GitHub not providing a way to define dependencies
between PRs, until such a feature becomes available.

## Commit Format

Each commit description must start with a subject line that contains the
component changed and a one-line description of the change, separated by a
colon. For example:

```
SVSM/locking: Annotate spin-loops with core::hint::spin_loop()
```

A detailed description is also required for every commit. The description
should state what the change is about and optionally why the change was
necessary.

At the end of the commit, it needs to be signed off with a
`Signed-off-by` tag as created by `git commit -s`. If a commit
was written by more than one person, then additional developers can be
added via a `Co-developed-by` tag.

The user and email stated in the  `Signed-off-by` tag must be equal
to the `Author` field of the patch. By adding `Signed-off-by`
the submitter attests that the contribution fulfills the requirements of
the [Developer Certificate of Origin](https://developercertificate.org/).

## Commit Bisectability

When a submission has multiple commits, then after each commit the code-base
must compile, boot and pass all tests, including `cargo fmt --check` and `make
clippy`. This is important to maintain bisectability of the changes so that
developers and maintainers can later find where an issue was introduced.

In general it is good practice to structure a submission as a series of small
and self-contained commits.

## Coding Style

Changes must be checked with `cargo fmt --check` before submitting. With `cargo
fmt` (without `--check`) cargo will automatically update the formatting of the
changes to match the requirements.

Make sure to format the code according to Rust edition 2024. There is a
git-hook in the scripts directory which checks any changes with `rustfmt`
before allowing them to be committed. It can be installed by running

```
./scripts/install-hooks.sh
```

from the projects root directory.

New code must not introduce warnings in the build process. An exception are
warnings which are caused by differences between the Rust stable and nightly
toolchains. In these cases the changes must make sure to not issue warnings
when built with stable Rust only while they are acceptable with nightly Rust.

For detailed instructions on documentation guidelines please have a look at
[RUSTDOC-GUIDELINES.md](RUSTDOC-GUIDELINES.md).

## Linting

In addition to `rustfmt`, it is required to run `clippy` before submitting
changes to catch common mistakes and improve code quality.  The Makefile
provides a `clippy` target that runs it with the appropriate target and
options for each crate:

```
make clippy
```

To check all feature combinations using `cargo-hack`:

```
make clippy CARGO_HACK=1
```

This requires `cargo-hack` to be installed:

```
cargo install cargo-hack
```

## Fuzzing

The SVSM project includes a number of fuzzing targets to test parts of the
code-base. For details on how to run the fuzzers and extend the fuzzing
functionality, please have a look at [FUZZING.md](FUZZING.md).

For the impatient a script is provided to run all available fuzzers in the background for a configurable amount of time:

```
./scripts/run-fuzzers.sh
```

This will run all fuzzers for the default of 10 minutes. The runtime can be
configured with the `-r` option, which takes a number of seconds to run each
fuzzing target. To run all fuzzers for an hour, do:

```
./scripts/run-fuzzers.sh -r 3600
```
