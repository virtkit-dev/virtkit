# Coding Guidelines

## General Coding Conventions

- Small, surgical diffs. Preserve existing style in untouched code.
- Extend patterns already present rather than inventing new ones.
- Validate assumptions by inspecting files before large changes.
- Do not mass-format unrelated files.
- Favor the standard library over external dependencies. Each new dep adds supply-chain surface, version churn, and reader burden. Pull one in only when stdlib genuinely lacks the capability, the algorithm is correctness-critical and risky to reimplement, or the dep is already transitive. "Slightly more ergonomic" is not a reason. Prefer writing the glue. Language-specific rules in per-area files.
- Reproducibility is a hard constraint here: the binaries are baked into microVM images. Do not introduce build-time non-determinism (timestamps, host paths, network-dependent inputs) — see the build scripts and CI for the pinning that must be preserved.

## Deterministic Tests

A test must pass or fail the same way on every run, on a loaded CI runner as on an idle
laptop, alone or beside the whole suite. A flaky test is a bug: fix it, never retry it.

- Wait for a channel message, a notification, a file or socket to appear, or a counter
  to reach the expected value. Never infer progress from `sleep` or a short timeout.
  Use a generous deadline (tens of seconds) only to fail a stalled test.
- Never assert on a duration being short or on two concurrent steps finishing in a given
  order unless the test itself sequences them.
- Never rely on `mtime` granularity or on whether the kernel or filesystem reuses inode
  numbers, PIDs, ports or file descriptors. For a fresh inode, create a file beside the
  original and rename it over the original. To age a file, set its `mtime`.
- Keep tests isolated: their own temporary directory, socket names, ports and environment,
  so parallel tests and parallel test binaries cannot meet.
- A child forked by another test keeps a copy of every descriptor until it execs. A test
  that needs a close to take effect at once (a lock released, a peer seeing EOF) runs in
  a process of its own (`vk_testchild::rerun_alone`).
- To test a race, expose a synchronisation point in the code under test with a hook,
  a barrier or an injected clock.

## Plain Wording

Error messages, help, UI text, docs, comments, changelog entries and commit messages must be
clear at first reading, to someone who has not seen the code. A sentence that needs a second
reading is a defect: rewrite it, even if it gets longer.

- **Name the thing.** When a reader could wonder what "it", "one", "such", "its own" or "the
  whole of it" refers to, repeat the path, option, command or object instead.
- **Use short, direct sentences,** in the usual word order, with one idea each. Do not drop
  words to save space.
- **Say what to do.** An error states what was refused or failed, then how to fix it when there
  is a way.
- **Shortening must not lose clarity.** If the existing wording is plainer, keep it.

| Avoid | Write |
|-------|-------|
| `rm takes a path below pipeline/, not the whole of it` | `rm takes a path below pipeline/, not pipeline/ itself` |
| `pipeline/: has no name of its own to copy it under beside other sources` | `pipeline/: copy pipeline/ with a separate command` |
| An upload of several sources always does; a download needs such a DEST. | To copy several sources from the pipeline, DEST must be a directory or end in `/`. |

## Formatting Requirements

Generated code **must** pass CI's formatting and lint checks. `.github/workflows/quality.yml`
runs `cargo fmt --all -- --check` and
`cargo clippy --workspace --all-targets --locked -- -D warnings` in the devcontainer.
Use the wrappers below to match `rust-toolchain.toml`; a host rustfmt may differ.
They require `vk` on `PATH`; build it with `./build.sh`, which supports Docker for bootstrapping.
`./dev.sh clippy` omits CI's `--locked`: a lockfile update allowed locally fails in CI.

| Language | Formatter / Linter | Check command | Fix command |
|----------|--------------------|---------------|-------------|
| Rust | rustfmt + clippy | `./dev.sh fmt --check` && `./dev.sh clippy` | `./dev.sh fmt` |
| Shell (*.sh) | — (no formatter configured) | `bash -n <file>` (and POSIX `sh -n` for in-image scripts) | — |

## Area-Specific Conventions

Each language has its own file under [`coding-guidelines/`](coding-guidelines/):

- [Rust (every crate in the workspace)](coding-guidelines/rust.md)
- [Shell (`*.sh`, build & update scripts)](coding-guidelines/shell.md)
