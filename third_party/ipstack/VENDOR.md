# Vendored ipstack

Source: https://github.com/virtkit-dev/ipstack
Revision: `bd25d4f5ef2a70c8648ee265331c4442cd69b2b1`

Our fork of [narrowlink/ipstack](https://github.com/narrowlink/ipstack), based on upstream
`3ebb250` (1.1.1). Each fix the switch needs is a commit of the fork, written to go upstream as a
pull request. Nothing is patched here: `git log 3ebb250..HEAD` in the fork lists the fixes.

Refresh it with `third_party/ipstack/vendor.sh <fork checkout> [rev]`, which copies the
sources, trims the manifest down to what a patched crate outside the workspace can carry
(see the script's header) and regenerates `Cargo.lock`.

The root workspace's `[patch.crates-io]` points the `ipstack` dependency here, so the
switch (`vk-switch/src/switch.rs`) builds against this copy. When the fork's version changes,
change the ipstack requirement in the root `Cargo.toml` too: cargo ignores a patch that does not
match it. Run the tests in the fork, with `cargo test --lib`: this copy has no dev-dependencies,
which the tests need.
